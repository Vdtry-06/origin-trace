package openlineage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const (
	idA = "s3://lake/raw/a.csv"
	idB = "postgres://db:5432/app.public.b"
	idC = "bigquery/proj.ds.c"
)

func load(t *testing.T, names ...string) []Event {
	t.Helper()
	var all []Event
	for _, name := range names {
		f, err := os.Open(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		evs, err := Parse(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range evs {
			evs[i].Source = name
		}
		all = append(all, evs...)
	}
	return all
}

func mustGraph(t *testing.T, events []Event, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue, Stats) {
	t.Helper()
	g, issues, st := ToGraph(events, existing)
	if lineage.HasErrors(issues) {
		t.Fatalf("errors: %v", issues)
	}
	if _, more := lineage.Build(g); lineage.HasErrors(more) {
		t.Fatalf("invalid graph: %v", more)
	}
	return g, issues, st
}

func edge(g *lineage.Graph, from, to string) *lineage.Edge {
	for i, e := range g.Edges {
		if e.From == from && e.To == to {
			return &g.Edges[i]
		}
	}
	return nil
}

// START carries the inputs and COMPLETE only the outputs: the edge must still
// exist, because events of one run are accumulative.
func TestChainAcrossEvents(t *testing.T) {
	g, _, st := mustGraph(t, load(t, "chain.jsonl"), nil)
	if st.Runs != 2 || st.Complete != 2 || st.Failed != 0 || st.Skipped != 0 {
		t.Fatalf("stats %+v", st)
	}
	if len(g.Artifacts) != 3 || len(g.Edges) != 2 {
		t.Fatalf("artifacts %+v edges %+v", g.Artifacts, g.Edges)
	}
	for _, a := range g.Artifacts {
		if a.Kind != "dataset" || a.Digest() != "" {
			t.Errorf("artifact %+v", a)
		}
	}
	ab := edge(g, idA, idB)
	if ab == nil {
		t.Fatal("A -> B missing although inputs were only on START")
	}
	want := lineage.Evidence{Type: lineage.Execution, Ref: "01890000-0000-7000-8000-000000000001",
		Verification: lineage.Unsigned, ClaimedAt: "2026-11-01T10:05:00Z"}
	if ab.Relation != "airflow/etl.extract" || len(ab.Evidence) != 1 || !reflect.DeepEqual(ab.Evidence[0], want) {
		t.Errorf("A -> B: %+v", ab)
	}
	bc := edge(g, idB, idC)
	if bc == nil || bc.Relation != "airflow/etl.load" || len(bc.Evidence) != 1 {
		t.Fatalf("B -> C (resent COMPLETE must not duplicate evidence): %+v", bc)
	}
	if bc.Evidence[0].ClaimedAt != "2026-11-01T11:10:00.250+07:00" {
		t.Errorf("claimed_at %q", bc.Evidence[0].ClaimedAt)
	}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			if ev.Type == lineage.Influence || ev.Signer != "" {
				t.Errorf("OpenLineage must not produce influence or signer: %+v", ev)
			}
		}
	}

	// impact runs over the imported chain: revoking A reaches B and C.
	ix, _ := lineage.Build(g)
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: idA}, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range rep.Results[0].Findings {
		got[f.Artifact] = f.Status.String()
	}
	if got[idB] != "affected" || got[idC] != "affected" || len(got) != 2 {
		t.Fatalf("impact %v", got)
	}
}

func TestReimportIsIdempotent(t *testing.T) {
	events := load(t, "chain.jsonl")
	once, _, _ := mustGraph(t, events, nil)
	twice, _, _ := mustGraph(t, events, once)
	a, _ := json.Marshal(once)
	b, _ := json.Marshal(twice)
	if string(a) != string(b) {
		t.Fatalf("second import changed the graph:\n%s\n%s", a, b)
	}
	// Event order does not matter either.
	rev := append([]Event(nil), events...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	r, _, _ := mustGraph(t, rev, once)
	c, _ := json.Marshal(r)
	if string(a) != string(c) {
		t.Fatalf("reversed events changed the graph:\n%s\n%s", a, c)
	}
}

// TestFailAndAbortRecordedWithOutcome: since v0.20.0 a run that ended FAIL
// or ABORT with inputs and outputs gives its edges, with the outcome on the
// execution evidence and no claimed_at.
func TestFailAndAbortRecordedWithOutcome(t *testing.T) {
	g, issues, st := mustGraph(t, load(t, "failed.jsonl"), nil)
	if len(g.Edges) != 2 || len(g.Artifacts) != 2 || st.Failed != 2 || st.Complete != 0 {
		t.Fatalf("stats %+v graph %+v", st, g)
	}
	got := map[string]lineage.Outcome{}
	for _, ev := range append(g.Edges[0].Evidence, g.Edges[1].Evidence...) {
		if ev.Type != lineage.Execution || ev.ClaimedAt != "" || ev.Verification != lineage.Unsigned {
			t.Errorf("evidence %+v", ev)
		}
		got[ev.Ref] = ev.Outcome
	}
	if len(got) != 2 || got["run-fail"] != lineage.OutcomeFailed || got["run-abort"] != lineage.OutcomeAborted {
		t.Errorf("outcomes %v", got)
	}
	msgs := messages(issues)
	if !strings.Contains(msgs, "run ended FAIL: its edges are recorded with outcome failed") || !strings.Contains(msgs, "run ended ABORT: its edges are recorded with outcome aborted") {
		t.Errorf("issues %s", msgs)
	}
	if countCode(issues, lineage.CodeOLRunNotComplete) != 2 || countCode(issues, lineage.CodeOLRunFailed) != 0 {
		t.Errorf("codes: %v", issues)
	}
}

// TestFailWithoutOutputsSkipped: a failed run without an output still gives
// no edge, with the old warning and code.
func TestFailWithoutOutputsSkipped(t *testing.T) {
	evs := []Event{complete("r", []Dataset{ds("s3://in", "a", "")}, nil)}
	evs[0].EventType = Fail
	g, issues, st := mustGraph(t, evs, nil)
	if len(g.Edges) != 0 || st.Failed != 1 || countCode(issues, lineage.CodeOLRunFailed) != 1 ||
		!strings.Contains(messages(issues), "skipped: run ended FAIL; no edges") {
		t.Errorf("stats %+v issues %v", st, issues)
	}
}

func TestSkippedRuns(t *testing.T) {
	g, issues, st := mustGraph(t, load(t, "mixed.json"), nil)
	if st.Static != 2 || st.Runs != 5 || st.Skipped != 3 || st.Complete != 2 {
		t.Fatalf("stats %+v", st)
	}
	msgs := messages(issues)
	for _, want := range []string{
		"DatasetEvent", "JobEvent airflow/etl.design", "no COMPLETE, FAIL or ABORT", "STREAMING or SERVICE",
		"conflicting terminal events", "is both input and output", "1 inputs and 0 outputs",
	} {
		if !strings.Contains(msgs, want) {
			t.Errorf("missing warning %q in:\n%s", want, msgs)
		}
	}
	// Only run-self, which completed, gives an edge: B -> A. Its A -> A is
	// kept in left_out_edges, with a warning of its own. run-open (no end), run-stream and run-both (conflicting
	// ends) give A -> B, on a cycle with B -> A: left out of edges, with a
	// warning each, and recorded in left_out_edges.
	if len(g.Edges) != 1 || g.Edges[0].From != idB || g.Edges[0].To != idA {
		t.Fatalf("edges %+v", g.Edges)
	}
	if len(g.LeftOutEdges) != 4 || countCode(issues, lineage.CodeSelfEdge) != 1 || countCode(issues, lineage.CodeSelfEdgeKept) != 1 {
		t.Fatalf("left out edges %+v", g.LeftOutEdges)
	}
	for _, e := range g.LeftOutEdges {
		if lineage.SelfEdge(e) {
			if e.From != idA || len(e.Evidence) != 1 || e.Evidence[0].Ref != "run-self" {
				t.Errorf("self-edge %+v", e)
			}
			continue
		}
		if e.From != idA || e.To != idB || len(e.Evidence) != 1 {
			t.Errorf("left out edge %+v", e)
		}
	}
	for _, o := range []string{"no_end", "streaming", "conflicting_end"} {
		if !strings.Contains(msgs, "(outcome "+o+") left out of edges") {
			t.Errorf("no cycle warning for outcome %s:\n%s", o, msgs)
		}
	}
	if countCode(issues, lineage.CodeCycle) != 3 {
		t.Errorf("cycle warnings: %d", countCode(issues, lineage.CodeCycle))
	}
}

func TestCycleIsAnErrorNamingRunsAndDatasets(t *testing.T) {
	_, issues, _ := ToGraph(load(t, "cycle.jsonl"), nil)
	if !lineage.HasErrors(issues) {
		t.Fatalf("expected a cycle error, got %v", issues)
	}
	msg := messages(issues)
	for _, want := range []string{"run-forward", "run-back", idA, idB, "namespace/name", "rewritten over time", "DatasetVersionDatasetFacet"} {
		if !strings.Contains(msg, want) {
			t.Errorf("cycle message lacks %q:\n%s", want, msg)
		}
	}
}

func TestDigestFacetMatchesExistingArtifact(t *testing.T) {
	digest := "sha256:" + strings.Repeat("aa", 32)
	existing := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "sha256:aaaaaaaaaaaa", Kind: "artifact", Name: "from in-toto", Digests: lineage.DigestSet(digest)},
	}}
	g, _, _ := mustGraph(t, load(t, "digest.jsonl"), existing)
	if len(g.Artifacts) != 2 || edge(g, idA, "sha256:aaaaaaaaaaaa") == nil {
		t.Fatalf("output not matched by digest: %+v %+v", g.Artifacts, g.Edges)
	}

	// No match: the content is created, a version of namespace/name.
	g, _, _ = mustGraph(t, load(t, "digest.jsonl"), nil)
	b := artifact(g, "sha256:aaaaaaaaaaaa")
	if b == nil || b.Digest() != digest || !b.InSeries(idB) || artifact(g, idB) != nil {
		t.Fatalf("artifact %+v", b)
	}

	// namespace/name already present, with another digest or none: the
	// dataset without a version is a place whose content changes, and the
	// content is another artifact, a version of it.
	for _, have := range []lineage.Artifact{{ID: idB, Kind: "dataset", Digests: lineage.DigestSet("sha256:bb")}, {ID: idB, Kind: "dataset"}} {
		g, issues, _ := mustGraph(t, load(t, "digest.jsonl"), &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{have}})
		if p := artifact(g, idB); p == nil || p.Digest() != have.Digest() || !artifact(g, "sha256:aaaaaaaaaaaa").InSeries(idB) {
			t.Fatalf("%+v: %+v %v", have, g.Artifacts, issues)
		}
	}

	if _, issues, _ := ToGraph(load(t, "bad-digest.jsonl"), nil); !lineage.HasErrors(issues) {
		t.Fatalf("non-hex digest accepted: %v", issues)
	}
}

// TestSameIDSamePlace: two datasets whose namespace and name give the
// same ID (s3://a/b + c, s3://a + b/c) name the same place: one artifact,
// and a run from one to the other is a step from it to itself.
func TestSameIDSamePlace(t *testing.T) {
	events := []Event{{EventType: Complete, EventTime: "2026-11-07T00:00:00Z", Run: &Run{RunID: "r"},
		Job:     &Job{Namespace: "j", Name: "n"},
		Inputs:  []Dataset{{Namespace: "s3://a/b", Name: "c"}},
		Outputs: []Dataset{{Namespace: "s3://a", Name: "b/c"}}}}
	g, issues, _ := ToGraph(events, nil)
	if len(g.Artifacts) != 1 || !strings.Contains(messages(issues), "s3://a/b/c is both input and output") || len(g.Edges) != 0 || len(g.LeftOutEdges) != 1 {
		t.Fatalf("%+v %+v %v", g.Artifacts, g.LeftOutEdges, issues)
	}
}

func TestParseFormatsAndErrors(t *testing.T) {
	one := `{"eventType":"COMPLETE","eventTime":"2026-11-07T00:00:00Z","run":{"runId":"r"},"job":{"namespace":"j","name":"n"}}`
	for name, doc := range map[string]string{"object": one, "lines": one + "\n" + one + "\n", "array": "[" + one + "," + one + "]"} {
		evs, err := Parse(strings.NewReader(doc))
		if err != nil || len(evs) == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	for file, want := range map[string]string{
		"missing-runid.json":     "runId",
		"missing-namespace.json": "namespace and name are required",
		"control-char.json":      "control character",
		"not-event.json":         "not an OpenLineage",
	} {
		f, _ := os.Open(filepath.Join("testdata", file))
		_, err := Parse(f)
		f.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", file, err, want)
		}
	}
	for name, doc := range map[string]string{"empty": "", "syntax": "{", "number": "42", "bad array": "[1"} {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestUnknownSpecMajorWarns(t *testing.T) {
	ev := Event{EventType: Complete, EventTime: "2026-11-07T00:00:00Z", SchemaURL: "https://openlineage.io/spec/9-0-0/OpenLineage.json",
		Run: &Run{RunID: "r"}, Job: &Job{Namespace: "j", Name: "n"},
		Inputs: []Dataset{{Namespace: "a", Name: "x"}}, Outputs: []Dataset{{Namespace: "a", Name: "y"}}}
	_, issues, _ := ToGraph([]Event{ev}, nil)
	if !strings.Contains(messages(issues), "major version 9") {
		t.Fatalf("issues %v", issues)
	}
}

func artifact(g *lineage.Graph, id string) *lineage.Artifact {
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == id {
			return &g.Artifacts[i]
		}
	}
	return nil
}

func messages(issues []lineage.Issue) string {
	var b strings.Builder
	for _, i := range issues {
		b.WriteString(i.String() + "\n")
	}
	return b.String()
}

// TestRunsNotCompleteRecordedWithOutcome: a run with no end, a streaming
// job and a run with conflicting ends give their edges, each with its
// outcome. A later import that sees the run complete clears the outcome; a
// later import of only part of a completed run's events keeps it complete.
func TestRunsNotCompleteRecordedWithOutcome(t *testing.T) {
	in, out := []Dataset{ds("s3://in", "a", "")}, []Dataset{ds("s3://out", "b", "")}
	open := complete("open", in, out)
	open.EventType = "START"
	stream := complete("stream", in, out)
	stream.Job = &Job{Namespace: "ns", Name: "stream"}
	stream.Job.Facets.JobType = &struct {
		ProcessingType string `json:"processingType"`
	}{ProcessingType: "STREAMING"}
	both := complete("both", in, out)
	bothFail := complete("both", nil, nil)
	bothFail.EventType = Fail
	g, issues, st := mustGraph(t, []Event{open, stream, both, bothFail}, nil)
	got := map[string]lineage.Outcome{}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			got[ev.Ref] = ev.Outcome
			if ev.ClaimedAt != "" {
				t.Errorf("%s: claimed_at %q", ev.Ref, ev.ClaimedAt)
			}
		}
	}
	want := map[string]lineage.Outcome{"open": lineage.OutcomeNoEnd, "stream": lineage.OutcomeStreaming, "both": lineage.OutcomeConflictingEnd}
	if fmt.Sprint(got) != fmt.Sprint(want) || st.Skipped != 3 || st.Complete != 0 || countCode(issues, lineage.CodeOLRunNotComplete) != 3 {
		t.Fatalf("outcomes %v, stats %+v, issues %v", got, st, issues)
	}

	// The whole run later: COMPLETE replaces the record without an end.
	done := complete("open", in, out)
	g2, _, _ := mustGraph(t, []Event{open, done}, g)
	// Then only its START again: the completed record stays.
	g3, _, _ := mustGraph(t, []Event{open}, g2)
	for i, gg := range []*lineage.Graph{g2, g3} {
		for _, e := range gg.Edges {
			for _, ev := range e.Evidence {
				if ev.Ref == "open" && ev.Outcome != "" {
					t.Errorf("graph %d: run open still has outcome %s", i+2, ev.Outcome)
				}
			}
		}
	}
}

// refs returns the series@version of each membership of a, in order.
func refs(a *lineage.Artifact) []string {
	var out []string
	for _, m := range a.Series {
		out = append(out, m.Ref())
	}
	return out
}
