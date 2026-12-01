package openlineage

import (
	"encoding/json"
	"os"
	"path/filepath"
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
		if a.Kind != "dataset" || a.Digest != "" {
			t.Errorf("artifact %+v", a)
		}
	}
	ab := edge(g, idA, idB)
	if ab == nil {
		t.Fatal("A -> B missing although inputs were only on START")
	}
	want := lineage.Evidence{Type: lineage.Execution, Ref: "01890000-0000-7000-8000-000000000001",
		Verification: lineage.Unsigned, ClaimedAt: "2026-11-01T10:05:00Z"}
	if ab.Relation != "airflow/etl.extract" || len(ab.Evidence) != 1 || ab.Evidence[0] != want {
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

func TestFailAndAbortCreateNoEdges(t *testing.T) {
	g, issues, st := mustGraph(t, load(t, "failed.jsonl"), nil)
	if len(g.Edges) != 0 || len(g.Artifacts) != 0 || st.Failed != 2 || st.Complete != 0 {
		t.Fatalf("stats %+v graph %+v", st, g)
	}
	msgs := messages(issues)
	if !strings.Contains(msgs, "run ended FAIL") || !strings.Contains(msgs, "run ended ABORT") {
		t.Errorf("issues %s", msgs)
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
	// Only run-self produced an edge: B -> A (A -> A is dropped).
	if len(g.Edges) != 1 || g.Edges[0].From != idB || g.Edges[0].To != idA {
		t.Fatalf("edges %+v", g.Edges)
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
		{ID: "sha256:aaaaaaaaaaaa", Kind: "artifact", Name: "from in-toto", Digest: digest},
	}}
	g, _, _ := mustGraph(t, load(t, "digest.jsonl"), existing)
	if len(g.Artifacts) != 2 || edge(g, idA, "sha256:aaaaaaaaaaaa") == nil {
		t.Fatalf("output not matched by digest: %+v %+v", g.Artifacts, g.Edges)
	}

	// No match: the dataset is created under namespace/name, with the digest.
	g, _, _ = mustGraph(t, load(t, "digest.jsonl"), nil)
	b := artifact(g, idB)
	if b == nil || b.Digest != digest {
		t.Fatalf("artifact %+v", b)
	}

	// Same namespace/name already present with another digest: error.
	other := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: idB, Kind: "dataset", Digest: "sha256:bb"}}}
	if _, issues, _ := ToGraph(load(t, "digest.jsonl"), other); !lineage.HasErrors(issues) ||
		!strings.Contains(messages(issues), "add a version facet (DatasetVersionDatasetFacet)") {
		t.Fatalf("issues %v", issues)
	}

	// Same namespace/name present without a digest: reused, with a warning.
	plain := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: idB, Kind: "dataset"}}}
	g, issues, _ := mustGraph(t, load(t, "digest.jsonl"), plain)
	if artifact(g, idB).Digest != "" || !strings.Contains(messages(issues), "is not recorded") {
		t.Fatalf("issues %v", issues)
	}

	if _, issues, _ := ToGraph(load(t, "bad-digest.jsonl"), nil); !lineage.HasErrors(issues) {
		t.Fatalf("non-hex digest accepted: %v", issues)
	}
}

func TestAmbiguousIDs(t *testing.T) {
	events := []Event{{EventType: Complete, EventTime: "2026-11-07T00:00:00Z", Run: &Run{RunID: "r"},
		Job:     &Job{Namespace: "j", Name: "n"},
		Inputs:  []Dataset{{Namespace: "s3://a/b", Name: "c"}},
		Outputs: []Dataset{{Namespace: "s3://a", Name: "b/c"}}}}
	if _, issues, _ := ToGraph(events, nil); !strings.Contains(messages(issues), `(namespace "s3://a/b", name "c", version none) and (namespace "s3://a", name "b/c", version none)`) {
		t.Fatalf("issues %v", issues)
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
