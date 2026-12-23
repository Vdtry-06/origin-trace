package openlineage

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// out names s3://lake/t with the given facets (key: JSON).
func outT(facets map[string]string) Dataset {
	d := Dataset{Namespace: "s3://lake", Name: "t", Facets: map[string]json.RawMessage{}}
	for k, v := range facets {
		d.Facets[k] = json.RawMessage(v)
	}
	return d
}

func runEvent(typ, at string, out Dataset) Event {
	return Event{EventType: typ, EventTime: at, Run: &Run{RunID: "r1"}, Job: &Job{Namespace: "airflow://x", Name: "load"},
		Inputs: []Dataset{{Namespace: "s3://lake", Name: "src"}}, Outputs: []Dataset{out}}
}

var (
	digestA = map[string]string{DigestFacet: `{"sha256":"` + strings.Repeat("a", 64) + `"}`}
	digestB = map[string]string{DigestFacet: `{"sha256":"` + strings.Repeat("b", 64) + `"}`}
	digestC = map[string]string{DigestFacet: `{"sha256":"` + strings.Repeat("c", 64) + `"}`}
	labelV2 = map[string]string{VersionFacet: `{"datasetVersion":"v2"}`}
)

func twoVersionMessages(issues []lineage.Issue) []string {
	var out []string
	for _, is := range issues {
		if is.Code == lineage.CodeOLRunTwoVersions {
			if is.Severity != "warning" {
				panic("severity " + is.Severity)
			}
			out = append(out, is.Where+": "+is.Message)
		}
	}
	return out
}

func targets(g *lineage.Graph) []string {
	var out []string
	for _, e := range g.Edges {
		if e.From == "s3://lake/src" {
			out = append(out, e.To)
		}
	}
	slices.Sort(out)
	return out
}

// #126: two originTrace_digest facets for one run's output. One import used
// to keep the first and drop the second without a word; now both versions
// keep their edges, in one import as in two, with a warning that names each
// version and the events that named it.
func TestRunTwoDigests(t *testing.T) {
	a := runEvent(Complete, "2026-12-01T00:00:01Z", outT(digestA))
	b := runEvent(Complete, "2026-12-01T00:00:02Z", outT(digestB))
	want := []string{"sha256:aaaaaaaaaaaa", "sha256:bbbbbbbbbbbb"}

	g, issues, _ := mustGraph(t, []Event{a, b}, nil)
	if got := targets(g); !slices.Equal(got, want) {
		t.Fatalf("one import: edges to %v, want %v", got, want)
	}
	msgs := twoVersionMessages(issues)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "run names 2 versions of s3://lake/t as output: sha256:aaaaaaaaaaaa (COMPLETE at 2026-12-01T00:00:01Z); sha256:bbbbbbbbbbbb (COMPLETE at 2026-12-01T00:00:02Z)") {
		t.Fatalf("one import: %q", msgs)
	}

	g1, issues, _ := mustGraph(t, []Event{a}, nil)
	if m := twoVersionMessages(issues); len(m) != 0 {
		t.Fatalf("first import warns %q", m)
	}
	g2, issues, _ := mustGraph(t, []Event{b}, g1)
	if got := targets(g2); !slices.Equal(got, want) {
		t.Fatalf("two imports: edges to %v, want %v", got, want)
	}
	msgs = twoVersionMessages(issues)
	if len(msgs) != 1 || !strings.Contains(msgs[0], "sha256:aaaaaaaaaaaa (recorded by an earlier import); sha256:bbbbbbbbbbbb (COMPLETE at 2026-12-01T00:00:02Z)") {
		t.Fatalf("second import: %q", msgs)
	}
	if c := lineage.RunTwoVersions(g2); len(c) != 1 || c[0].Run != "r1" || c[0].Side != lineage.SideOutput || c[0].Dataset != "s3://lake/t" {
		t.Fatalf("RunTwoVersions %+v", c)
	}
}

// A digest in one event and a datasetVersion in another are two versions:
// nothing says they are one. Both facets in one event are one version.
func TestRunDigestAndLabelInTwoEvents(t *testing.T) {
	a := runEvent(Running, "2026-12-01T00:00:01Z", outT(digestA))
	b := runEvent(Complete, "2026-12-01T00:00:02Z", outT(labelV2))
	g, issues, _ := mustGraph(t, []Event{a, b}, nil)
	if got, want := targets(g), []string{"s3://lake/t@v2", "sha256:aaaaaaaaaaaa"}; !slices.Equal(got, want) {
		t.Fatalf("edges to %v, want %v", got, want)
	}
	if m := twoVersionMessages(issues); len(m) != 1 || !strings.Contains(m[0], "s3://lake/t@v2 (COMPLETE at 2026-12-01T00:00:02Z); sha256:aaaaaaaaaaaa (RUNNING at 2026-12-01T00:00:01Z)") {
		t.Fatalf("warnings %q", m)
	}

	both := map[string]string{DigestFacet: digestA[DigestFacet], VersionFacet: labelV2[VersionFacet]}
	g, issues, _ = mustGraph(t, []Event{runEvent(Complete, "2026-12-01T00:00:02Z", outT(both))}, nil)
	if got := targets(g); !slices.Equal(got, []string{"sha256:aaaaaaaaaaaa"}) || len(twoVersionMessages(issues)) != 0 {
		t.Fatalf("one event with both facets: edges to %v, warnings %q", got, twoVersionMessages(issues))
	}
	// The same version named in another event by its digest only, or by
	// its datasetVersion only, joins it: one artifact, no warning.
	for _, other := range []map[string]string{digestA, labelV2} {
		g, issues, _ = mustGraph(t, []Event{runEvent(Running, "2026-12-01T00:00:01Z", outT(other)), runEvent(Complete, "2026-12-01T00:00:02Z", outT(both))}, nil)
		if got := targets(g); !slices.Equal(got, []string{"sha256:aaaaaaaaaaaa"}) || len(twoVersionMessages(issues)) != 0 {
			t.Errorf("%v and both: edges to %v, warnings %q", other, got, twoVersionMessages(issues))
		}
	}
}

// A run that did not complete and names two versions is no longer skipped:
// its edges are recorded with the outcome, both versions, with the warning.
func TestRunTwoVersionsNotComplete(t *testing.T) {
	a := runEvent(Start, "2026-12-01T00:00:01Z", outT(digestA))
	b := runEvent(Fail, "2026-12-01T00:00:02Z", outT(digestB))
	g, issues, _ := mustGraph(t, []Event{a, b}, nil)
	if got := targets(g); len(got) != 2 || len(twoVersionMessages(issues)) != 1 {
		t.Fatalf("edges to %v, warnings %q", got, twoVersionMessages(issues))
	}
	for _, e := range g.Edges {
		if e.Evidence[0].Outcome != lineage.OutcomeFailed {
			t.Errorf("edge %s: outcome %q", e.Key(), e.Evidence[0].Outcome)
		}
	}
}

func dsAt(name string, facets map[string]string) Dataset {
	d := outT(facets)
	d.Name = name
	return d
}

func olEvent(run, at string, ins, outs []Dataset) Event {
	return Event{EventType: Complete, EventTime: at, Run: &Run{RunID: run}, Job: &Job{Namespace: "airflow://x", Name: "job-" + run}, Inputs: ins, Outputs: outs}
}

func evidenceOf(t *testing.T, g *lineage.Graph, from, to, run string) lineage.Evidence {
	t.Helper()
	for _, e := range g.Edges {
		if e.From == from && e.To == to {
			for _, ev := range e.Evidence {
				if ev.Ref == run {
					return ev
				}
			}
		}
	}
	t.Fatalf("no evidence of %s on %s -> %s", run, from, to)
	return lineage.Evidence{}
}

// The review of #137: run r1 wrote t (content a) and u (content b); run
// r2 copied a into u, so a is a version of t and of u. r1 named a as t
// only: it names one version of u, and no conflict is reported. The
// evidence records it (to_datasets), and the graph is the same in one
// import and in two, in either order. The same on the input side.
func TestRunNamedDatasetRecorded(t *testing.T) {
	a, b := digestA, digestB
	for _, side := range []string{lineage.SideOutput, lineage.SideInput} {
		var r1, r2 Event
		if side == lineage.SideOutput {
			r1 = olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("t", a), dsAt("u", b)})
			r2 = olEvent("r2", "2026-12-01T00:00:02Z", []Dataset{dsAt("x", nil)}, []Dataset{dsAt("u", a)})
		} else {
			r1 = olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("t", a), dsAt("u", b)}, []Dataset{dsAt("y", nil)})
			r2 = olEvent("r2", "2026-12-01T00:00:02Z", []Dataset{dsAt("x", nil)}, []Dataset{dsAt("u", a)})
		}
		var graphs [][]byte
		for name, files := range map[string][][]Event{"one file": {{r1, r2}}, "r1 then r2": {{r1}, {r2}}, "r2 then r1": {{r2}, {r1}}} {
			var g *lineage.Graph
			for _, f := range files {
				var issues []lineage.Issue
				g, issues, _ = mustGraph(t, f, g)
				if m := twoVersionMessages(issues); len(m) != 0 {
					t.Errorf("%s %s: warns %q", side, name, m)
				}
			}
			if c := lineage.RunTwoVersions(g); len(c) != 0 {
				t.Errorf("%s %s: conflicts %+v", side, name, c)
			}
			if side == lineage.SideOutput {
				if ev := evidenceOf(t, g, "s3://lake/src", "sha256:aaaaaaaaaaaa", "r1"); !slices.Equal(ev.ToDatasets, []string{"s3://lake/t"}) || ev.FromDatasets != nil {
					t.Errorf("%s: r1's evidence %+v", name, ev)
				}
				if ev := evidenceOf(t, g, "s3://lake/x", "sha256:aaaaaaaaaaaa", "r2"); !slices.Equal(ev.ToDatasets, []string{"s3://lake/u"}) {
					t.Errorf("%s: r2's evidence %+v", name, ev)
				}
				// b is a version of u only: no field.
				if ev := evidenceOf(t, g, "s3://lake/src", "sha256:bbbbbbbbbbbb", "r1"); ev.ToDatasets != nil {
					t.Errorf("%s: r1's evidence to b %+v", name, ev)
				}
			} else if ev := evidenceOf(t, g, "sha256:aaaaaaaaaaaa", "s3://lake/y", "r1"); !slices.Equal(ev.FromDatasets, []string{"s3://lake/t"}) || ev.ToDatasets != nil {
				t.Errorf("%s: r1's evidence %+v", name, ev)
			}
			b, err := lineage.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			graphs = append(graphs, b)
		}
		for _, b := range graphs[1:] {
			if !bytes.Equal(b, graphs[0]) {
				t.Errorf("%s: graphs differ:\n%s\n%s", side, graphs[0], b)
			}
		}
	}
}

// One run that writes one content to t and to u names it as both: no
// conflict, and to_datasets lists both. A third table later given that
// content does not add to what r1 named.
func TestRunOneContentTwoDatasets(t *testing.T) {
	r1 := olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("t", digestA), dsAt("u", digestA)})
	g, issues, _ := mustGraph(t, []Event{r1}, nil)
	if m := twoVersionMessages(issues); len(m) != 0 {
		t.Fatalf("warns %q", m)
	}
	if ev := evidenceOf(t, g, "s3://lake/src", "sha256:aaaaaaaaaaaa", "r1"); !slices.Equal(ev.ToDatasets, []string{"s3://lake/t", "s3://lake/u"}) {
		t.Fatalf("evidence %+v", ev)
	}
	r2 := olEvent("r2", "2026-12-01T00:00:02Z", []Dataset{dsAt("x", nil)}, []Dataset{dsAt("w", digestA)})
	g, _, _ = mustGraph(t, []Event{r2}, g)
	if ev := evidenceOf(t, g, "s3://lake/src", "sha256:aaaaaaaaaaaa", "r1"); !slices.Equal(ev.ToDatasets, []string{"s3://lake/t", "s3://lake/u"}) {
		t.Fatalf("after r2: evidence %+v", ev)
	}
}

// A graph written before v0.27.0 can hold an end that is a version of two
// datasets with no record of which one the run named. It counts for both,
// as not recorded, so a real conflict is never missed; an import of other
// runs does not write a guess for it.
func TestRunDatasetNotRecorded(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://lake/src", Kind: lineage.KindDataset},
		{ID: "sha256:aaaaaaaaaaaa", Kind: lineage.KindDataset, Digests: map[string]string{"sha256": strings.Repeat("a", 64)},
			Series: []lineage.Membership{{Series: "s3://lake/t", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}, {Series: "s3://lake/u", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}},
		{ID: "sha256:bbbbbbbbbbbb", Kind: lineage.KindDataset, Digests: map[string]string{"sha256": strings.Repeat("b", 64)},
			Series: []lineage.Membership{{Series: "s3://lake/u", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}},
	}, Edges: []lineage.Edge{
		{From: "s3://lake/src", To: "sha256:aaaaaaaaaaaa", Relation: "airflow://x/job-r1", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "r1", Verification: lineage.Unsigned}}},
		{From: "s3://lake/src", To: "sha256:bbbbbbbbbbbb", Relation: "airflow://x/job-r1", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "r1", Verification: lineage.Unsigned}}},
	}}
	want := []lineage.RunVersions{{Run: "r1", Dataset: "s3://lake/u", Side: lineage.SideOutput,
		Versions: []string{"sha256:aaaaaaaaaaaa", "sha256:bbbbbbbbbbbb"}, NotRecorded: []string{"sha256:aaaaaaaaaaaa"}}}
	if c := lineage.RunTwoVersions(g); !reflect.DeepEqual(c, want) {
		t.Fatalf("conflicts %+v", c)
	}
	if line := want[0].Line(); !strings.Contains(line, "sha256:aaaaaaaaaaaa (dataset not recorded), sha256:bbbbbbbbbbbb") {
		t.Errorf("line %q", line)
	}
	// An import that adds a conflict on another run says which version is
	// not recorded.
	more := olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("u", digestC)})
	if _, issues, _ := mustGraph(t, []Event{more}, g); len(twoVersionMessages(issues)) != 1 ||
		!strings.Contains(twoVersionMessages(issues)[0], "sha256:aaaaaaaaaaaa (recorded by an earlier import; dataset not recorded)") {
		t.Errorf("warnings %q", twoVersionMessages(issues))
	}
	other := olEvent("r3", "2026-12-01T00:00:03Z", []Dataset{dsAt("p", nil)}, []Dataset{dsAt("w", digestA)})
	g2, _, _ := mustGraph(t, []Event{other}, g)
	if ev := evidenceOf(t, g2, "s3://lake/src", "sha256:aaaaaaaaaaaa", "r1"); ev.ToDatasets != nil {
		t.Errorf("an import guessed what r1 named: %+v", ev)
	}
	if c := lineage.RunTwoVersions(g2); len(c) != 1 || !reflect.DeepEqual(c[0], want[0]) {
		t.Errorf("after another import: %+v", c)
	}
	// Importing r1's events again does not make it recorded: the earlier
	// record may come from events that named a as u. Importing them into a
	// new graph does.
	again := olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("t", digestA), dsAt("u", digestB)})
	g3, _, _ := mustGraph(t, []Event{again}, g)
	if ev := evidenceOf(t, g3, "s3://lake/src", "sha256:aaaaaaaaaaaa", "r1"); ev.ToDatasets != nil {
		t.Errorf("a record not recorded became recorded by a replacement: %+v", ev)
	}
	fresh, _, _ := mustGraph(t, []Event{again}, nil)
	if c := lineage.RunTwoVersions(fresh); len(c) != 0 {
		t.Errorf("a new graph: %+v", c)
	}
}

// The warning gives this import's events only for a version they named as
// the dataset in conflict. Here run r1 named content a as u in an earlier
// import; this import names a as t and b as u: two versions of u, a
// recorded by an earlier import even though this import names a (as t).
func TestRunTwoVersionsWarningPerDataset(t *testing.T) {
	first := olEvent("r1", "2026-12-01T00:00:01Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("u", digestA)})
	second := olEvent("r1", "2026-12-01T00:00:02Z", []Dataset{dsAt("src", nil)}, []Dataset{dsAt("t", digestA), dsAt("u", digestB)})
	g, _, _ := mustGraph(t, []Event{first}, nil)
	_, issues, _ := mustGraph(t, []Event{second}, g)
	m := twoVersionMessages(issues)
	want := "run names 2 versions of s3://lake/u as output: sha256:aaaaaaaaaaaa (recorded by an earlier import); sha256:bbbbbbbbbbbb (COMPLETE at 2026-12-01T00:00:02Z)."
	if len(m) != 1 || !strings.Contains(m[0], want) {
		t.Fatalf("warnings %q", m)
	}
}
