package openlineage

import (
	"encoding/json"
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

// A conflict can appear in an import that has no event of the run: run r1
// wrote t (digest a) and u (digest b); run r2 names content b as a version
// of t, so b is a version of t too, and r1 now names two versions of t.
// The import warns about r1, with every version recorded by an earlier
// import. An import that adds no conflict does not warn again.
func TestRunTwoVersionsByJoin(t *testing.T) {
	r1 := runEvent(Complete, "2026-12-01T00:00:01Z", outT(digestA))
	u := outT(digestB)
	u.Name = "u"
	r1.Outputs = append(r1.Outputs, u)
	g, issues, _ := mustGraph(t, []Event{r1}, nil)
	if m := twoVersionMessages(issues); len(m) != 0 {
		t.Fatalf("first import warns %q", m)
	}
	r2 := Event{EventType: Complete, EventTime: "2026-12-01T00:00:03Z", Run: &Run{RunID: "r2"}, Job: &Job{Namespace: "airflow://x", Name: "copy"},
		Inputs: []Dataset{{Namespace: "s3://lake", Name: "x"}}, Outputs: []Dataset{outT(digestB)}}
	g, issues, _ = mustGraph(t, []Event{r2}, g)
	m := twoVersionMessages(issues)
	if len(m) != 1 || !strings.HasPrefix(m[0], "openlineage run r1: run names 2 versions of s3://lake/t as output: sha256:aaaaaaaaaaaa (recorded by an earlier import); sha256:bbbbbbbbbbbb (recorded by an earlier import)") {
		t.Fatalf("warnings %q", m)
	}
	other := Event{EventType: Complete, EventTime: "2026-12-01T00:00:04Z", Run: &Run{RunID: "r3"}, Job: &Job{Namespace: "airflow://x", Name: "copy"},
		Inputs: []Dataset{{Namespace: "s3://lake", Name: "x"}}, Outputs: []Dataset{{Namespace: "s3://lake", Name: "y"}}}
	if _, issues, _ := mustGraph(t, []Event{other}, g); len(twoVersionMessages(issues)) != 0 {
		t.Fatalf("an import of another run warns again: %q", twoVersionMessages(issues))
	}
}
