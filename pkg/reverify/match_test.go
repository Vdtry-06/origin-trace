package reverify

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestIntegrityDigests: integrity evidence may hold any digest that the
// record names and the artifact has, also when it is not the artifact's
// main digest, and nothing else.
func TestIntegrityDigests(t *testing.T) {
	f := newFixture(t, true)
	other := "sha512:" + strings.Repeat("7", 128)
	ei, vi := evidence(f.graph, "D", "M1", lineage.Integrity)
	if ei < 0 {
		t.Fatal("no integrity evidence")
	}
	for _, k := range []struct {
		name string
		edit func(g *lineage.Graph, ev *lineage.Evidence)
		want Result
	}{
		{"unchanged", func(*lineage.Graph, *lineage.Evidence) {}, OK},
		{"the artifact has another digest too", func(g *lineage.Graph, _ *lineage.Evidence) {
			g.Artifacts[0].AddDigest(other)
			g.Artifacts[1].AddDigest(other)
		}, OK},
		{"a digest the record does not name", func(g *lineage.Graph, ev *lineage.Evidence) {
			g.Artifacts[0].AddDigest(other)
			ev.FromDigest = other
		}, ContentMismatch},
		{"to_digest the record does not name", func(g *lineage.Graph, ev *lineage.Evidence) {
			g.Artifacts[1].AddDigest(other)
			ev.ToDigest = other
		}, ContentMismatch},
		{"the other end's digest", func(_ *lineage.Graph, ev *lineage.Evidence) { ev.FromDigest = ev.ToDigest }, ContentMismatch},
		{"no from_digest", func(_ *lineage.Graph, ev *lineage.Evidence) { ev.FromDigest = "" }, ContentMismatch},
		{"no to_digest", func(_ *lineage.Graph, ev *lineage.Evidence) { ev.ToDigest = "" }, ContentMismatch},
	} {
		g := clone(t, f.graph)
		k.edit(g, &g.Edges[ei].Evidence[vi])
		if got := finding(f.verify(t, g), ei, vi); got.Result != k.want || got.Discrepancy != (k.want != OK) {
			t.Errorf("%s: %s (%s), want %s", k.name, got.Result, got.Reason, k.want)
		}
	}
}

// TestSeveralResultsForOneEdge: a measurement is confirmed by the result
// that gives it, wherever it is in the report, and by none that differs in
// a field.
func TestSeveralResultsForOneEdge(t *testing.T) {
	f := newFixture(t, true)
	ei, vi := evidence(f.graph, "D", "M1", lineage.Influence)
	if ei < 0 {
		t.Fatal("no influence evidence")
	}
	rel := f.graph.Edges[ei].Relation
	f.write(t, "many.json", `{"version":"origin-trace/influence-report/v0","method":"m","measured_at":"2026-01-01T00:00:00Z","results":[
		{"from":"`+dD+`","to":"M1","score":0.1},
		{"from":"D","to":"`+dM1+`","relation":"`+rel+`","ref":"b","score":0.7,"stderr":0.01},
		{"from":"D","to":"M1","ref":"c","score":0.3}]}`)
	check := func(ref string, score float64, stderr *float64, method, at string) Result {
		g := clone(t, f.graph)
		g.Edges[ei].Evidence[vi] = lineage.Evidence{Type: lineage.Influence, Score: &score, StdErr: stderr, Method: method, Ref: ref,
			Source: "many.json", ClaimedAt: at, Verification: lineage.Unsigned}
		return finding(f.verify(t, g), ei, vi).Result
	}
	const at = "2026-01-01T00:00:00Z"
	for _, k := range []struct {
		name   string
		ref    string
		score  float64
		stderr *float64
		method string
		at     string
		ok     bool
	}{
		{"first", "many.json", 0.1, nil, "m", at, true},
		{"second", "b", 0.7, ptr(0.01), "m", at, true},
		{"third", "c", 0.3, nil, "m", at, true},
		{"score of another ref", "c", 0.7, ptr(0.01), "m", at, false},
		{"no stderr", "b", 0.7, nil, "m", at, false},
		{"other stderr", "b", 0.7, ptr(0.02), "m", at, false},
		{"other score", "b", 0.2, ptr(0.01), "m", at, false},
		{"other method", "b", 0.7, ptr(0.01), "n", at, false},
		{"other time", "b", 0.7, ptr(0.01), "m", "2026-01-02T00:00:00Z", false},
	} {
		if got := check(k.ref, k.score, k.stderr, k.method, k.at); (got == OK) != k.ok {
			t.Errorf("%s: %s, want ok %v", k.name, got, k.ok)
		}
	}
}
