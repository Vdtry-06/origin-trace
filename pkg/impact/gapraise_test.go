package impact

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// gapRaisesClearedGraph is the smallest case of seed 6021 of
// TestPropertyGapLeverageScoped. Under an influence trigger that requires
// verified evidence, report r1 is not verified: S -> A is needs_review (r1
// alone), and B -> M is cleared by the valid measurement of r2 (0.05),
// since r1's 0.83 does not count. M is needs_review only through A. Signing
// r1 clears S -> A, so A is cleared; but it also raises B -> M to affected,
// and B is needs_review, so M stays needs_review through B.
func gapRaisesClearedGraph() *lineage.Graph {
	f := func(x float64) *float64 { return &x }
	m := func(ref string, score float64, v lineage.Verification) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Ref: ref, Method: "ablation", Score: f(score), Verification: v}
	}
	decl := []lineage.Evidence{{Type: lineage.Declared, Verification: lineage.SignatureValid}}
	var arts []lineage.Artifact
	for _, id := range []string{"S", "A", "B", "M"} {
		arts = append(arts, lineage.Artifact{ID: id, Kind: lineage.KindDataset})
	}
	return &lineage.Graph{Version: lineage.Version, Artifacts: arts,
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{m("r1", 0.1, lineage.UnknownKey)}},
			{From: "A", To: "M", Relation: "r", Evidence: decl},
			{From: "S", To: "B", Relation: "r", Evidence: decl},
			{From: "B", To: "M", Relation: "r", Evidence: []lineage.Evidence{m("r2", 0.05, lineage.SignatureValid), m("r1", 0.9, lineage.UnknownKey)}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true}},
	}
}

// A fill that clears one path to a finding and raises a cleared edge on
// another settles only what impact on the filled graph settles: here A,
// not M.
func TestGapFillRaisesClearedEdge(t *testing.T) {
	g := gapRaisesClearedGraph()
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}
	before, _ := statusesOf(t, g, ev)
	if before["A"] != NeedsReview || before["B"] != NeedsReview || before["M"] != NeedsReview {
		t.Fatalf("before %v", before)
	}
	gc := gapsOf(t, g, ev, 0)
	var r1 *Gap
	for _, x := range gc.r.all {
		if x.Kind == GapUnverified && x.ref == "r1" {
			r1 = x
		}
	}
	if r1 == nil {
		t.Fatal("no unverified gap of r1")
	}
	after, _ := statusesOf(t, applyGaps(t, gc.a, g, []*Gap{r1}), ev)
	if after["A"] != Cleared || after["M"] != NeedsReview {
		t.Fatalf("filled graph %v", after)
	}
	if !slices.Equal(sorted(r1.Findings), []string{"A"}) || r1.confirmed != 1 {
		t.Errorf("predicted %d %v, the filled graph settles [A]", r1.confirmed, r1.Findings)
	}
}

// Seed 27068 of TestPropertyGapLeverageExhaustive, the same fault as #140:
// signing report r3 was predicted to settle N02 and N06, and the filled
// graph settles N02. The case is kept as a fixture (testdata), so that a
// change to the case generator does not change it.
func TestGapLeverageSeed27068(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-27068.json")
}

// Seed 6021 of TestPropertyGapLeverageScoped, where #140 was found, with
// the case generator of the two_versions cap: its case and the scopes of
// its trust root, kept as a fixture.
func TestGapLeverageSeed6021(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-6021.json")
}

// checkLeverageFixture runs checkLeverage on a case kept in testdata: a
// graph, an event and, when set, the scopes of keys k1 and k2.
func checkLeverageFixture(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Graph  *lineage.Graph            `json:"graph"`
		Event  lineage.Event             `json:"event"`
		Scopes map[string]map[string]any `json:"scopes"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.Scopes != nil {
		gapTrust, _ = scopeRoots(t, c.Scopes)
		defer func() { gapTrust = nil }()
	}
	var stats [3]int
	if msg := checkLeverage(t, &stats, &propCase{g: c.Graph, event: c.Event}); msg != "" {
		t.Error(msg)
	}
	if stats[0] == 0 {
		t.Error("no gap checked")
	}
}

// Seeds 42905 and 84506 of TestPropertyGapLeverageExhaustive, with the case
// generator before the two_versions cap (#142): a by_name gap whose group
// sits on a version in the graph and the version_unknown gap of that
// version both settled the same finding either way. In 42905 the
// version_unknown gap copies the run's read and the writer's write, so
// the by_name gap is no longer raised. In 84506 the writer has only an
// integrity record, which it does not copy: both stay, one question.
func TestGapLeverageSeed42905(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-42905.json")
}

func TestGapLeverageSeed84506(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-84506.json")
}

// Seed 534104 of TestPropertyGapLeverageExhaustive (review of #142): run r1
// reads table N01 by name into N04, and N01's version N06 normally into
// N02. Copying r1's read of N02 into N06 -> N02 closes a cycle, so the
// version_unknown gap of N06 copies none of r1's records: it does not ask
// whether r1 read N06, and the by_name gap stays, settling N04.
func TestGapLeverageSeed534104(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-534104.json")
	b := byNameOf(t, "testdata/gaps-seed-534104.json", "r1", "N01")
	if b == nil || !slices.Equal(b.Findings, []string{"N04"}) {
		t.Errorf("by_name gap of r1: %+v", b)
	}
}

// Seed 9190 of TestPropertyGapLeverageScoped (review of #142): the writer
// of table N07 has only an integrity record, which the version_unknown
// gap of N07's version N02 does not copy; that gap does not ask for the
// writer's record, and the by_name gap stays, settling N09.
func TestGapLeverageSeed9190(t *testing.T) {
	checkLeverageFixture(t, "testdata/gaps-seed-9190.json")
	b := byNameOf(t, "testdata/gaps-seed-9190.json", "r2", "N07")
	if b == nil || !slices.Equal(b.Findings, []string{"N09"}) {
		t.Errorf("by_name gap of r2: %+v", b)
	}
}

// byNameOf returns the by_name gap of run ref reading input in the case
// kept at path, nil if it is not raised.
func byNameOf(t *testing.T, path, ref, input string) *Gap {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Graph  *lineage.Graph            `json:"graph"`
		Event  lineage.Event             `json:"event"`
		Scopes map[string]map[string]any `json:"scopes"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.Scopes != nil {
		gapTrust, _ = scopeRoots(t, c.Scopes)
		defer func() { gapTrust = nil }()
	}
	for _, g := range gapsOf(t, c.Graph, c.Event, 0).r.all {
		if g.Kind == GapByName && g.ref == ref && g.input == input {
			return g
		}
	}
	return nil
}
