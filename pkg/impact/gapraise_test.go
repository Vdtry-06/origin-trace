package impact

import (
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
