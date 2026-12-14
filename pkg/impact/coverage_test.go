package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestClearedCaveat(t *testing.T) {
	f := func(x float64) *float64 { return &x }
	low := func() []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Influence, Score: f(0.0), Method: "ablation", Verification: lineage.SignatureValid}}
	}
	// S -> A (measured low, complete); S -> B (measured low) and S -> X -> B
	// where S -> X is declared-only and X has no digest; S -> C measured low
	// but C has no digest.
	g := &lineage.Graph{
		Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S", Digests: lineage.DigestSet("sha256:01")}, {ID: "A", Digests: lineage.DigestSet("sha256:02")}, {ID: "B", Digests: lineage.DigestSet("sha256:03")},
			{ID: "X"}, {ID: "C"}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: low()},
			{From: "S", To: "B", Relation: "r", Evidence: low()},
			{From: "S", To: "X", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
			{From: "X", To: "B", Relation: "r", Evidence: low()},
			{From: "S", To: "C", Relation: "r", Evidence: low()},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.1, ClearMargin: 0.02}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	r := rep.Results[0]
	// Statuses are unchanged by caveats: X is needs_review (declared only), the rest cleared.
	check(t, statuses(r), map[string]Status{"A": Cleared, "B": Cleared, "C": Cleared, "X": NeedsReview})
	caveat := map[string]string{}
	for _, fd := range r.Findings {
		caveat[fd.Artifact] = fd.Caveat
	}
	if caveat["A"] != "" {
		t.Errorf("A has complete evidence, caveat %q", caveat["A"])
	}
	// B is cleared on the printed path S -> B, but another path crosses S -> X.
	if want := "cleared within an incompletely evidenced graph: 1 declared-only edge (S -[r]-> X), 1 artifact without digest (X)"; caveat["B"] != want {
		t.Errorf("B caveat %q, want %q", caveat["B"], want)
	}
	if want := "cleared within an incompletely evidenced graph: 1 artifact without digest (C)"; caveat["C"] != want {
		t.Errorf("C caveat %q", caveat["C"])
	}
	if caveat["X"] != "" {
		t.Errorf("only cleared findings get a caveat, X has %q", caveat["X"])
	}
	if got := shortList([]string{"a", "b", "c", "d", "e"}, 3); got != "a, b, c and 2 more" {
		t.Errorf("shortList %q", got)
	}
}

func TestOrphanModelNote(t *testing.T) {
	g := &lineage.Graph{
		Version:   lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset"}, {ID: "M", Kind: "model"}, {ID: "O", Kind: "model"}, {ID: "App", Kind: "application"}},
		Edges:     []lineage.Edge{{From: "D", To: "M", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}}},
	}
	ix, _ := lineage.Build(g)
	for _, ev := range []lineage.Event{{Type: lineage.DatasetRightRevoked, Target: "D"}, {Type: lineage.KeyRevoked, Target: "k"}} {
		rep := analyze(t, ix, ev, nil)
		if len(rep.Notes) == 0 || rep.Notes[0] != "1 model has no recorded inputs and cannot be evaluated: O" {
			t.Errorf("%s notes %v", ev.Type, rep.Notes)
		}
	}

	// The model-lineage example: M0 and M3 are base models with no recorded inputs.
	rep := analyze(t, mustIndex(t, example), lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, nil)
	if rep.Notes[0] != "2 models have no recorded inputs and cannot be evaluated: M0, M3" {
		t.Errorf("example notes %v", rep.Notes)
	}
	for _, r := range rep.Results {
		for _, fd := range r.Findings {
			if fd.Caveat != "" {
				t.Errorf("example %s %s: unexpected caveat %q", r.Policy.ID, fd.Artifact, fd.Caveat)
			}
		}
	}

	// No orphan: no note.
	g.Artifacts = g.Artifacts[:2]
	ix, _ = lineage.Build(g)
	for _, n := range analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, nil).Notes {
		if strings.Contains(n, "no recorded inputs") {
			t.Errorf("unexpected note %q", n)
		}
	}
}
