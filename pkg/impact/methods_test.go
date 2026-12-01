package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestInfluenceMethodsFilterScores(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	infl := func(s float64, method string) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Score: score(s), Method: method}
	}
	g := &lineage.Graph{
		Version:   lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}, {ID: "B"}, {ID: "C"}},
		Edges: []lineage.Edge{
			// High score from another method must not make A affected.
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{infl(0.01, "ablation-retrain"), infl(0.9, "teacher-agreement")}},
			// Only another method: nothing to compare with the threshold.
			{From: "S", To: "B", Relation: "r", Evidence: []lineage.Evidence{infl(0.9, "teacher-agreement"), {Type: lineage.Declared}}},
			// The listed method decides.
			{From: "S", To: "C", Relation: "r", Evidence: []lineage.Evidence{infl(0.2, "ablation-retrain"), infl(0.0, "tracin")}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.05,
			InfluenceMethods: []string{"ablation-retrain"}}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	r := rep.Results[0]
	check(t, statuses(r), map[string]Status{"A": Cleared, "B": NeedsReview, "C": Affected})
	if got := reason(r, "A"); !strings.HasPrefix(got, "influence 0.01 < threshold 0.05") {
		t.Errorf("A reason %q", got)
	}
	if got := reason(r, "B"); got != "influence measured only by [teacher-agreement], not in influence_methods [ablation-retrain]" {
		t.Errorf("B reason %q", got)
	}

	// Without influence_methods every method counts: the 0.9 makes A affected.
	g.Policies[0].InfluenceMethods = nil
	ix, _ = lineage.Build(g)
	rep = analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	check(t, statuses(rep.Results[0]), map[string]Status{"A": Affected, "B": Affected, "C": Affected})

	// Only an unlisted method and nothing else accepted.
	only := &lineage.Graph{
		Version:   lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "X"}},
		Edges:     []lineage.Edge{{From: "S", To: "X", Relation: "r", Evidence: []lineage.Evidence{infl(0.9, "")}}},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.05,
			AcceptEvidence: []lineage.EvidenceType{lineage.Influence}, InfluenceMethods: []string{"ablation-retrain"}}},
	}
	ix, _ = lineage.Build(only)
	rep = analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	if got := reason(rep.Results[0], "X"); !strings.Contains(got, "[(no method)]") {
		t.Errorf("X reason %q", got)
	}
}
