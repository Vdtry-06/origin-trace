package impact

import (
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestClearMarginAndStdErr(t *testing.T) {
	f := func(x float64) *float64 { return &x }
	m := func(score float64, se *float64) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Score: f(score), StdErr: se, Method: "ablation", Verification: lineage.SignatureValid}
	}
	cases := []struct {
		name   string
		margin float64
		ev     []lineage.Evidence
		want   Status
		note   string
	}{
		{"no margin, just below", 0, []lineage.Evidence{m(0.099, nil)}, Cleared, "influence 0.099 < threshold 0.1"},
		{"stderr 0 behaves as no margin", 0, []lineage.Evidence{m(0.099, f(0))}, Cleared, "influence 0.099 < threshold 0.1"},
		{"at threshold is affected", 0.05, []lineage.Evidence{m(0.1, nil)}, Affected, "influence 0.1 >= threshold 0.1"},
		{"margin clears", 0.05, []lineage.Evidence{m(0.04, nil)}, Cleared, "influence 0.04 + margin 0.05 < threshold 0.1"},
		{"score + margin == threshold is review", 0.05, []lineage.Evidence{m(0.05, nil)}, NeedsReview,
			"influence 0.05 + margin 0.05 >= threshold 0.1: too close to clear"},
		{"inside margin is review", 0.05, []lineage.Evidence{m(0.07, nil)}, NeedsReview,
			"influence 0.07 + margin 0.05 >= threshold 0.1: too close to clear"},
		{"2*stderr wins over a smaller margin", 0.02, []lineage.Evidence{m(0.05, f(0.03))}, NeedsReview,
			"influence 0.05 + margin 0.06 >= threshold 0.1: too close to clear"},
		{"2*stderr clears when far enough", 0.02, []lineage.Evidence{m(0.02, f(0.03))}, Cleared,
			"influence 0.02 + margin 0.06 < threshold 0.1"},
		{"margin wins over a smaller 2*stderr", 0.05, []lineage.Evidence{m(0.06, f(0.01))}, NeedsReview,
			"influence 0.06 + margin 0.05 >= threshold 0.1: too close to clear"},
		// The highest score is 0.03 (tight), but a lower, uncertain measurement
		// could still be above the threshold: not cleared.
		{"any uncertain measurement blocks clearing", 0, []lineage.Evidence{m(0.03, f(0.001)), m(0.01, f(0.05))}, NeedsReview,
			"influence 0.01 + margin 0.1 >= threshold 0.1: too close to clear"},
		{"unverified clearance keeps its mark", 0.02, []lineage.Evidence{{Type: lineage.Influence, Score: f(0.01), Method: "ablation"}}, Cleared,
			"influence 0.01 + margin 0.02 < threshold 0.1 (unverified)"},
	}
	for _, c := range cases {
		g := &lineage.Graph{
			Version:   lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "X"}},
			Edges:     []lineage.Edge{{From: "S", To: "X", Relation: "r", Evidence: c.ev}},
			Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.1,
				ClearMargin: c.margin, InfluenceMethods: []string{"ablation"}}},
		}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", c.name, issues)
		}
		rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
		r := rep.Results[0]
		if got := statuses(r)["X"]; got != c.want || reason(r, "X") != c.note {
			t.Errorf("%s: %s %q, want %s %q", c.name, got, reason(r, "X"), c.want, c.note)
		}
	}
}
