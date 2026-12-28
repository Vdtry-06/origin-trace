package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestAdversarialUnverifiedLowScoreNotCleared: a low influence score that no
// trusted key signed (unverified, unknown_key, ...) cannot clear an artifact
// under a policy with require_verified. Without require_verified it clears,
// and the note says the clearance rests on an unverified measurement.
func TestAdversarialUnverifiedLowScoreNotCleared(t *testing.T) {
	low := 0.001
	for _, v := range []lineage.Verification{"", lineage.Unverified, lineage.Unsigned, lineage.UnknownKey,
		lineage.RevokedKey, lineage.InvalidSignature} {
		g := &lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset"}, {ID: "M", Kind: "model"}},
			Edges: []lineage.Edge{{From: "D", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Verification: lineage.SignatureValid, Signer: "ci"},
				{Type: lineage.Influence, Score: &low, Method: "ablation", Verification: v, Signer: "attacker"},
			}}},
			Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.1, ClearMargin: 0.01, RequireVerified: true}},
		}
		ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}
		if s := propStatuses(t, g, ev, ModeEvidence)["M"]; s != NeedsReview {
			t.Errorf("require_verified, influence %q: M is %s, want needs_review", v, s)
		}

		g.Policies[0].RequireVerified = false
		ix, _ := lineage.Build(g)
		rep, err := Analyze(ix, ev, Options{})
		if err != nil {
			t.Fatal(err)
		}
		f := rep.Results[0].Findings[0]
		switch {
		case v == lineage.InvalidSignature || v == lineage.UnknownKey || v == lineage.RevokedKey:
			// Checked, and not valid: in doubt (doubt).
			if f.Status != NeedsReview {
				t.Errorf("%s influence cleared M without require_verified: %s", v, f.Status)
			}
		case f.Status != Cleared || !strings.Contains(f.Reason(), "(unverified)"):
			t.Errorf("no require_verified, influence %q: %s %q, want cleared marked (unverified)", v, f.Status, f.Reason())
		}
	}
}
