package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// outcomeGraph: D -> O, recorded by the given evidence, and O -> M by a
// completed run.
func outcomeGraph(evs ...lineage.Evidence) *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "D", Kind: lineage.KindDataset}, {ID: "O", Kind: lineage.KindDataset}, {ID: "M", Kind: lineage.KindModel}},
		Edges: []lineage.Edge{
			{From: "D", To: "O", Relation: "job", Evidence: evs},
			{From: "O", To: "M", Relation: "train", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "r2", Verification: lineage.Unsigned}}},
		}}
}

func run(ref string, o lineage.Outcome) lineage.Evidence {
	return lineage.Evidence{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned, Outcome: o}
}

// TestRunNotCompleteNeedsReviewAtMost (1.5): an edge recorded only by runs
// that did not complete is needs_review at most; one completed run makes it
// affected again; an influence measurement may still clear it; evidence
// with an invalid signature changes nothing.
func TestRunNotCompleteNeedsReviewAtMost(t *testing.T) {
	fs := byNameStatus(t, outcomeGraph(run("r1", lineage.OutcomeFailed), run("r3", lineage.OutcomeNoEnd)), "D", Options{})
	if fs["O"].Status != NeedsReview || fs["M"].Status != NeedsReview {
		t.Fatalf("O %v, M %v", fs["O"].Status, fs["M"].Status)
	}
	if r := fs["O"].Reason(); !strings.Contains(r, "recorded only by runs that did not complete (outcome failed,no_end), so needs_review at most") {
		t.Errorf("reason %q", r)
	}

	if fs := byNameStatus(t, outcomeGraph(run("r1", lineage.OutcomeFailed), run("r0", "")), "D", Options{}); fs["O"].Status != Affected {
		t.Errorf("with a completed run: O %v", fs["O"].Status)
	}

	invalid := lineage.Evidence{Type: lineage.Execution, Ref: "x", Verification: lineage.InvalidSignature, Signer: "k"}
	if fs := byNameStatus(t, outcomeGraph(run("r1", lineage.OutcomeFailed), invalid), "D", Options{}); fs["O"].Status != NeedsReview {
		t.Errorf("an invalid signature lifted the cap: O %v", fs["O"].Status)
	}

	zero := 0.0
	g := outcomeGraph(run("r1", lineage.OutcomeFailed),
		lineage.Evidence{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k", Method: "ablation", Score: &zero})
	g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}
	if fs := byNameStatus(t, g, "D", Options{}); fs["O"].Status != Cleared {
		t.Errorf("a measurement below the threshold: O %v, want cleared", fs["O"].Status)
	}

	if fs := byNameStatus(t, outcomeGraph(run("r1", lineage.OutcomeAborted)), "D", Options{Mode: ModeAncestry}); fs["O"].Status != Affected {
		t.Errorf("ancestry: O %v", fs["O"].Status)
	}
}
