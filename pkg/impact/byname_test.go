package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// byNameGraph: a signed build of M names input D without a digest (a
// built_from edge from an artifact without one), and input W with one.
func byNameGraph(extra ...lineage.Evidence) *lineage.Graph {
	signed := []lineage.Evidence{
		{Type: lineage.Execution, Ref: "train", Verification: lineage.SignatureValid, Signer: "k", SourceDigest: "sha256:" + strings.Repeat("9", 64)},
		{Type: lineage.Integrity, Ref: "train", Verification: lineage.SignatureValid, Signer: "k", ToDigest: "sha256:" + strings.Repeat("1", 64)},
	}
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "D", Kind: lineage.KindDataset, URI: "s3://b/d"},
			{ID: "W", Kind: lineage.KindDataset, Digest: "sha256:" + strings.Repeat("2", 64)},
			{ID: "M", Kind: lineage.KindModel, Digest: "sha256:" + strings.Repeat("1", 64)},
			{ID: "X", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "D", To: "M", Relation: lineage.RelationBuiltFrom, Evidence: append(signed, extra...)},
			{From: "W", To: "M", Relation: lineage.RelationBuiltFrom, Evidence: signed},
			{From: "M", To: "X", Relation: "serves", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "deploy"}}},
		},
	}
}

func byNameStatus(t *testing.T, g *lineage.Graph, target string, opt Options) map[string]Finding {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}, opt)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Finding{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f
	}
	return out
}

// TestInputByNameNeedsReviewAtMost (1.2): a valid signed build that names
// its input without a digest never makes the model affected, and nothing
// clears it; a digest makes it affected as before.
func TestInputByNameNeedsReviewAtMost(t *testing.T) {
	fs := byNameStatus(t, byNameGraph(), "D", Options{})
	if fs["M"].Status != NeedsReview || fs["X"].Status != NeedsReview {
		t.Fatalf("event on D: M %v, X %v", fs["M"].Status, fs["X"].Status)
	}
	if r := fs["M"].Reason(); !strings.Contains(r, "input named without a digest (by table name or uri), so needs_review at most and never cleared") {
		t.Errorf("reason %q", r)
	}
	if fs := byNameStatus(t, byNameGraph(), "W", Options{}); fs["M"].Status != Affected {
		t.Errorf("event on W (by digest): M %v", fs["M"].Status)
	}

	// An influence measurement below the threshold does not clear it.
	zero := 0.0
	g := byNameGraph(lineage.Evidence{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k", Method: "ablation", Score: &zero})
	g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != NeedsReview {
		t.Errorf("influence below the threshold: M %v, want needs_review", fs["M"].Status)
	}

	// Ancestry mode reports every descendant affected, as always.
	if fs := byNameStatus(t, byNameGraph(), "D", Options{Mode: ModeAncestry}); fs["M"].Status != Affected {
		t.Errorf("ancestry: M %v", fs["M"].Status)
	}
}
