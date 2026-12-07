package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// signedBuild is the evidence import intoto writes for one signed build;
// byName marks a record that names the input without a digest.
func signedBuild(ref string, byName bool) []lineage.Evidence {
	return []lineage.Evidence{
		{Type: lineage.Execution, Ref: ref, Verification: lineage.SignatureValid, Signer: "k", SourceDigest: "sha256:" + strings.Repeat("9", 64), ByName: byName},
		{Type: lineage.Integrity, Ref: ref, Verification: lineage.SignatureValid, Signer: "k", ToDigest: "sha256:" + strings.Repeat("1", 64), ByName: byName},
	}
}

// byNameGraph: a signed build of M names input D without a digest (its
// evidence is by_name), and input W with one.
func byNameGraph(extra ...lineage.Evidence) *lineage.Graph {
	return byNameGraphWith("built_from", extra...)
}

func byNameGraphWith(relation string, extra ...lineage.Evidence) *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "D", Kind: lineage.KindDataset, URI: "s3://b/d"},
			{ID: "W", Kind: lineage.KindDataset, Digests: lineage.DigestSet("sha256:" + strings.Repeat("2", 64))},
			{ID: "M", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:" + strings.Repeat("1", 64))},
			{ID: "X", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "D", To: "M", Relation: relation, Evidence: append(signedBuild("train", true), extra...)},
			{From: "W", To: "M", Relation: relation, Evidence: signedBuild("train", false)},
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

// TestByNameNeedsReviewAtMost (1.2): a valid signed build that names
// its input without a digest never makes the model affected, and nothing
// clears it; a digest makes it affected as before.
func TestByNameNeedsReviewAtMost(t *testing.T) {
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

// TestByNameCapIgnoresRelation: the cap follows the evidence, not the
// relation. The same records under another relation are capped; a
// built_from edge from an input without a digest whose evidence is not by
// name is not; a second record that binds the input lifts the cap.
func TestByNameCapIgnoresRelation(t *testing.T) {
	for _, rel := range []string{"built_from", "trained_on", "ns/job"} {
		if fs := byNameStatus(t, byNameGraphWith(rel), "D", Options{}); fs["M"].Status != NeedsReview {
			t.Errorf("relation %s: M %v, want needs_review", rel, fs["M"].Status)
		}
	}
	g := byNameGraph()
	g.Edges[0].Evidence = signedBuild("train", false)
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != Affected {
		t.Errorf("built_from without by_name evidence: M %v, want affected", fs["M"].Status)
	}
	g = byNameGraph()
	g.Edges[0].Evidence = append(g.Edges[0].Evidence, signedBuild("other", false)...)
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != Affected {
		t.Errorf("with a record that is not by name: M %v, want affected", fs["M"].Status)
	}
	// An invalid signature never counts, so it does not lift the cap.
	g = byNameGraph()
	bad := signedBuild("forged", false)
	for i := range bad {
		bad[i].Verification = lineage.InvalidSignature
	}
	g.Edges[0].Evidence = append(g.Edges[0].Evidence, bad...)
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != NeedsReview {
		t.Errorf("an invalid record lifted the cap: M %v", fs["M"].Status)
	}
}

// TestRemovingByNameRecordMayClear documents the exception to
// TestPropertyRemoveNonInfluenceEvidenceNeverAddsCleared: with the by_name
// records, a measurement below the threshold does not clear the edge (it
// is not known which content was measured); without them, the measurement
// alone clears it, as on any edge with only a measurement.
func TestRemovingByNameRecordMayClear(t *testing.T) {
	zero := 0.0
	g := byNameGraph(lineage.Evidence{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k", Method: "ablation", Score: &zero})
	g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != NeedsReview {
		t.Fatalf("with by_name records: M %v", fs["M"].Status)
	}
	g.Edges[0].Evidence = g.Edges[0].Evidence[2:]
	if fs := byNameStatus(t, g, "D", Options{}); fs["M"].Status != Cleared {
		t.Errorf("measurement alone: M %v, want cleared", fs["M"].Status)
	}
}
