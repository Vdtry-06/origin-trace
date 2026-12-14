package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Review of #78, round 2, F3: the by_name and outcome caps look only at
// the evidence decide counts. Evidence the decision ignores (not valid for
// the edge, not accepted, not verified when required), and declared
// evidence, neither set nor lift them; only an execution or integrity
// record binding the input by digest (or of a completed run) lifts them.

var digM = "sha256:" + strings.Repeat("1", 64)

// capGraph: T -[built_from]-> M with evs; policy p, when given, on T.
func capGraph(p *lineage.Policy, evs ...lineage.Evidence) *lineage.Graph {
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "T", Kind: lineage.KindDataset, URI: "s3://b/t"},
			{ID: "M", Kind: lineage.KindModel, Digests: lineage.DigestSet(digM)},
		},
		Edges: []lineage.Edge{{From: "T", To: "M", Relation: "built_from", Evidence: evs}},
	}
	if p != nil {
		p.ID, p.Source = "p", "T"
		g.Policies = []lineage.Policy{*p}
	}
	return g
}

// capStatus is M's finding for an event on T. Validation rejects a
// mismatched integrity record; the index is used anyway, as Analyze must
// not depend on validation to ignore it.
func capStatus(t *testing.T, g *lineage.Graph) Finding {
	t.Helper()
	ix, _ := lineage.Build(g)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Results[0].Findings {
		if f.Artifact == "M" {
			return f
		}
	}
	t.Fatal("M not reached")
	return Finding{}
}

func TestCapsCountOnlyCountedEvidence(t *testing.T) {
	byNameExec := lineage.Evidence{Type: lineage.Execution, Ref: "b", Verification: lineage.SignatureValid, Signer: "k", ByName: true}
	byNameInteg := lineage.Evidence{Type: lineage.Integrity, Ref: "b", Verification: lineage.SignatureValid, Signer: "k", ToDigest: digM, ByName: true}
	declared := lineage.Evidence{Type: lineage.Declared, Ref: "note"}
	failed := lineage.Evidence{Type: lineage.Execution, Ref: "r", Verification: lineage.Unsigned, Outcome: lineage.OutcomeFailed}
	use := lineage.TriggerUse
	execInteg := &lineage.Policy{Trigger: use, AcceptEvidence: []lineage.EvidenceType{lineage.Execution, lineage.Integrity}}
	onlyInfl := &lineage.Policy{Trigger: lineage.TriggerInfluence, Threshold: 0.05, AcceptEvidence: []lineage.EvidenceType{lineage.Influence}}
	verifiedInfl := &lineage.Policy{Trigger: lineage.TriggerInfluence, Threshold: 0.05, RequireVerified: true}
	invalidByName := lineage.Evidence{Type: lineage.Execution, Ref: "b", Verification: lineage.InvalidSignature, Signer: "k", ByName: true}
	invalidFailed := lineage.Evidence{Type: lineage.Execution, Ref: "r", Verification: lineage.InvalidSignature, Signer: "k", Outcome: lineage.OutcomeFailed}
	unsignedByName := lineage.Evidence{Type: lineage.Execution, Ref: "b", Verification: lineage.Unsigned, ByName: true}
	measured := func(score float64, v lineage.Verification) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Ref: "m", Score: &score, Method: "ablation", Verification: v, Signer: "k"}
	}

	cases := []struct {
		name   string
		g      *lineage.Graph
		want   Status
		reason string
	}{
		// Reviewer case 1: declared next to by_name records.
		{"by_name+declared, default policy", capGraph(nil, byNameExec, byNameInteg, declared), NeedsReview, "input named without a digest"},
		{"by_name+declared, accept execution,integrity", capGraph(execInteg, byNameExec, byNameInteg, declared), NeedsReview, "input named without a digest"},
		// Reviewer case 2: declared next to a failed run.
		{"failed+declared", capGraph(nil, failed, declared), NeedsReview, "outcome failed"},
		// Reviewer case 3: an integrity record whose from_digest does not
		// match T is not valid for the edge (validation reports it as an
		// error), so it does not lift the cap.
		{"by_name+wrong from_digest", capGraph(nil, byNameExec, lineage.Evidence{Type: lineage.Integrity, Ref: "x", FromDigest: "sha256:" + strings.Repeat("7", 64), ToDigest: digM}), NeedsReview, "input named without a digest"},
		// An unsigned digest-bound record does not lift the cap when the
		// policy requires verified evidence.
		{"by_name+unsigned digest record, require_verified", capGraph(&lineage.Policy{Trigger: use, RequireVerified: true}, byNameExec, lineage.Evidence{Type: lineage.Execution, Ref: "u", Verification: lineage.Unsigned}), NeedsReview, "input named without a digest"},
		// A completed run counted by the policy lifts the outcome cap.
		{"failed+completed", capGraph(nil, failed, lineage.Evidence{Type: lineage.Execution, Ref: "ok", Verification: lineage.Unsigned}), Affected, ""},
		// A counted digest-bound record lifts the by_name cap.
		{"by_name+digest record", capGraph(nil, byNameExec, lineage.Evidence{Type: lineage.Execution, Ref: "d", Verification: lineage.SignatureValid, Signer: "k"}), Affected, ""},
		// declared alone: no cap, as before.
		{"declared only", capGraph(nil, declared), Affected, ""},

		// Review of #78, round 3, P1: a cap is set by kept evidence even
		// when the policy does not count it; only lifting reads counted
		// evidence. by_name blocks cleared too.
		{"by_name, accept influence, influence 0.01", capGraph(onlyInfl, byNameExec, byNameInteg, measured(0.01, lineage.SignatureValid)), NeedsReview, "input named without a digest"},
		{"by_name unsigned, require_verified, signed influence 0.01", capGraph(verifiedInfl, unsignedByName, measured(0.01, lineage.SignatureValid)), NeedsReview, "input named without a digest"},
		// The outcome cap blocks affected, not cleared (a measurement of
		// the output still measures the input's influence).
		{"failed, accept influence, influence 0.9", capGraph(onlyInfl, failed, measured(0.9, lineage.SignatureValid)), NeedsReview, "outcome failed"},
		{"failed, accept influence, influence 0.01", capGraph(onlyInfl, failed, measured(0.01, lineage.SignatureValid)), Cleared, ""},
		{"failed unsigned, require_verified, signed influence 0.9", capGraph(verifiedInfl, failed, measured(0.9, lineage.SignatureValid)), NeedsReview, "outcome failed"},
		{"failed unsigned, require_verified, signed influence 0.01", capGraph(verifiedInfl, failed, measured(0.01, lineage.SignatureValid)), Cleared, ""},

		// Round 3, P5: a record of a run that did not complete does not
		// lift by_name, even when it binds the input by digest; so the
		// measurement does not clear.
		{"by_name+failed digest record, influence 0.01", capGraph(&lineage.Policy{Trigger: lineage.TriggerInfluence, Threshold: 0.05}, byNameExec, failed, measured(0.01, lineage.SignatureValid)), NeedsReview, "input named without a digest"},
		{"by_name+failed digest record", capGraph(nil, byNameExec, failed), NeedsReview, "input named without a digest"},

		// Final review of #78: a by_name record with an invalid signature
		// (impact -reverify, source replaced) still blocks cleared, never
		// blocks affected, and never lifts a cap. An invalid outcome record
		// is inert: a valid one does not block cleared either.
		{"by_name invalid, influence 0.01", capGraph(onlyInfl, invalidByName, measured(0.01, lineage.SignatureValid)), NeedsReview, "invalid signature names the input without a digest"},
		{"failed invalid, influence 0.01", capGraph(onlyInfl, invalidFailed, measured(0.01, lineage.SignatureValid)), Cleared, ""},
		{"declared+by_name invalid", capGraph(nil, declared, invalidByName), Affected, ""},
		{"by_name+invalid digest record", capGraph(nil, byNameExec, lineage.Evidence{Type: lineage.Execution, Ref: "d", Verification: lineage.InvalidSignature, Signer: "k"}), NeedsReview, "input named without a digest"},
	}
	for _, c := range cases {
		f := capStatus(t, c.g)
		if f.Status != c.want || !strings.Contains(f.Reason(), c.reason) {
			t.Errorf("%s: M %s (%s), want %s with %q", c.name, f.Status, f.Reason(), c.want, c.reason)
		}
	}
}
