package lineage

import (
	"errors"
	"strings"
	"testing"
)

func TestParseUnknownFieldSaysUpgrade(t *testing.T) {
	_, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"dataset","digests":{}}],"edges":[]}`))
	if err == nil || !strings.Contains(err.Error(), `field "digests" is not known to this release`) || !strings.Contains(err.Error(), NewerHint) {
		t.Fatalf("err %v", err)
	}
	// Other decode errors are left as they are.
	_, err = Parse([]byte(`{"version": 1}`))
	if err == nil || strings.Contains(err.Error(), NewerHint) {
		t.Fatalf("err %v", err)
	}
	if UnknownField(nil) != nil {
		t.Error("UnknownField(nil) != nil")
	}
	other := errors.New("x")
	if UnknownField(other) != other {
		t.Error("UnknownField changed another error")
	}
}

// TestUnknownValuesSayUpgrade: a value of an enumerated field that this
// release does not know is an error that says to upgrade.
func TestUnknownValuesSayUpgrade(t *testing.T) {
	for name, c := range map[string]struct {
		ev     Evidence
		policy *Policy
	}{
		"evidence type":    {ev: Evidence{Type: "attested"}},
		"verification":     {ev: Evidence{Type: Execution, Verification: "valid_somehow"}},
		"outcome":          {ev: Evidence{Type: Execution, Outcome: "paused"}},
		"checks.signature": {ev: Evidence{Type: Execution, Checks: &Checks{Signature: "partial"}}},
		"checks.identity":  {ev: Evidence{Type: Execution, Checks: &Checks{Signature: CheckValid, Identity: "pinned"}}},
		"trigger":          {ev: Evidence{Type: Execution}, policy: &Policy{ID: "p", Source: "a", Trigger: "export"}},
		"accept_evidence":  {ev: Evidence{Type: Execution}, policy: &Policy{ID: "p", Source: "a", Trigger: TriggerUse, AcceptEvidence: []EvidenceType{"attested"}}},
	} {
		g := &Graph{Version: Version,
			Artifacts: []Artifact{{ID: "a", Kind: KindDataset}, {ID: "b", Kind: KindModel}},
			Edges:     []Edge{{From: "a", To: "b", Relation: "r", Evidence: []Evidence{c.ev}}}}
		if c.policy != nil {
			g.Policies = []Policy{*c.policy}
		}
		_, issues := Build(g)
		found := false
		for _, is := range issues {
			if is.Severity == "error" && strings.Contains(is.Message, NewerHint) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no error that says to upgrade: %v", name, issues)
		}
	}
}
