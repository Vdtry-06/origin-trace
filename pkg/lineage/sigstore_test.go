package lineage

import (
	"encoding/json"
	"strings"
	"testing"
)

func sigstoreGraph(ev Evidence) *Graph {
	return &Graph{Version: "origin-trace/v0",
		Artifacts: []Artifact{{ID: "d", Kind: "dataset"}, {ID: "m", Kind: "model"}},
		Edges:     []Edge{{From: "d", To: "m", Relation: "trained_on", Evidence: []Evidence{ev}}}}
}

func TestSigstoreFieldsValidate(t *testing.T) {
	ok := &Checks{Signature: CheckValid, Identity: CheckTrusted}
	for _, c := range []struct {
		name string
		ev   Evidence
		want string // "" valid
	}{
		{"valid keyless", Evidence{Type: Execution, Verification: SignatureValid, Checks: ok, SignedAt: "2026-12-02T03:16:30Z"}, ""},
		{"revoked now", Evidence{Type: Execution, Verification: ValidAtSigningRevokedNow,
			Checks: &Checks{Signature: CheckValid, Identity: CheckRevoked}, SignedAt: "2026-12-02T03:16:30Z"}, ""},
		{"identity mismatch", Evidence{Type: Execution, Verification: IdentityMismatch,
			Checks: &Checks{Signature: CheckValid, Identity: CheckUntrusted}}, ""},
		{"no timestamp", Evidence{Type: Execution, Verification: InvalidSignature, Checks: &Checks{Signature: CheckNoTimestamp}}, ""},

		{"bad signed_at", Evidence{Type: Execution, Verification: SignatureValid, Checks: ok, SignedAt: "yesterday"}, "signed_at"},
		{"bad signature check", Evidence{Type: Execution, Checks: &Checks{Signature: "maybe"}}, "checks.signature"},
		{"identity without signature", Evidence{Type: Execution, Checks: &Checks{Signature: CheckInvalid, Identity: CheckTrusted}}, "checks.identity"},
		{"bad identity check", Evidence{Type: Execution, Checks: &Checks{Signature: CheckValid, Identity: "friend"}}, "checks.identity"},
		{"mismatch without checks", Evidence{Type: Execution, Verification: IdentityMismatch}, "without checks"},
		{"revoked now without signed_at", Evidence{Type: Execution, Verification: ValidAtSigningRevokedNow,
			Checks: &Checks{Signature: CheckValid, Identity: CheckRevoked}}, "without signed_at"},
		{"unknown status", Evidence{Type: Execution, Verification: "valid_maybe"}, "unknown verification"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, issues := Build(sigstoreGraph(c.ev))
			var errs []string
			for _, i := range issues {
				if i.Severity == "error" {
					errs = append(errs, i.Message)
				}
			}
			got := strings.Join(errs, "; ")
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("errors %q, want %q", got, c.want)
			}
		})
	}
}

// The new fields are omitted when empty, so graphs without them are
// written byte for byte as before.
func TestSigstoreFieldsOmitted(t *testing.T) {
	b, err := json.Marshal(sigstoreGraph(Evidence{Type: Execution, Verification: SignatureValid}))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"checks", "signed_at", "accept_signed_before_revocation"} {
		if strings.Contains(string(b), f) {
			t.Errorf("%s written when empty: %s", f, b)
		}
	}
}

func TestRecordPath(t *testing.T) {
	for _, c := range []struct {
		ev   Evidence
		want string
	}{
		{Evidence{Type: Execution, Source: "a.intoto.jsonl"}, "a.intoto.jsonl"},
		{Evidence{Type: Influence, Source: "r.json"}, "r.json"},
		{Evidence{Type: Integrity, Ref: "old/att.jsonl"}, "old/att.jsonl"}, // before source existed
		{Evidence{Type: Integrity, Ref: "old/att.jsonl", SourceDigest: "sha256:aa"}, ""},
		{Evidence{Type: Influence, Ref: "r.json"}, ""},
		{Evidence{Type: Execution, Ref: "run-1234"}, ""},
		{Evidence{Type: Execution, Source: "https://example.com/a.jsonl"}, ""},
		{Evidence{Type: Execution, Ref: "https://example.com/a.jsonl"}, ""},
		{Evidence{Type: Declared, Source: "a.json"}, ""},
		{Evidence{Type: Execution}, ""},
	} {
		if got := c.ev.RecordPath(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.ev, got, c.want)
		}
	}
}
