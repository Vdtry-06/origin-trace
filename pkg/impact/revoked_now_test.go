package impact

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// revokedRoot has key "ci" revoked at 2026-11-01 for reason ("" for none),
// or trusted when reason is "trusted".
func revokedRoot(t *testing.T, reason string) *trust.Root {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	k := map[string]string{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	if reason == "trusted" {
		k["status"] = "trusted"
	} else {
		k["status"], k["revoked_at"] = "revoked", "2026-11-01T00:00:00Z"
		if reason != "" {
			k["revocation_reason"] = reason
		}
	}
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{k}})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestSignedBeforeRevocation: valid_at_signing_revoked_now counts as valid
// only when the policy accepts it AND the key was rotated, never when the
// signing time is unverified (claimed_at) or missing.
func TestSignedBeforeRevocation(t *testing.T) {
	checked := &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted}
	revokedChecks := &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}
	before := lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid,
		Checks: checked, SignedAt: "2026-10-15T00:00:00Z"}
	for _, c := range []struct {
		name   string
		ev     lineage.Evidence
		root   string // revocation reason, "trusted", or "none" for no trust root
		accept bool
		want   Status
	}{
		{"trusted key", before, "trusted", false, Affected},
		{"rotated, accepted", before, "rotated", true, Affected},
		{"rotated, policy does not accept", before, "rotated", false, NeedsReview},
		{"compromised, accepted", before, "compromised", true, NeedsReview},
		{"compromised, policy does not accept", before, "compromised", false, NeedsReview},
		{"no reason means compromised", before, "", true, NeedsReview},
		{"signed after revocation", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid,
			Checks: checked, SignedAt: "2026-11-02T00:00:00Z"}, "rotated", true, NeedsReview},
		{"signed exactly at revocation", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid,
			Checks: checked, SignedAt: "2026-11-01T00:00:00Z"}, "rotated", true, NeedsReview},
		{"no verified time, claimed before", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid,
			ClaimedAt: "2026-10-15T00:00:00Z"}, "rotated", true, NeedsReview},
		{"stored revoked now, no trust root", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.ValidAtSigningRevokedNow,
			Checks: revokedChecks, SignedAt: "2026-10-15T00:00:00Z"}, "none", true, NeedsReview},
		// A stored signed_at never upgrades a recorded revoked_key: only a
		// re-verification can say the signature was made before revocation.
		{"stored revoked_key with an earlier signed_at", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.RevokedKey,
			Checks: revokedChecks, SignedAt: "2026-10-15T00:00:00Z"}, "rotated", true, NeedsReview},
		{"stored revoked now, rotated", lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: lineage.ValidAtSigningRevokedNow,
			Checks: revokedChecks, SignedAt: "2026-10-15T00:00:00Z"}, "rotated", true, Affected},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := &lineage.Graph{
				Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}},
				Edges:     []lineage.Edge{{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{c.ev}}},
				Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse,
					RequireVerified: true, AcceptSignedBeforeRevocation: c.accept}},
			}
			ix, issues := lineage.Build(g)
			if lineage.HasErrors(issues) {
				t.Fatal(issues)
			}
			var root *trust.Root
			if c.root != "none" {
				root = revokedRoot(t, c.root)
			}
			rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, root)
			got := statuses(rep.Results[0])["A"]
			if got != c.want {
				t.Fatalf("A is %s, want %s (%s)", got, c.want, reason(rep.Results[0], "A"))
			}
			if got == NeedsReview && !strings.Contains(reason(rep.Results[0], "A"), "revoked_key") {
				t.Fatalf("reason %q should name revoked_key", reason(rep.Results[0], "A"))
			}
		})
	}
}

// A key revocation event describes evidence by its verified signing time
// when it has one, and by claimed_at otherwise.
func TestKeyRevokedNotesSignedAt(t *testing.T) {
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}, {ID: "B"}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution, Signer: "ci",
				Verification: lineage.SignatureValid, Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted},
				SignedAt: "2026-10-15T00:00:00Z", ClaimedAt: "2026-12-01T00:00:00Z"}}},
			{From: "S", To: "B", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution, Signer: "ci",
				Verification: lineage.SignatureValid, ClaimedAt: "2026-10-15T00:00:00Z"}}},
		},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep := analyze(t, ix, lineage.Event{Type: lineage.KeyRevoked, Target: "ci"}, revokedRoot(t, "rotated"))
	r := rep.Results[0]
	if got := reason(r, "A"); !strings.Contains(got, "signed before revocation (verified timestamp)") {
		t.Errorf("A: %q", got)
	}
	if got := reason(r, "B"); !strings.Contains(got, "claimed before revocation") {
		t.Errorf("B: %q", got)
	}
	if s := statuses(r); s["A"] != NeedsReview || s["B"] != NeedsReview {
		t.Errorf("statuses %v: a key revocation leaves both needs_review", s)
	}
}

// An identity revoked as compromised after the graph was written only takes
// effect once the certificate is matched again (origin-trace-keyless verify)
// or with -reverify: the recorded signer is another identity. impact -trust
// says so.
func TestCompromisedIdentityNote(t *testing.T) {
	ids := func(extra string) *trust.Root {
		r, err := trust.Parse([]byte(`{"identities":[{"id":"any","issuer":"https://i","source_repository":"https://github.com/o/r",
		 "ref":".*","status":"trusted"}` + extra + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	compromised := ids(`,{"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","ref":".*",
	 "signer_workflow":"o/r/.github/workflows/release.yml","status":"revoked","revoked_at":"2026-11-01T00:00:00Z"}`)
	keyless := lineage.Evidence{Type: lineage.Execution, Signer: "any", Verification: lineage.SignatureValid,
		Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted}, SignedAt: "2026-11-15T00:00:00Z"}
	plain := lineage.Evidence{Type: lineage.Execution, Signer: "any", Verification: lineage.SignatureValid}
	for _, c := range []struct {
		name       string
		ev         lineage.Evidence
		root       *trust.Root
		reverified bool
		want       bool
	}{
		{"keyless evidence, compromised identity", keyless, compromised, false, true},
		{"after -reverify", keyless, compromised, true, false},
		{"no compromised identity", keyless, ids(""), false, false},
		{"no keyless evidence", plain, compromised, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := &lineage.Graph{Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}},
				Edges: []lineage.Edge{{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{c.ev}}}}
			ix, issues := lineage.Build(g)
			if lineage.HasErrors(issues) {
				t.Fatal(issues)
			}
			rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{Trust: c.root, Reverified: c.reverified})
			if err != nil {
				t.Fatal(err)
			}
			notes := strings.Join(rep.Notes, "\n")
			got := strings.Contains(notes, "compromised identities [release]") &&
				strings.Contains(notes, "only after origin-trace-keyless verify or with -reverify")
			if got != c.want {
				t.Fatalf("note present %v, want %v:\n%s", got, c.want, notes)
			}
		})
	}
}

// key_revoked after -reverify: a revoked_key with no source record was not
// checked, so it is a claim ("signature not checked"), not evidence the key
// verified. Without -reverify the recorded status is used.
func TestKeyRevokedUncheckedRevokedKey(t *testing.T) {
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}},
		Edges: []lineage.Edge{{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{
			{Type: lineage.Execution, Signer: "ci", Verification: lineage.RevokedKey}}}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	for _, c := range []struct {
		reverified bool
		want       []string
	}{
		{true, []string{"evidence [execution] claims revoked key ci, signature not checked (revoked_key)", "; no source record to check"}},
		{false, []string{"evidence [execution] signed by revoked key ci"}},
	} {
		rep, err := Analyze(ix, lineage.Event{Type: lineage.KeyRevoked, Target: "ci"}, Options{Trust: revokedRoot(t, ""), Reverified: c.reverified})
		if err != nil {
			t.Fatal(err)
		}
		got := reason(rep.Results[0], "A")
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("reverified %v: %q, want %q", c.reverified, got, w)
			}
		}
	}
}
