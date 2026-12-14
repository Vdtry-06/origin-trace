package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// The independent review's reproduction, as given: an integrity edge whose
// signer is a key revoked for rotation, recorded as revoked_key with
// signed_at 2020-01-01T00:00:00Z and no source, under a policy with
// require_verified and accept_signed_before_revocation. impact -trust
// -reverify said AFFECTED with the signed_at and NEEDS_REVIEW without it.
// Both must be NEEDS_REVIEW, also without -reverify.
func TestReviewFinding2Reproduction(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	trustJSON, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"status":         "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "rotated"}}})

	for _, signedAt := range []string{"2020-01-01T00:00:00Z", ""} {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "trust.json"), trustJSON)
		from, to := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
		g := lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "S", Digests: lineage.DigestSet(from)}, {ID: "M", Digests: lineage.DigestSet(to)}},
			Edges: []lineage.Edge{{From: "S", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{{
				Type: lineage.Integrity, Signer: "ci", Verification: lineage.RevokedKey, SignedAt: signedAt,
				FromDigest: from, ToDigest: to}}}},
			Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse,
				RequireVerified: true, AcceptSignedBeforeRevocation: true}},
		}
		b, _ := json.MarshalIndent(&g, "", "  ")
		write(t, filepath.Join(dir, "graph.json"), b)
		for _, extra := range [][]string{{"-reverify"}, nil} {
			args := append([]string{"impact", "-g", "graph.json", "-e", "dataset_right_revoked:S", "-trust", "trust.json"}, extra...)
			code, out, errs := runIn(t, dir, args...)
			if code != 3 || !strings.Contains(out, "NEEDS_REVIEW  M") || strings.Contains(out, "AFFECTED  M") {
				t.Fatalf("signed_at %q, %v: exit %d\n%s\n%s", signedAt, extra, code, out, errs)
			}
		}
	}
}
