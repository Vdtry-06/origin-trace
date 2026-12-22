package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// The reviewer's case: both statements of examples/slsa-build are signed
// by A, revoked as compromised, and by B, trusted but scoped to another
// builder. Under RFC 0004 §2 an out-of-scope signature counts as
// unverified, like an unknown key, so the envelope is revoked_key with
// signer A, and key_revoked:A finds the evidence (exit 3). Ranking
// out_of_scope above revoked_key recorded signer B, and key_revoked:A
// found nothing.
func TestKeyRevokedSeesCosignedOutOfScope(t *testing.T) {
	dir := t.TempDir()
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, name := range []string{"preprocess.intoto.jsonl", "train.intoto.jsonl"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "slsa-build", name))
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(raw), &env); err != nil {
			t.Fatal(err)
		}
		payload, _ := base64.StdEncoding.DecodeString(env.Payload)
		h := sha256.Sum256(trust.PAE(env.PayloadType, payload))
		var sigs []map[string]string
		for _, k := range []struct {
			id  string
			key *ecdsa.PrivateKey
		}{{"A", a}, {"B", b}} {
			sig, _ := ecdsa.SignASN1(rand.Reader, k.key, h[:])
			sigs = append(sigs, map[string]string{"keyid": k.id, "sig": base64.StdEncoding.EncodeToString(sig)})
		}
		out, _ := json.Marshal(map[string]any{"payloadType": env.PayloadType, "payload": env.Payload, "signatures": sigs})
		write(t, filepath.Join(dir, name), append(out, '\n'))
	}
	pemOf := func(k *ecdsa.PrivateKey) string {
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	root, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": []map[string]any{
		{"keyid": "A", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(a), "status": "revoked",
			"revoked_at": "2026-01-01T00:00:00Z", "revocation_reason": "compromised"},
		{"keyid": "B", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(b), "status": "trusted",
			"scope": map[string]any{"builders": []string{"https://ci.example.com/runners/other"}}},
	}})
	g, tr := filepath.Join(dir, "graph.json"), filepath.Join(dir, "trust.json")
	write(t, tr, root)
	runBoth(t, 0, "import", "intoto", filepath.Join(dir, "preprocess.intoto.jsonl"), "-into", g, "-trust", tr, "-subject-kind", "dataset")
	runBoth(t, 0, "import", "intoto", filepath.Join(dir, "train.intoto.jsonl"), "-into", g, "-trust", tr, "-subject-kind", "model")
	gb, _ := os.ReadFile(g)
	if strings.Contains(string(gb), `"out_of_scope"`) || !strings.Contains(string(gb), `"signer": "A"`) {
		t.Fatalf("want revoked_key evidence signed by A:\n%s", gb)
	}
	out, _ := runBoth(t, 3, "impact", "-g", g, "-e", "key_revoked:A", "-trust", tr)
	if !strings.Contains(out, "affected") && !strings.Contains(out, "needs_review") {
		t.Errorf("key_revoked:A flags nothing:\n%s", out)
	}
}
