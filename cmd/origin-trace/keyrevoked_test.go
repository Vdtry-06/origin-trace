package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// TestKeyRevokedCountsOnlyVerifiedSigners (#33): three attestations all name
// key ci, the revoked key, as their signer: (a) signed by ci, (b) with a
// signature that does not verify, (c) signed by another trusted key j.
// Imported without -trust, all three are unverified claims and key_revoked:ci
// marks them as such, with how to check them. With -trust -reverify, only (a)
// counts for ci; (b) is left out and counted in the notes; (c) counts for j.
func TestKeyRevokedCountsOnlyVerifiedSigners(t *testing.T) {
	dir := t.TempDir()
	pubK, privK, _ := ed25519.GenerateKey(rand.Reader)
	pubJ, privJ, _ := ed25519.GenerateKey(rand.Reader)
	const pt = "application/vnd.in-toto+json"
	statement := func(subject string) string {
		return strings.Replace(stmt, `"sha256":"aaaa"`, `"sha256":"`+subject+`"`, 1)
	}
	attest := func(name, subject string, key ed25519.PrivateKey, signed string) string {
		payload := statement(subject)
		if signed == "" {
			signed = payload
		}
		sig := ed25519.Sign(key, trust.PAE(pt, []byte(signed)))
		env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString([]byte(payload)),
			"signatures": []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}}})
		p := filepath.Join(dir, name)
		write(t, p, env)
		return p
	}
	atts := []string{
		attest("a.intoto.jsonl", "cccc", privK, ""),
		attest("b.intoto.jsonl", "dddd", privK, "not the payload"),
		attest("c.intoto.jsonl", "eeee", privJ, ""),
	}
	pemOf := func(p ed25519.PublicKey) string {
		der, _ := x509.MarshalPKIXPublicKey(p)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	rb, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"keyid": "ci", "algorithm": "ed25519", "public_key_pem": pemOf(pubK), "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"},
		{"keyid": "j", "algorithm": "ed25519", "public_key_pem": pemOf(pubJ), "status": "trusted"}}})
	root := filepath.Join(dir, "trust.json")
	write(t, root, rb)
	graph := filepath.Join(dir, "graph.json")
	for _, a := range atts {
		runOK(t, 0, "import", "intoto", a, "-into", graph)
	}

	// Without -trust: three claims, none checked.
	out := runOK(t, 3, "impact", "-g", graph, "-e", "key_revoked:ci")
	if n := strings.Count(out, "claims revoked key ci, signature not checked (unverified)"); n != 3 {
		t.Errorf("%d unverified claims, want 3:\n%s", n, out)
	}
	if n := strings.Count(out, "re-run with -trust <trust.json> -reverify to check these signatures"); n != 3 {
		t.Errorf("%d hints, want 3:\n%s", n, out)
	}

	// -trust -reverify: only (a) was signed by ci.
	out = runOK(t, 3, "impact", "-g", graph, "-e", "key_revoked:ci", "-trust", root, "-reverify")
	if !strings.Contains(out, "sha256:cccc") || strings.Contains(out, "sha256:dddd") || strings.Contains(out, "sha256:eeee") {
		t.Errorf("key_revoked:ci after -reverify should reach only sha256:cccc:\n%s", out)
	}
	if !strings.Contains(out, "signed by revoked key ci") || strings.Contains(out, "not checked") {
		t.Errorf("(a) should count as signed by ci:\n%s", out)
	}
	if !strings.Contains(out, "2 evidence on 1 edge name ci as signer but failed signature verification (invalid_signature 2); not counted") {
		t.Errorf("(b) should be counted in the notes:\n%s", out)
	}
	out = runOK(t, 3, "impact", "-g", graph, "-e", "key_revoked:j", "-trust", root, "-reverify")
	if !strings.Contains(out, "sha256:eeee") || strings.Contains(out, "sha256:cccc") || strings.Contains(out, "sha256:dddd") {
		t.Errorf("key_revoked:j after -reverify should reach only sha256:eeee:\n%s", out)
	}
	// Without -reverify, j signs nothing the graph records: c only claims ci.
	runOK(t, 0, "impact", "-g", graph, "-e", "key_revoked:j", "-trust", root)

	// verify: (c) claims ci but j signed it. That is a note, not a
	// discrepancy: the graph never said ci verified it.
	out = runOK(t, 0, "verify", "-g", graph, "-trust", root)
	if !strings.Contains(out, "graph says unverified (signer ci), record verifies as valid, signed by j") {
		t.Errorf("verify should name both keys:\n%s", out)
	}
}

// TestKeyRevokedAfterReverifyWithoutSource: hand-written evidence in the
// influence example claims alice-2026 and has no source record. After
// -reverify it is still unverified, and the note says it could not be
// checked instead of suggesting -reverify again.
func TestKeyRevokedAfterReverifyWithoutSource(t *testing.T) {
	const hint = "re-run with -trust <trust.json> -reverify to check these signatures"
	args := []string{"impact", "-g", "../../examples/influence/graph.json", "-e", "key_revoked:alice-2026"}
	out := runOK(t, 3, args...)
	if !strings.Contains(out, hint) || strings.Contains(out, "no source record to check") {
		t.Errorf("without -reverify, the note should suggest it:\n%s", out)
	}
	for _, cmd := range [][]string{
		append(append([]string{}, args...), "-trust", "../../examples/influence/trust.json", "-reverify"),
		{"audit", "-g", "../../examples/influence/graph.json", "-e", "key_revoked:alice-2026",
			"-trust", "../../examples/influence/trust.json", "-reverify", "-o", "md"},
	} {
		var stdout, stderr bytes.Buffer
		run(cmd, &stdout, &stderr)
		out := stdout.String()
		if !strings.Contains(out, "claims revoked key alice-2026") || !strings.Contains(out, "no source record to check") ||
			strings.Contains(out, hint) {
			t.Errorf("%s -reverify: the note should say there is no source record:\n%s\n%s", cmd[0], out, stderr.String())
		}
	}
}
