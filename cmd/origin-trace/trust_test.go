package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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

const stmt = `{"_type":"https://in-toto.io/Statement/v1",
 "subject":[{"name":"model.bin","digest":{"sha256":"aaaa"}}],
 "predicateType":"https://slsa.dev/provenance/v1",
 "predicate":{"buildDefinition":{"buildType":"x","externalParameters":{},
   "resolvedDependencies":[{"name":"data","digest":{"sha256":"bbbb"}}]},
  "runDetails":{"builder":{"id":"https://ci/b"},"metadata":{"finishedOn":"2026-10-30T12:00:00Z"}}}}`

// fixture writes a signed attestation and trust roots (ci trusted / ci
// revoked) to a temp dir. The private key stays in memory.
func fixture(t *testing.T) (dir, att, trusted, revoked string) {
	t.Helper()
	dir = t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(stmt)))
	env, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString([]byte(stmt)),
		"signatures":  []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	att = filepath.Join(dir, "att.intoto.jsonl")
	write(t, att, env)

	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	root := func(name string, extra map[string]string) string {
		k := map[string]string{"keyid": "ci", "algorithm": "ed25519", "public_key_pem": pemKey, "status": "trusted"}
		for a, b := range extra {
			k[a] = b
		}
		b, _ := json.Marshal(map[string]any{"keys": []map[string]string{k}})
		p := filepath.Join(dir, name)
		write(t, p, b)
		return p
	}
	trusted = root("trusted.json", nil)
	revoked = root("revoked.json", map[string]string{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"})
	return
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func runOK(t *testing.T, want int, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != want {
		t.Fatalf("%v: exit %d, want %d\nstdout: %s\nstderr: %s", args, code, want, out.String(), errb.String())
	}
	return out.String()
}

func TestImportWithTrust(t *testing.T) {
	dir, att, trusted, revoked := fixture(t)
	graph := filepath.Join(dir, "graph.json")

	out := runOK(t, 0, "import", "intoto", att, "-into", graph)
	if !strings.Contains(out, "verification: unverified=1") {
		t.Fatalf("stdout %s", out)
	}
	out = runOK(t, 0, "import", "intoto", att, "-into", graph, "-trust", trusted)
	if !strings.Contains(out, "verification: valid=1") {
		t.Fatalf("stdout %s", out)
	}
	b, _ := os.ReadFile(graph)
	g := string(b)
	if strings.Count(g, `"verification": "unverified"`) != 2 || strings.Count(g, `"verification": "valid"`) != 2 ||
		!strings.Contains(g, `"builder": "https://ci/b"`) || !strings.Contains(g, `"claimed_at": "2026-10-30T12:00:00Z"`) {
		t.Fatalf("importing again with -trust did not add what it verified:\n%s", g)
	}

	// Policy requiring verified evidence, then the key is revoked.
	var doc map[string]any
	json.Unmarshal(b, &doc)
	arts := doc["artifacts"].([]any)
	src := arts[1].(map[string]any)["id"].(string) // the dependency "data"
	doc["policies"] = []map[string]any{{"id": "p", "source": src, "trigger": "use", "require_verified": true}}
	b, _ = json.Marshal(doc)
	write(t, graph, b)

	event := "dataset_right_revoked:" + src
	out = runOK(t, 3, "impact", "-g", graph, "-e", event)
	if !strings.Contains(out, "AFFECTED") {
		t.Fatalf("valid evidence should propagate:\n%s", out)
	}
	out = runOK(t, 3, "impact", "-g", graph, "-e", event, "-trust", revoked)
	if !strings.Contains(out, "execution:revoked_key") || !strings.Contains(out, "downgrade only") {
		t.Fatalf("revoked key should downgrade:\n%s", out)
	}
	out = runOK(t, 3, "impact", "-g", graph, "-e", "key_revoked:ci", "-trust", revoked)
	if !strings.Contains(out, "claimed before revocation") {
		t.Fatalf("key_revoked should compare claimed_at:\n%s", out)
	}

	// Bare statement with -trust is unsigned.
	bare := filepath.Join(dir, "bare.json")
	write(t, bare, []byte(stmt))
	out = runOK(t, 0, "import", "intoto", bare, "-into", filepath.Join(dir, "g2.json"), "-trust", trusted)
	if !strings.Contains(out, "verification: unsigned=1") {
		t.Fatalf("stdout %s", out)
	}
}

func TestTrustErrors(t *testing.T) {
	dir, att, _, _ := fixture(t)
	bad := filepath.Join(dir, "bad.json")
	write(t, bad, []byte(`{"keys":[]}`))
	graph := filepath.Join(dir, "graph.json")
	runOK(t, 1, "import", "intoto", att, "-into", graph, "-trust", filepath.Join(dir, "missing.json"))
	runOK(t, 1, "import", "intoto", att, "-into", graph, "-trust", bad)
	if _, err := os.Stat(graph); !os.IsNotExist(err) {
		t.Fatal("graph written despite trust error")
	}
	runOK(t, 0, "import", "intoto", att, "-into", graph)
	runOK(t, 1, "impact", "-g", graph, "-e", "key_revoked:ci", "-trust", bad)
}
