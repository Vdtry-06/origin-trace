//go:build ignore

// sign.go wraps examples/influence/influence-report.json in an in-toto
// Statement, signs it, and writes influence-report.intoto.jsonl and
// trust.json. Run from the repo root:
//
//	go run examples/influence/sign.go
//
// The Ed25519 key is generated in memory on every run and never written
// anywhere: only the public key goes to trust.json. Re-running replaces the
// key, so earlier signatures no longer verify; re-import afterwards.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const (
	dir         = "examples/influence/"
	payloadType = "application/vnd.in-toto+json"
	keyID       = "lab-2026"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	raw, err := os.ReadFile(dir + "influence-report.json")
	must(err)
	var report struct {
		Results []struct {
			To string `json:"to"`
		} `json:"results"`
	}
	must(json.Unmarshal(raw, &report))

	// The subject lists the digests of the measured models (results[].to).
	var subject []map[string]any
	seen := map[string]bool{}
	for _, r := range report.Results {
		alg, hex, ok := strings.Cut(r.To, ":")
		if !ok || seen[r.To] {
			continue
		}
		seen[r.To] = true
		subject = append(subject, map[string]any{"digest": map[string]string{alg: hex}})
	}
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       subject,
		"predicateType": influence.PredicateType,
		"predicate":     json.RawMessage(raw),
	})
	must(err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	sig := ed25519.Sign(priv, trust.PAE(payloadType, stmt))
	env, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(stmt),
		"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	must(err)
	must(os.WriteFile(dir+"influence-report.intoto.jsonl", append(env, '\n'), 0o644))

	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	root, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{{
		"keyid": keyID, "algorithm": "ed25519", "status": "trusted",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}}}, "", "  ")
	must(err)
	must(os.WriteFile(dir+"trust.json", append(root, '\n'), 0o644))
}
