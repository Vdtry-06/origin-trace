package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// signedBuilds writes one signed SLSA statement per dependency, each with
// its own model subject, and one trust root for all of them.
func signedBuilds(t *testing.T, dir string, deps map[string]string) (atts map[string]string, root string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atts = map[string]string{}
	for name, dep := range deps {
		st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1",
	 "subject":[{"name":"model-%s.bin","digest":{"sha256":"%x"}}],
	 "predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/train/v1","externalParameters":{},
	   "resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`,
			name, []byte(strings.Repeat(name, 32)), dep)
		sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
		env, _ := json.Marshal(map[string]any{
			"payloadType": "application/vnd.in-toto+json",
			"payload":     base64.StdEncoding.EncodeToString([]byte(st)),
			"signatures":  []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}},
		})
		atts[name] = filepath.Join(dir, name+".intoto.jsonl")
		write(t, atts[name], env)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root = filepath.Join(dir, "trust.json")
	write(t, root, b)
	return atts, root
}

// signedStatements writes one signed SLSA statement per entry (subject and
// dependency JSON), and one trust root for all of them.
func signedStatements(t *testing.T, dir string, stmts map[string][2]string) (map[string]string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atts := map[string]string{}
	for name, sd := range stmts {
		st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[%s],"predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/b/v1","externalParameters":{},"resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`, sd[0], sd[1])
		sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
		env, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString([]byte(st)),
			"signatures": []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}}})
		atts[name] = filepath.Join(dir, name+".intoto.jsonl")
		write(t, atts[name], env)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root := filepath.Join(dir, "trust.json")
	write(t, root, b)
	return atts, root
}
