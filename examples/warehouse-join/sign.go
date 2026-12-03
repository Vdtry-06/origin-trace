//go:build ignore

// sign.go regenerates examples/warehouse-join/train.intoto.jsonl and
// trust.json: a signed SLSA Provenance v1 attestation for a model trained on
// a Postgres table that it names by URI, without a digest and without the
// originTrace_datasetVersion annotation. Run from the repo root:
//
//	go run examples/warehouse-join/sign.go
//
// A fresh Ed25519 key is generated in memory on every run and never written
// anywhere: only the public key goes to trust.json. Re-running replaces the
// key, so the old signature no longer verifies; rebuild graph.json and the
// audit report afterwards (see README.md).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const payloadType = "application/vnd.in-toto+json"

func h(s string) string { x := sha256.Sum256([]byte(s)); return hex.EncodeToString(x[:]) }

type rd map[string]any

func main() {
	st, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []rd{{"name": "churn-gbm.onnx", "digest": rd{"sha256": h("churn-gbm")}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":          "https://example.com/ml-training/v1",
				"externalParameters": map[string]any{"recipe": "churn.yaml"},
				"resolvedDependencies": []rd{
					// The table, by name: no digest, and no version.
					{"uri": "postgres://db.example.com:5432/shop.public.orders"},
					{"uri": "git+https://github.com/example/churn-train@refs/heads/main", "digest": rd{"gitCommit": h("churn-train")[:40]}},
				},
			},
			"runDetails": map[string]any{
				"builder":  map[string]any{"id": "https://ci.example.com/runners/cpu"},
				"metadata": map[string]any{"invocationId": "run-2026-11-30", "finishedOn": "2026-11-30T06:10:00Z"},
			},
		},
	})
	if err != nil {
		panic(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	sig := ed25519.Sign(priv, trust.PAE(payloadType, st))
	env, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(st),
		"signatures":  []map[string]string{{"keyid": "ml-runner-2026", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	root, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{
		{"keyid": "ml-runner-2026", "algorithm": "ed25519", "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"},
	}}, "", "  ")
	if err != nil {
		panic(err)
	}
	if strings.Contains(string(env)+string(root), "PRIVATE") {
		panic("private key material in output")
	}
	if err := os.WriteFile("examples/warehouse-join/train.intoto.jsonl", append(env, '\n'), 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile("examples/warehouse-join/trust.json", append(root, '\n'), 0o644); err != nil {
		panic(err)
	}
}
