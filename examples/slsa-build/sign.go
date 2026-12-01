//go:build ignore

// sign.go regenerates examples/slsa-build/{preprocess,train}.intoto.jsonl and trust.json.
// The two attestations go to separate files so that each can be imported with
// its own artifact kind (-subject-kind dataset, -subject-kind model).
// Run from the repo root:
//
//	go run examples/slsa-build/sign.go
//
// Fresh keys are generated in memory on every run and never written anywhere:
// only public keys go to trust.json. Re-running replaces the keys, so earlier
// signatures no longer verify; re-import afterwards (see README.md).
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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

func statement(subject rd, deps []rd, builder, finishedOn string) []byte {
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []rd{subject},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType":            "https://example.com/ml-training/v1",
				"externalParameters":   map[string]any{"recipe": "train.yaml"},
				"resolvedDependencies": deps,
			},
			"runDetails": map[string]any{
				"builder":  map[string]any{"id": builder},
				"metadata": map[string]any{"invocationId": "run-" + finishedOn[:10], "finishedOn": finishedOn},
			},
		},
	}
	b, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return b
}

func envelope(payload []byte, keyid string, sig []byte) string {
	b, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": keyid, "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func pemOf(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func main() {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	dataset := rd{"name": "photos-clean-v1.tar", "digest": rd{"sha256": h("photos-clean")}}
	pre := statement(dataset, []rd{
		{"uri": "s3://example-raw/photos-2026-10/", "digest": rd{"sha256": h("raw-photos")}},
		{"uri": "git+https://github.com/example/preprocess@refs/tags/v1.4.0", "digest": rd{"gitCommit": h("pre")[:40]}},
	}, "https://ci.example.com/runners/cpu", "2026-10-28T09:15:00Z")
	train := statement(rd{"name": "vit-ft-photos.safetensors", "digest": rd{"sha256": h("vit-ft")}}, []rd{
		dataset,
		{"name": "base-vit-b16.safetensors", "digest": rd{"sha256": h("base-vit")}},
		{"uri": "git+https://github.com/example/vit-train@refs/heads/main", "digest": rd{"gitCommit": h("train")[:40]}},
	}, "https://ci.example.com/runners/gpu-a100", "2026-11-02T18:40:00Z")

	// ECDSA P-256 signature in ASN.1 DER over SHA-256(PAE).
	digest := sha256.Sum256(trust.PAE(payloadType, pre))
	preSig, err := ecdsa.SignASN1(rand.Reader, ec, digest[:])
	if err != nil {
		panic(err)
	}
	trainSig := ed25519.Sign(ed, trust.PAE(payloadType, train))

	preLine := envelope(pre, "ci-runner-2026", preSig) + "\n"
	trainLine := envelope(train, "gpu-runner-2026", trainSig) + "\n"
	lines := preLine + trainLine
	if err := os.WriteFile("examples/slsa-build/preprocess.intoto.jsonl", []byte(preLine), 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile("examples/slsa-build/train.intoto.jsonl", []byte(trainLine), 0o644); err != nil {
		panic(err)
	}

	root, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{
		{"keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(&ec.PublicKey), "status": "trusted"},
		{"keyid": "gpu-runner-2026", "algorithm": "ed25519", "public_key_pem": pemOf(edPub), "status": "trusted"},
	}}, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("examples/slsa-build/trust.json", append(root, '\n'), 0o644); err != nil {
		panic(err)
	}
	if strings.Contains(lines+string(root), "PRIVATE") {
		panic("private key material in output")
	}
}
