//go:build ignore

// sign.go wraps an SLSA Provenance v1 predicate (from `origin-trace
// predicate slsa`) in an in-toto Statement whose subject is one file, signs it
// in a DSSE envelope with a fresh Ed25519 test key, and writes the envelope
// and a trust root holding only the public key. The private key lives in
// memory only and is never written anywhere. Run from the repo root:
//
//	go run e2e/sign.go -predicate predicate.json -subject model.bin -o train.intoto.jsonl -trust trust.json
//
// The e2e test uses it in place of actions/attest, whose keyless signatures
// origin-trace records as unverified: a key origin-trace can check is what
// lets verify and the tampered-attestation case mean something.
// in-toto Statement v1: https://github.com/in-toto/attestation/blob/v1.2.0/spec/v1/statement.md
// DSSE v1: https://github.com/secure-systems-lab/dsse/blob/v1.0.2/protocol.md
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/filedigest"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const payloadType = "application/vnd.in-toto+json"

func main() {
	predPath := flag.String("predicate", "", "predicate JSON written by origin-trace predicate slsa")
	subject := flag.String("subject", "", "the file the statement is about (hashed with SHA-256)")
	keyID := flag.String("keyid", "e2e-train", "key ID in the envelope and the trust root")
	out := flag.String("o", "", "where to write the DSSE envelope (.intoto.jsonl)")
	trustOut := flag.String("trust", "", "where to write the trust root")
	flag.Parse()
	if *predPath == "" || *subject == "" || *out == "" || *trustOut == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*predPath, *subject, *keyID, *out, *trustOut); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run(predPath, subject, keyID, out, trustOut string) error {
	pred, err := os.ReadFile(predPath)
	if err != nil {
		return err
	}
	if !json.Valid(pred) {
		return fmt.Errorf("%s is not JSON", predPath)
	}
	d, err := filedigest.Sum(subject, filedigest.Options{})
	if err != nil {
		return err
	}
	st, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": filepath.Base(subject), "digest": map[string]string{"sha256": d.SHA256}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate":     json.RawMessage(pred),
	})
	if err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, trust.PAE(payloadType, st))
	env, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(st),
		"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	root, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{{
		"keyid": keyID, "algorithm": "ed25519", "status": "trusted",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}}}, "", "  ")
	if err != nil {
		return err
	}
	if strings.Contains(string(env)+string(root), "PRIVATE") {
		return fmt.Errorf("private key material in output")
	}
	if err := os.WriteFile(out, append(env, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(trustOut, append(root, '\n'), 0o644)
}
