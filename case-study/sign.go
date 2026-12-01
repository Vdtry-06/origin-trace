//go:build ignore

// sign.go signs in-toto Statements for the case study, the way
// examples/slsa-build/sign.go does: one Ed25519 key, generated in memory and
// never written anywhere; only the public key goes to the trust root.
//
//	go run case-study/sign.go <trust.json> <statements.jsonl>=<envelopes.jsonl>...
//
// Each input line is one Statement; each output line is a DSSE envelope.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const (
	payloadType = "application/vnd.in-toto+json"
	keyID       = "case-study-2026"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: go run case-study/sign.go <trust.json> <in.jsonl>=<out.jsonl>...")
		os.Exit(2)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	for _, pair := range os.Args[2:] {
		in, out, ok := strings.Cut(pair, "=")
		if !ok {
			must(fmt.Errorf("argument %q is not in=out", pair))
		}
		f, err := os.Open(in)
		must(err)
		var lines []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			stmt := sc.Bytes()
			if len(strings.TrimSpace(string(stmt))) == 0 {
				continue
			}
			sig := ed25519.Sign(priv, trust.PAE(payloadType, stmt))
			env, err := json.Marshal(map[string]any{
				"payloadType": payloadType,
				"payload":     base64.StdEncoding.EncodeToString(stmt),
				"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
			})
			must(err)
			lines = append(lines, string(env))
		}
		must(sc.Err())
		f.Close()
		must(os.WriteFile(out, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	root, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{{
		"keyid": keyID, "algorithm": "ed25519", "status": "trusted",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}}}, "", "  ")
	must(err)
	must(os.WriteFile(os.Args[1], append(root, '\n'), 0o644))
}
