package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const statement = `{"_type":"https://in-toto.io/Statement/v1",
 "subject":[{"name":"model.bin","digest":{"sha256":"%s"}}],
 "predicateType":"https://slsa.dev/provenance/v1",
 "predicate":{"buildDefinition":{"buildType":"https://example.com/train","externalParameters":{},
   "resolvedDependencies":[{"uri":"file:///data/train.csv","digest":{"sha256":"%s"}}]},
  "runDetails":{"builder":{"id":"https://example.com/builder"}}}}`

// keyedBundle signs a SLSA statement with key as a DSSE envelope in a
// Sigstore bundle; with a virtual Sigstore it adds an RFC 3161 timestamp
// from its timestamp authority.
func keyedBundle(t *testing.T, key *ecdsa.PrivateKey, vs *ca.VirtualSigstore) []byte {
	t.Helper()
	return keyedBundleAs(t, key, vs, "ci-key", "")
}

// keyedBundleAs is keyedBundle with the public key hint, and keyid on the
// DSSE signature ("" leaves it out).
func keyedBundleAs(t *testing.T, key *ecdsa.PrivateKey, vs *ca.VirtualSigstore, hint, keyid string) []byte {
	t.Helper()
	payload := []byte(fmt.Sprintf(statement, strings.Repeat("a", 64), strings.Repeat("b", 64)))
	const typ = "application/vnd.in-toto+json"
	digest := sha256.Sum256(trust.PAE(typ, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	vm := map[string]any{"publicKey": map[string]any{"hint": hint}}
	if vs != nil {
		ts, err := vs.TimestampResponse(sig)
		if err != nil {
			t.Fatal(err)
		}
		vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": []any{
			map[string]any{"signedTimestamp": base64.StdEncoding.EncodeToString(ts)}}}
	}
	b, err := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": vm,
		"dsseEnvelope": map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(payload),
			"signatures": []any{dsseSig(keyid, sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func dsseSig(keyid string, sig []byte) map[string]any {
	s := map[string]any{"sig": base64.StdEncoding.EncodeToString(sig)}
	if keyid != "" {
		s["keyid"] = keyid
	}
	return s
}

func keyTrust(t *testing.T, key *ecdsa.PrivateKey, entry string) *trust.Root {
	t.Helper()
	return keyTrustAs(t, key, "ci-key", entry)
}

// keyTrustAs is keyTrust with the key's ID.
func keyTrustAs(t *testing.T, key *ecdsa.PrivateKey, id, entry string) *trust.Root {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemKey, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	tr, err := trust.Parse([]byte(fmt.Sprintf(`{"keys":[{"keyid":%q,"algorithm":"ecdsa-p256-sha256","public_key_pem":%s,%s}]}`, id, pemKey, entry)))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// verifyKeyed imports the bundle and verifies it against the virtual
// Sigstore's timestamp authority and the trust root.
func verifyKeyed(t *testing.T, bundle []byte, vs *ca.VirtualSigstore, tr *trust.Root) reverify.Finding {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "train.sigstore.json"), bundle)
	importBundle(t, dir, "train.sigstore.json")
	g, err := lineage.Load(filepath.Join(dir, "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	sv, err := newSigstoreVerifier([]root.TrustedMaterial{vs}, tr)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: tr, Sigstore: sv})
	if err != nil {
		t.Fatal(err)
	}
	return only(t, *rep)
}

func TestKeyRevokedBeforeOrAfterSigning(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stamped := keyedBundle(t, key, vs)
	bare := keyedBundle(t, key, nil)
	now := time.Now().UTC()
	after := now.Add(time.Hour).Format(time.RFC3339)
	before := now.Add(-time.Hour).Format(time.RFC3339)

	for _, c := range []struct {
		name     string
		bundle   []byte
		entry    string
		want     lineage.Verification
		identity string
		signed   bool
	}{
		{"trusted", stamped, `"status":"trusted"`, lineage.SignatureValid, lineage.CheckTrusted, true},
		{"revoked after signing", stamped, `"status":"revoked","revoked_at":"` + after + `","revocation_reason":"rotated"`,
			lineage.ValidAtSigningRevokedNow, lineage.CheckRevoked, true},
		{"revoked before signing", stamped, `"status":"revoked","revoked_at":"` + before + `"`,
			lineage.RevokedKey, lineage.CheckRevoked, true},
		// Without a timestamp there is no signing time: never the exception.
		{"no timestamp, revoked later", bare, `"status":"revoked","revoked_at":"` + after + `"`,
			lineage.RevokedKey, lineage.CheckRevoked, false},
		{"no timestamp, trusted", bare, `"status":"trusted"`, lineage.SignatureValid, lineage.CheckTrusted, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := verifyKeyed(t, c.bundle, vs, keyTrust(t, key, c.entry))
			if f.Actual != c.want || f.Checks == nil || f.Checks.Signature != lineage.CheckValid || f.Checks.Identity != c.identity {
				t.Fatalf("got %+v %+v", f, f.Checks)
			}
			if (f.SignedAt != "") != c.signed {
				t.Fatalf("signed_at %q", f.SignedAt)
			}
		})
	}

	t.Run("unknown key", func(t *testing.T) {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tr := keyTrust(t, other, `"status":"trusted"`)
		if f := verifyKeyed(t, stamped, vs, tr); f.Actual != lineage.InvalidSignature {
			// The hint names ci-key, which the root has, with another
			// public key: the signature does not verify.
			t.Fatalf("got %+v", f)
		}
		tr, err := trust.Parse([]byte(`{"identities":[{"id":"x","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/heads/main","status":"trusted"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if f := verifyKeyed(t, stamped, vs, tr); f.Actual != lineage.UnknownKey {
			t.Fatalf("got %+v", f)
		}
	})
}

// A bundle v0.3 signed with a key whose DSSE signature carries a keyid:
// hint "ci", keyid "ci" (the reviewer's case). origin-trace
// verifies it as valid on import, and so must the keyless verifier; the
// DSSE verifier skips a signature whose keyid is not its verifier's. A
// keyid that names no key is only a hint to both: the key the hint names
// verifies it.
func TestKeyedBundleWithSignatureKeyID(t *testing.T) {
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tr := keyTrustAs(t, key, "ci", `"status":"trusted"`)
	for _, keyid := range []string{"ci", "", "other"} {
		b := keyedBundleAs(t, key, vs, "ci", keyid)
		dir := t.TempDir()
		write(t, filepath.Join(dir, "train.sigstore.json"), b)
		importBundleWith(t, dir, "train.sigstore.json", tr)
		g, err := lineage.Load(filepath.Join(dir, "graph.json"))
		if err != nil {
			t.Fatal(err)
		}
		if v := g.Edges[0].Evidence[0].Verification; v != lineage.SignatureValid {
			t.Errorf("keyid %q: origin-trace import says %s", keyid, v)
		}
		sv, err := newSigstoreVerifier([]root.TrustedMaterial{vs}, tr)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: tr, Sigstore: sv})
		if err != nil {
			t.Fatal(err)
		}
		if f := only(t, *rep); f.Actual != lineage.SignatureValid {
			t.Errorf("keyid %q: keyless says %+v", keyid, f)
		}
	}
}
