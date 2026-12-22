package trust

import (
	"crypto/ecdsa"
	"crypto/ed25519"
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

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Official DSSE v1.0.2 test vector (protocol.md, "Test Vectors").
const (
	vectorType = "http://example.com/HelloWorld"
	vectorBody = "hello world"
	vectorPAE  = "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	vectorSig  = "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="
)

func TestPAEVector(t *testing.T) {
	if got := string(PAE(vectorType, []byte(vectorBody))); got != vectorPAE {
		t.Fatalf("PAE = %q, want %q", got, vectorPAE)
	}
	if got := string(PAE("", nil)); got != "DSSEv1 0  0 " {
		t.Fatalf("empty PAE = %q", got)
	}
}

func TestVerifyOfficialVector(t *testing.T) {
	root, err := Load(filepath.Join("testdata", "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The vector envelope has no keyid; every key is tried.
	res := root.Verify(vectorType, []byte(vectorBody), []Signature{{Sig: vectorSig}})
	if res.Status != lineage.SignatureValid || res.KeyID != "dsse-test-vector" {
		t.Fatalf("got %+v", res)
	}
	// One flipped payload byte breaks it.
	res = root.Verify(vectorType, []byte("hello worle"), []Signature{{KeyID: "dsse-test-vector", Sig: vectorSig}})
	if res.Status != lineage.InvalidSignature {
		t.Fatalf("tampered: got %+v", res)
	}
	// The payload type is authenticated too.
	res = root.Verify(vectorType+"2", []byte(vectorBody), []Signature{{Sig: vectorSig}})
	if res.Status != lineage.UnknownKey {
		t.Fatalf("other payloadType: got %+v", res)
	}
}

// keys generated per test run; private keys never leave memory.
type testKeys struct {
	ec      *ecdsa.PrivateKey
	ed      ed25519.PrivateKey
	revoked ed25519.PrivateKey
	root    *Root
}

func pemOf(t *testing.T, pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func newKeys(t *testing.T) *testKeys {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	_, rev, _ := ed25519.GenerateKey(rand.Reader)
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"keyid": "ec", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(t, &ec.PublicKey), "status": "trusted"},
		{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, ed.Public()), "status": "trusted"},
		{"keyid": "old", "algorithm": "ed25519", "public_key_pem": pemOf(t, rev.Public()), "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"},
	}})
	root, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &testKeys{ec: ec, ed: ed, revoked: rev, root: root}
}

const pt = "application/vnd.in-toto+json"

var body = []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (k *testKeys) ecDER(t *testing.T) string {
	h := sha256.Sum256(PAE(pt, body))
	sig, err := ecdsa.SignASN1(rand.Reader, k.ec, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return b64(sig)
}

func (k *testKeys) ecRaw(t *testing.T) string {
	h := sha256.Sum256(PAE(pt, body))
	r, s, err := ecdsa.Sign(rand.Reader, k.ec, h[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return b64(raw)
}

func TestVerifyStatuses(t *testing.T) {
	k := newKeys(t)
	edSig := b64(ed25519.Sign(k.ed, PAE(pt, body)))
	revSig := b64(ed25519.Sign(k.revoked, PAE(pt, body)))
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	strangerSig := b64(ed25519.Sign(stranger, PAE(pt, body)))
	urlSafe := base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.ed, PAE(pt, body)))

	cases := []struct {
		name string
		root *Root
		sigs []Signature
		want lineage.Verification
		key  string
	}{
		{"ecdsa DER", k.root, []Signature{{KeyID: "ec", Sig: k.ecDER(t)}}, lineage.SignatureValid, "ec"},
		{"ecdsa raw r||s", k.root, []Signature{{KeyID: "ec", Sig: k.ecRaw(t)}}, lineage.SignatureValid, "ec"},
		{"ed25519", k.root, []Signature{{KeyID: "ed", Sig: edSig}}, lineage.SignatureValid, "ed"},
		{"url-safe base64", k.root, []Signature{{Sig: urlSafe}}, lineage.SignatureValid, "ed"},
		{"keyid hint is not trusted", k.root, []Signature{{KeyID: "ec", Sig: edSig}}, lineage.SignatureValid, "ed"},
		{"revoked key", k.root, []Signature{{KeyID: "old", Sig: revSig}}, lineage.RevokedKey, "old"},
		{"known keyid, bad signature", k.root, []Signature{{KeyID: "ed", Sig: strangerSig}}, lineage.InvalidSignature, "ed"},
		{"undecodable signature", k.root, []Signature{{KeyID: "ed", Sig: "%%%"}}, lineage.InvalidSignature, "ed"},
		{"unknown key", k.root, []Signature{{KeyID: "who", Sig: strangerSig}}, lineage.UnknownKey, "who"},
		{"unknown key, no keyid", k.root, []Signature{{Sig: strangerSig}}, lineage.UnknownKey, ""},
		{"no signatures", k.root, nil, lineage.Unsigned, ""},
		{"no trust root", nil, []Signature{{Sig: edSig}, {KeyID: "ed", Sig: edSig}}, lineage.Unverified, "ed"},
		// Several signatures: the best outcome wins.
		{"valid + broken", k.root, []Signature{{KeyID: "ed", Sig: strangerSig}, {KeyID: "ec", Sig: k.ecDER(t)}}, lineage.SignatureValid, "ec"},
		{"broken + revoked", k.root, []Signature{{KeyID: "ed", Sig: strangerSig}, {KeyID: "old", Sig: revSig}}, lineage.RevokedKey, "old"},
		{"unknown + broken", k.root, []Signature{{KeyID: "who", Sig: strangerSig}, {KeyID: "ed", Sig: strangerSig}}, lineage.InvalidSignature, "ed"},
	}
	for _, c := range cases {
		res := c.root.Verify(pt, body, c.sigs)
		if res.Status != c.want || res.KeyID != c.key {
			t.Errorf("%s: got %+v, want %s/%q", c.name, res, c.want, c.key)
		}
	}

	// Flipping one payload byte turns a valid signature invalid.
	tampered := append([]byte(nil), body...)
	tampered[5] ^= 0x01
	for _, sig := range []string{edSig, k.ecDER(t), k.ecRaw(t)} {
		if res := k.root.Verify(pt, tampered, []Signature{{KeyID: "ed", Sig: sig}}); res.Status != lineage.InvalidSignature {
			t.Errorf("tampered payload: got %+v", res)
		}
	}
}

func TestRevocationTime(t *testing.T) {
	k := newKeys(t)
	old, _ := k.root.Key("old")
	if at, ok := old.RevocationTime(); !ok || at.Format("2006-01-02") != "2026-11-01" {
		t.Fatalf("revoked_at %v %v", at, ok)
	}
	ec, _ := k.root.Key("ec")
	if _, ok := ec.RevocationTime(); ok {
		t.Fatal("trusted key reports revocation")
	}
	if _, ok := k.root.Key("nope"); ok {
		t.Fatal("unknown key found")
	}
	var nilRoot *Root
	if _, ok := nilRoot.Key("ec"); ok {
		t.Fatal("nil root found a key")
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"empty.json":                "no keys",
		"duplicate-keyid.json":      "duplicate keyid",
		"empty-keyid.json":          "empty keyid",
		"unknown-field.json":        "upgrade origin-trace",
		"bad-algorithm.json":        "unknown algorithm",
		"algorithm-mismatch.json":   "needs an Ed25519",
		"wrong-curve.json":          "P-256",
		"bad-pem.json":              "PEM",
		"bad-status.json":           "unknown status",
		"revoked-without-time.json": "needs revoked_at",
		"revoked-bad-time.json":     "RFC 3339",
		"trusted-with-time.json":    "revoked_at set on a trusted key",
		"newer-version.json":        `trust root format "origin-trace/trust/v2" is not read by this release, which reads origin-trace/trust/v0 and origin-trace/trust/v1; a newer release`,
	}
	for file, want := range cases {
		_, err := Load(filepath.Join("testdata", file))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want it to mention %q", file, err, want)
		}
	}
	if _, err := Load(filepath.Join("testdata", "missing.json")); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Parse([]byte("{")); err == nil {
		t.Error("syntax error accepted")
	}
}

// TestParseVersion: version is optional; origin-trace/trust/v0 is read like
// a trust root without it.
func TestParseVersion(t *testing.T) {
	r, err := Load(filepath.Join("testdata", "version-v0.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != Version || len(r.Keys) != 1 {
		t.Errorf("version %q, %d keys", r.Version, len(r.Keys))
	}
}
