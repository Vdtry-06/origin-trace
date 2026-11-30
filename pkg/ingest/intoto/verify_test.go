package intoto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Keys are generated per test run; nothing private is written to disk.
type signer struct {
	id  string
	key ed25519.PrivateKey
}

func newSigner(t *testing.T, id string) signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{id, k}
}

func (s signer) entry(t *testing.T, status, revokedAt string) map[string]string {
	der, err := x509.MarshalPKIXPublicKey(s.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	e := map[string]string{"keyid": s.id, "algorithm": "ed25519", "status": status,
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	if revokedAt != "" {
		e["revoked_at"] = revokedAt
	}
	return e
}

func rootOf(t *testing.T, entries ...map[string]string) *trust.Root {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"keys": entries})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const provStmt = `{"_type":"https://in-toto.io/Statement/v1",
 "subject":[{"name":"model.bin","digest":{"sha256":"aaaa"}}],
 "predicateType":"https://slsa.dev/provenance/v1",
 "predicate":{"buildDefinition":{"buildType":"x","externalParameters":{},
   "resolvedDependencies":[{"name":"data","digest":{"sha256":"bbbb"}}]},
  "runDetails":{"builder":{"id":"https://ci/b"},"metadata":{"finishedOn":"2026-10-30T12:00:00Z"}}}}`

// signedEnv wraps payload in a DSSE envelope with one signature per signer,
// computed over signed; signed differs from payload to simulate tampering.
func signedEnv(payload, signed string, ss ...signer) string {
	var sigs []string
	for _, s := range ss {
		sig := ed25519.Sign(s.key, trust.PAE(PayloadType, []byte(signed)))
		sigs = append(sigs, `{"keyid":"`+s.id+`","sig":"`+base64.StdEncoding.EncodeToString(sig)+`"}`)
	}
	return `{"payloadType":"` + PayloadType + `","payload":"` + base64.StdEncoding.EncodeToString([]byte(payload)) +
		`","signatures":[` + strings.Join(sigs, ",") + `]}`
}

func importWith(t *testing.T, doc string, root *trust.Root, existing *lineage.Graph) *lineage.Graph {
	t.Helper()
	stmts, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		stmts[i].Source = "att.jsonl"
	}
	Verify(stmts, root)
	g, issues := ToGraph(stmts, existing)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return g
}

func TestVerifyAllSixStatuses(t *testing.T) {
	ci, old, stranger := newSigner(t, "ci"), newSigner(t, "old"), newSigner(t, "stranger")
	root := rootOf(t, ci.entry(t, "trusted", ""), old.entry(t, "revoked", "2026-11-01T00:00:00Z"))
	tampered := strings.Replace(provStmt, `"aaaa"`, `"aaab"`, 1) // one byte changed after signing

	cases := []struct {
		name   string
		doc    string
		root   *trust.Root
		want   lineage.Verification
		signer string
	}{
		{"unverified", signedEnv(provStmt, provStmt, ci), nil, lineage.Unverified, "ci"},
		{"unsigned", provStmt, root, lineage.Unsigned, ""},
		{"valid", signedEnv(provStmt, provStmt, ci), root, lineage.SignatureValid, "ci"},
		{"invalid_signature", signedEnv(tampered, provStmt, ci), root, lineage.InvalidSignature, "ci"},
		{"unknown_key", signedEnv(provStmt, provStmt, stranger), root, lineage.UnknownKey, "stranger"},
		{"revoked_key", signedEnv(provStmt, provStmt, old), root, lineage.RevokedKey, "old"},
		{"valid + broken signature", signedEnv(provStmt, provStmt, stranger, ci), root, lineage.SignatureValid, "ci"},
	}
	for _, c := range cases {
		g := importWith(t, c.doc, c.root, nil)
		for _, ev := range g.Edges[0].Evidence {
			if ev.Verification != c.want || ev.Signer != c.signer || ev.ClaimedAt != "2026-10-30T12:00:00Z" {
				t.Errorf("%s: evidence %+v, want %s by %q", c.name, ev, c.want, c.signer)
			}
		}
		if ex := g.Edges[0].Evidence[0]; ex.Type != lineage.Execution || ex.Builder != "https://ci/b" {
			t.Errorf("%s: execution evidence %+v", c.name, ex)
		}
	}
}

func TestReimportUpdatesVerification(t *testing.T) {
	ci := newSigner(t, "ci")
	root := rootOf(t, ci.entry(t, "trusted", ""))
	doc := signedEnv(provStmt, provStmt, ci)

	first := importWith(t, doc, nil, nil)
	second := importWith(t, doc, root, first)
	if n := len(second.Edges[0].Evidence); n != 2 {
		t.Fatalf("re-import duplicated evidence: %d", n)
	}
	for _, ev := range second.Edges[0].Evidence {
		if ev.Verification != lineage.SignatureValid {
			t.Fatalf("verification not upgraded: %+v", ev)
		}
	}
	if first.Edges[0].Evidence[0].Verification != lineage.Unverified {
		t.Fatal("existing graph modified")
	}
}

func TestBadFinishedOnIsWarned(t *testing.T) {
	doc := strings.Replace(provStmt, "2026-10-30T12:00:00Z", "last tuesday", 1)
	stmts, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	g, issues := ToGraph(stmts, nil)
	if lineage.HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, "finishedOn") {
		t.Fatalf("issues %v", issues)
	}
	if g.Edges[0].Evidence[0].ClaimedAt != "" {
		t.Fatal("invalid claimed_at recorded")
	}
}
