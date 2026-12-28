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

	"github.com/Vdtry-06/origin-trace/pkg/impact"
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

// TestReimportAddsVerification: importing again with a trust root adds what
// that check found next to the earlier result, in either order.
func TestReimportAddsVerification(t *testing.T) {
	ci := newSigner(t, "ci")
	root := rootOf(t, ci.entry(t, "trusted", ""))
	doc := signedEnv(provStmt, provStmt, ci)

	first := importWith(t, doc, nil, nil)
	second := importWith(t, doc, root, first)
	reverse := importWith(t, doc, nil, importWith(t, doc, root, nil))
	again := importWith(t, doc, root, second)
	for name, g := range map[string]*lineage.Graph{"with -trust second": second, "with -trust first": reverse, "a third time": again} {
		n := map[lineage.Verification]int{}
		for _, ev := range g.Edges[0].Evidence {
			n[ev.Verification]++
		}
		if len(n) != 2 || n[lineage.SignatureValid] != 2 || n[lineage.Unverified] != 2 {
			t.Fatalf("%s: %v", name, n)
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

// Regression: an attestation altered after signing (one byte of the builder
// ID) verifies as invalid_signature. It must not replace valid evidence from
// the same attestation, and impact must not count it.
func TestTamperedAttestationIsNeverUsed(t *testing.T) {
	ci := newSigner(t, "ci")
	root := rootOf(t, ci.entry(t, "trusted", ""))
	tampered := strings.Replace(provStmt, `"https://ci/b"`, `"https://ci/x"`, 1)
	if len(tampered) != len(provStmt) || tampered == provStmt {
		t.Fatal("tampering must change exactly one byte")
	}

	// (a) Valid import, then the forged one into the same graph.
	g := importWith(t, signedEnv(provStmt, provStmt, ci), root, nil)
	stmts, err := Parse(strings.NewReader(signedEnv(tampered, provStmt, ci)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		stmts[i].Source = "att.jsonl"
	}
	Verify(stmts, root)
	if stmts[0].Verification != lineage.InvalidSignature {
		t.Fatalf("forged attestation verified as %s", stmts[0].Verification)
	}
	g2, issues := ToGraph(stmts, g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if n := len(g2.Edges[0].Evidence); n != 4 {
		t.Fatalf("%d records, want both copies of two", n)
	}
	for _, ev := range g2.Edges[0].Evidence {
		if ev.Type == lineage.Execution && (ev.Verification == lineage.SignatureValid) != (ev.Builder == "https://ci/b") {
			t.Fatalf("the valid record and the altered one are mixed: %+v", ev)
		}
	}

	// (b) The forged attestation alone: recorded, never counted by impact.
	forged := importWith(t, signedEnv(tampered, provStmt, ci), root, nil)
	if ev := forged.Edges[0].Evidence[0]; ev.Type != lineage.Execution || ev.Verification != lineage.InvalidSignature {
		t.Fatalf("forged evidence %+v", ev)
	}
	forged.Policies = []lineage.Policy{{ID: "lic", Source: forged.Edges[0].From, Trigger: lineage.TriggerUse}}
	ix, issues := lineage.Build(forged)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: forged.Edges[0].From}, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Results[0].Findings[0]
	if f.Artifact != forged.Edges[0].To || f.Status != impact.NeedsReview ||
		f.Reason() != "no valid evidence; evidence with invalid signature ignored [execution,integrity]" {
		t.Fatalf("finding %s %s %q", f.Artifact, f.Status, f.Reason())
	}
}
