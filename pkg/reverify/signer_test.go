package reverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// TestClaimedSignerSignedByAnother (#33): an envelope claims key K but is
// signed by J ("lab"). Imported without a trust root, the graph stores
// unverified with signer K. verify reports it as upgraded, not as a
// discrepancy, and names both keys; Apply records J as the signer. With the
// claimed key equal to the verifying one, the reason is unchanged.
func TestClaimedSignerSignedByAnother(t *testing.T) {
	f := newFixture(t, false)
	pubK, _, _ := ed25519.GenerateKey(rand.Reader)
	pemOf := func(p ed25519.PublicKey) string {
		der, _ := x509.MarshalPKIXPublicKey(p)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	rb, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"keyid": "lab", "algorithm": "ed25519", "status": "trusted", "public_key_pem": pemOf(f.key.Public().(ed25519.PublicKey))},
		{"keyid": "K", "algorithm": "ed25519", "status": "trusted", "public_key_pem": pemOf(pubK)}}})
	root, err := trust.Parse(rb)
	if err != nil {
		t.Fatal(err)
	}
	f.root = root
	sig := ed25519.Sign(f.key, trust.PAE(pt, []byte(provenance())))
	f.write(t, "claimk.intoto.jsonl", `{"payloadType":"`+pt+`","payload":"`+base64.StdEncoding.EncodeToString([]byte(provenance()))+
		`","signatures":[{"keyid":"K","sig":"`+base64.StdEncoding.EncodeToString(sig)+`"}]}`+"\n")

	for _, tc := range []struct{ file, signer, reason string }{
		{"claimk.intoto.jsonl", "K", "graph says unverified (signer K), record verifies as valid, signed by lab"},
		{"att.intoto.jsonl", "lab", "graph says unverified, record verifies as valid"},
	} {
		stmts := f.parseIntoto(t, tc.file)
		intoto.Verify(stmts, nil)
		g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
			{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(dD)}, {ID: "M1", Kind: "model", Digests: lineage.DigestSet(dM1)}}}
		g, issues := intoto.ToGraph(stmts, g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		ei, vi := evidence(g, "D", "M1", lineage.Execution)
		if ev := g.Edges[ei].Evidence[vi]; ev.Verification != lineage.Unverified || ev.Signer != tc.signer {
			t.Fatalf("%s: imported %s signer %q", tc.file, ev.Verification, ev.Signer)
		}
		rep := f.verify(t, g)
		fd := finding(rep, ei, vi)
		if fd.Result != Upgraded || fd.Discrepancy || fd.Reason != tc.reason {
			t.Errorf("%s: result %s discrepancy %v reason %q, want upgraded, no discrepancy, %q", tc.file, fd.Result, fd.Discrepancy, fd.Reason, tc.reason)
		}
		if rep.Discrepancies != 0 {
			t.Errorf("%s: %d discrepancies", tc.file, rep.Discrepancies)
		}
		applied, err := Apply(g, rep)
		if err != nil {
			t.Fatal(err)
		}
		if ev := applied.Edges[ei].Evidence[vi].Current(); ev.Verification != lineage.SignatureValid || ev.Signer != "lab" {
			t.Errorf("%s: applied %s signer %q, want valid signer lab", tc.file, ev.Verification, ev.Signer)
		}
	}
}
