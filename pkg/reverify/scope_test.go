package reverify

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// scoped is f's trust root with key lab given scope.
func (f *fixture) scoped(t *testing.T, scope map[string]any) *trust.Root {
	t.Helper()
	der, _ := x509.MarshalPKIXPublicKey(f.key.Public().(ed25519.PublicKey))
	b, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": []map[string]any{{"keyid": "lab", "algorithm": "ed25519",
		"status": "trusted", "scope": scope, "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A graph that records valid evidence whose record is outside the scope
// the trust root now gives its signer is a discrepancy, with the reason;
// Apply makes it out_of_scope. Records within the scope stay ok.
func TestScopeDowngradesValid(t *testing.T) {
	f := newFixture(t, true)
	// The provenance is outside by its builder, the report by its type.
	f.root = f.scoped(t, map[string]any{"evidence": []string{"execution", "integrity"}, "builders": []string{"https://other/b"}})
	rep := f.verify(t, f.graph)
	if rep.Discrepancies != 3 {
		t.Fatalf("discrepancies %d, want 3 (execution, integrity, influence): %+v", rep.Discrepancies, rep.Findings)
	}
	for _, typ := range []lineage.EvidenceType{lineage.Execution, lineage.Integrity, lineage.Influence} {
		ei, vi := evidence(f.graph, "D", "M1", typ)
		fd := finding(rep, ei, vi)
		want := "graph says valid, record verifies as out_of_scope; lab is trusted for builders https://other/b, not https://ci/b"
		if typ == lineage.Influence {
			want = "graph says valid, record verifies as out_of_scope; lab is trusted for evidence execution, integrity, not influence"
		}
		if fd.Result != Downgraded || fd.Actual != lineage.OutOfScope || fd.Reason != want {
			t.Errorf("%s: %s %s %q", typ, fd.Result, fd.Actual, fd.Reason)
		}
	}
	g, err := Apply(f.graph, rep)
	if err != nil {
		t.Fatal(err)
	}
	ei, vi := evidence(g, "D", "M1", lineage.Execution)
	if ev := g.Edges[ei].Evidence[vi].Current(); ev.Verification != lineage.OutOfScope || ev.Signer != "lab" {
		t.Errorf("applied: %s by %q", ev.Verification, ev.Signer)
	}
	if _, issues := lineage.Build(g); lineage.HasErrors(issues) {
		t.Errorf("applied graph invalid: %v", issues)
	}

	// Within the scope: every type the two records give.
	f.root = f.scoped(t, map[string]any{"evidence": []string{"execution", "integrity", "influence"}})
	if rep := f.verify(t, f.graph); rep.Discrepancies != 0 {
		t.Fatalf("in scope: %+v", rep.Findings)
	}
	// Present dimensions must all match: a provenance names no method and
	// a report no builder, so a key with both covers neither.
	f.root = f.scoped(t, map[string]any{"builders": []string{"https://ci/b"}, "methods": []string{"ablation"}})
	if rep := f.verify(t, f.graph); rep.Discrepancies != 3 {
		t.Fatalf("builders and methods: %+v", rep.Findings)
	}
	// Builders limit provenance, methods reports: the report is outside
	// a scope that lists only builders and execution evidence.
	f.root = f.scoped(t, map[string]any{"evidence": []string{"execution", "integrity"}, "builders": []string{"https://ci/b"}})
	rep = f.verify(t, f.graph)
	ei, vi = evidence(f.graph, "D", "M1", lineage.Influence)
	if fd := finding(rep, ei, vi); fd.Actual != lineage.OutOfScope || rep.Discrepancies != 1 {
		t.Fatalf("report outside evidence scope: %+v, %d", fd, rep.Discrepancies)
	}
}

// A record imported as out_of_scope that the root now covers is upgraded.
func TestScopeWidenedUpgrades(t *testing.T) {
	f := newFixture(t, true)
	for i := range f.graph.Edges {
		for j := range f.graph.Edges[i].Evidence {
			if ev := &f.graph.Edges[i].Evidence[j]; ev.Verification == lineage.SignatureValid {
				ev.Verification = lineage.OutOfScope
			}
		}
	}
	rep := f.verify(t, f.graph)
	ei, vi := evidence(f.graph, "D", "M1", lineage.Execution)
	if fd := finding(rep, ei, vi); fd.Result != Upgraded || rep.Discrepancies != 0 {
		t.Fatalf("got %+v", fd)
	}
}
