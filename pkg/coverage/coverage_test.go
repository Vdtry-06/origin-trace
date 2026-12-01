package coverage

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

func index(t *testing.T, path string) *lineage.Index {
	t.Helper()
	g, err := lineage.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix
}

func metric(r Report, name string) Metric {
	for _, m := range r.Metrics {
		if m.Name == name {
			return m
		}
	}
	return Metric{}
}

func expect(t *testing.T, r Report, name string, total int, items ...string) {
	t.Helper()
	m := metric(r, name)
	if items == nil {
		items = []string{}
	}
	if m.N != len(items) || m.Total != total || !reflect.DeepEqual(m.Items, items) {
		t.Errorf("%s: %d/%d %v, want %d/%d %v", name, m.N, m.Total, m.Items, len(items), total, items)
	}
}

func TestGaps(t *testing.T) {
	r := Compute(index(t, filepath.Join("testdata", "gaps.json")), Options{})
	if r.Artifacts != 9 || r.Edges != 6 || r.Models != 5 || r.Datasets != 2 || r.Verification != "stored, not re-verified" {
		t.Fatalf("totals %+v", r)
	}
	if !reflect.DeepEqual(r.OtherKinds, []KindCount{{"application", 1}, {"report", 1}}) {
		t.Errorf("other kinds %v", r.OtherKinds)
	}
	expect(t, r, DeclaredOnlyEdges, 6, "table -[trained_on]-> claimed", "signed -[serves]-> app")
	// invalid_signature never counts as valid.
	expect(t, r, EdgesWithoutValid, 6, "table -[trained_on]-> claimed", "raw -[trained_on]-> forged", "signed -[serves]-> app")
	expect(t, r, ArtifactsWithoutDigest, 9, "table", "app")
	expect(t, r, DatasetsWithoutVersion, 2, "table")
	expect(t, r, ModelsWithoutInputs, 5, "base")
	// base has no inputs: listed above, not here.
	expect(t, r, ModelsWithoutSignedProv, 5, "claimed", "forged")
}

func TestTrustDowngrades(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "old", "algorithm": "ed25519", "status": "revoked",
		"revoked_at": "2026-11-01T00:00:00Z", "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}})
	root, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	r := Compute(index(t, filepath.Join("testdata", "gaps.json")), Options{Trust: root})
	if r.Verification != "stored, downgraded by the trust root" {
		t.Errorf("verification %q", r.Verification)
	}
	expect(t, r, EdgesWithoutValid, 6, "table -[trained_on]-> claimed", "raw -[trained_on]-> forged", "raw -[trained_on]-> rotated", "signed -[serves]-> app")
	expect(t, r, ModelsWithoutSignedProv, 5, "claimed", "forged", "rotated")
	if r := Compute(index(t, filepath.Join("testdata", "gaps.json")), Options{Reverified: true}); r.Verification != "re-verified from source records" {
		t.Errorf("verification %q", r.Verification)
	}
}

func TestExample(t *testing.T) {
	r := Compute(index(t, "../../examples/model-lineage/graph.json"), Options{})
	expect(t, r, ModelsWithoutInputs, 7, "M0", "M3")
	expect(t, r, DeclaredOnlyEdges, 7, "M3 -[merged_from]-> M2", "D -[trained_on]-> M7")
	expect(t, r, ArtifactsWithoutDigest, 8)
	// Hand-written evidence records no verification: nothing is valid.
	if m := metric(r, EdgesWithoutValid); m.N != 7 {
		t.Errorf("edges without valid %d", m.N)
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
}
