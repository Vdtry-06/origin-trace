package coverage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestTablesWithAndWithoutVersion(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "T", Kind: lineage.KindDataset},
			{ID: "T@1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "1", Basis: "name", Source: "graph_v0"}}},
			{ID: "U@1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "U", Version: "1", Basis: "name", Source: "graph_v0"}}}, // no U without a version
			{ID: "V", Kind: lineage.KindDataset}, // no versions
		}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	r := Compute(ix, Options{})
	m := metricNamed(r, MixedVersionTables)
	if m.N != 1 || strings.Join(m.Items, " ") != "T" || m.Total != 4 {
		t.Fatalf("metric %+v", m)
	}
	if r.Metrics[len(r.Metrics)-2].Name != MixedVersionTables {
		t.Error("tables_with_and_without_version is not just before digest_algorithm_unmatched")
	}
	shown := false
	for _, s := range r.Shown() {
		shown = shown || s.Name == MixedVersionTables
	}
	if !shown {
		t.Error("a non-empty tables_with_and_without_version is hidden from text")
	}
}
