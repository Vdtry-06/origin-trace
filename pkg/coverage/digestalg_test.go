package coverage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestDigestAlgorithmUnmatchedMetric(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "a", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:" + strings.Repeat("1", 64))},
		{ID: "b", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:" + strings.Repeat("3", 64))},
		{ID: "c", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha512:" + strings.Repeat("2", 128))},
		{ID: "d", Kind: lineage.KindDataset},
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	r := Compute(ix, Options{})
	m := metricNamed(r, DigestAlgorithmUnmatched)
	if m.N != 1 || strings.Join(m.Items, " ") != "c" || m.Total != 3 {
		t.Fatalf("metric %+v", m)
	}
	if r.Metrics[len(r.Metrics)-2].Name != DigestAlgorithmUnmatched {
		t.Error("digest_algorithm_unmatched is not just before artifacts_from_graph_v0")
	}
	shown := false
	for _, s := range r.Shown() {
		shown = shown || s.Name == DigestAlgorithmUnmatched
	}
	if !shown {
		t.Error("a metric with an item is hidden from text")
	}

	g.Artifacts = g.Artifacts[:2]
	ix, _ = lineage.Build(g)
	r = Compute(ix, Options{})
	for _, s := range r.Shown() {
		if s.Name == DigestAlgorithmUnmatched {
			t.Error("the empty metric is shown in text")
		}
	}
	if m := metricNamed(r, DigestAlgorithmUnmatched); m.Items == nil || m.N != 0 {
		t.Errorf("empty metric %+v (JSON needs [])", m)
	}
}
