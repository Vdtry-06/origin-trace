package intoto

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestDependencyWithoutDigestSkipped: an entry with a file or object uri
// and no digest is skipped with a warning, as in v0.19.1, also when an
// OpenLineage dataset is at that uri. Recording it by uri was tried in
// v0.20.0 development and withdrawn (docs/limits.md).
func TestDependencyWithoutDigestSkipped(t *testing.T) {
	ol := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://b/k", Kind: lineage.KindDataset, KindAssumed: true, URI: "s3://b/k"}}}
	for name, g := range map[string]*lineage.Graph{"empty graph": nil, "OpenLineage dataset at the uri": ol} {
		out, issues := ToGraphWith(trainStatement(t, `{"name":"labels","uri":"s3://b/k"}`), g, Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", name, issues)
		}
		for _, e := range out.Edges {
			if e.From == "s3://b/k" {
				t.Errorf("%s: edge from the skipped entry: %+v", name, e)
			}
		}
		if g == nil && len(out.Artifacts) != 2 {
			t.Errorf("%s: artifacts %+v, want the model and its other input", name, out.Artifacts)
		}
		for _, a := range out.Artifacts {
			if len(a.NameJoins()) != 0 {
				t.Errorf("%s: %s has name joins %+v", name, a.ID, a.NameJoins())
			}
		}
		var skipped bool
		for _, is := range issues {
			skipped = skipped || is.Code == lineage.CodeDependencySkipped &&
				strings.Contains(is.Message, `"labels" skipped: no digest with an accepted algorithm`)
		}
		if !skipped {
			t.Errorf("%s: issues %v", name, issues)
		}
	}
}
