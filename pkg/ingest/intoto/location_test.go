package intoto

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestDependencyWithoutDigestIsAPlace: an entry with a file or object uri
// and no digest is the place at that uri, the same artifact as an
// OpenLineage dataset there, without a digest; the edge from it is by
// name. Under -join-by-uri=false it is skipped.
func TestDependencyWithoutDigestIsAPlace(t *testing.T) {
	ol := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://b/k", Kind: lineage.KindDataset, KindAssumed: true, URI: "s3://b/k"}}}
	for name, g := range map[string]*lineage.Graph{"empty graph": nil, "OpenLineage dataset at the uri": ol} {
		out, issues := ToGraphWith(trainStatement(t, `{"name":"labels","uri":"S3://b/k"}`), g, Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", name, issues)
		}
		var e *lineage.Edge
		for i := range out.Edges {
			if out.Edges[i].From == "s3://b/k" {
				e = &out.Edges[i]
			}
		}
		if e == nil || !e.Evidence[0].ByName || e.Evidence[1].FromDigest != "" {
			t.Errorf("%s: edge from the place %+v", name, e)
		}
		var place *lineage.Artifact
		for i, a := range out.Artifacts {
			if a.ID == "s3://b/k" {
				place = &out.Artifacts[i]
			}
		}
		if place == nil || place.Digest() != "" || place.URI != "s3://b/k" || len(place.NameJoins()) != 1 || len(out.Artifacts) != 3 {
			t.Errorf("%s: artifacts %+v", name, out.Artifacts)
		}
		if !strings.Contains(messages(issues), `resolvedDependencies[0] "labels" has no digest; recorded as s3://b/k, by uri only`) {
			t.Errorf("%s: issues %v", name, issues)
		}
	}
	out, issues := ToGraphWith(trainStatement(t, `{"name":"labels","uri":"s3://b/k"}`), nil, Options{})
	if len(out.Artifacts) != 2 || !strings.Contains(messages(issues), `"labels" skipped: no digest with an accepted algorithm`) {
		t.Errorf("join off: %+v %v", out.Artifacts, issues)
	}
}
