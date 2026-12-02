package coverage

import (
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestDatasetsWithoutVersion(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "plain", Kind: "dataset"},                          // neither: listed
		{ID: "t@1", Kind: "dataset", Version: "1", Series: "t"}, // version only: not listed
		{ID: "hashed", Kind: "dataset", Digest: "sha256:abcd"},  // digest only: not listed
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	r := Compute(ix, Options{})
	expect(t, r, DatasetsWithoutVersion, 3, "plain")
	// A version is self-reported: the versioned dataset still lacks a digest.
	expect(t, r, ArtifactsWithoutDigest, 3, "plain", "t@1")
}

func TestJoinedByName(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "sha256:aa", Kind: "dataset", Digest: "sha256:aa", URI: "s3://b/x",
			NameJoins: []lineage.NameJoin{{Source: "openlineage", Dataset: "s3://b/x", URI: "s3://b/x"}}},
		{ID: "sha256:bb", Kind: "dataset", Digest: "sha256:bb", URI: "s3://b/y"}, // a uri alone is not a join
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	expect(t, Compute(ix, Options{}), JoinedByName, 2, "sha256:aa")
}
