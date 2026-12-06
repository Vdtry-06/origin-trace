package lineage

import (
	"strings"
	"testing"
)

// TestAliasNeedsSeriesOrDigest: an alias names other versions of a series,
// or, on an artifact with a digest, other names of its content.
func TestAliasNeedsSeriesOrDigest(t *testing.T) {
	for _, c := range []struct {
		a  Artifact
		ok bool
	}{
		{Artifact{ID: "sha256:eeeeeeeeeeee", Kind: KindDataset, Digest: "sha256:" + strings.Repeat("e", 64), Aliases: []string{"ns/T"}}, true},
		{Artifact{ID: "ns/T@1", Kind: KindDataset, Series: "ns/T", Version: "1", Aliases: []string{"ns/T@2"}}, true},
		{Artifact{ID: "plain", Kind: KindDataset, Aliases: []string{"ns/T"}}, false},
	} {
		_, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{c.a}})
		if HasErrors(issues) == c.ok {
			t.Errorf("%s: issues %v", c.a.ID, issues)
		}
	}
	ix, _ := Build(&Graph{Version: Version, Artifacts: []Artifact{{ID: "sha256:eeeeeeeeeeee", Kind: KindDataset,
		Digest: "sha256:" + strings.Repeat("e", 64), Aliases: []string{"ns/T"}}}})
	if got := ix.Resolve("ns/T"); len(got) != 1 || got[0] != "sha256:eeeeeeeeeeee" {
		t.Errorf("Resolve(ns/T) = %v", got)
	}
}
