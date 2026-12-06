package lineage

import (
	"slices"
	"testing"
)

// TestResolveEveryArtifactOfAVersion: one version can be two artifacts
// (one joined by digest, one by name); a target naming it, by either ID or
// by an alias, resolves to both, in graph order.
func TestResolveEveryArtifactOfAVersion(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "ns/t@1", Kind: KindDataset, Series: "ns/t", Version: "1"},
		{ID: "sha256:aaaa", Kind: KindDataset, Series: "ns/t", Version: "1"},
		{ID: "ns/t@2", Kind: KindDataset, Series: "ns/t", Version: "2", Aliases: []string{"ns/t@3"}},
		{ID: "d3", Kind: KindDataset, Series: "ns/t", Version: "3"},
		{ID: "x", Kind: KindModel},
	}}
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	for target, want := range map[string][]string{
		"ns/t@1":      {"ns/t@1", "sha256:aaaa"},
		"sha256:aaaa": {"sha256:aaaa", "ns/t@1"},
		"ns/t@3":      {"ns/t@2", "d3"},
		"ns/t@2":      {"ns/t@2"},
		"x":           {"x"},
		"ns/t":        {"ns/t@1", "sha256:aaaa", "ns/t@2", "d3"},
	} {
		if got := ix.Resolve(target); !slices.Equal(got, want) {
			t.Errorf("Resolve(%q) = %v, want %v", target, got, want)
		}
	}
}
