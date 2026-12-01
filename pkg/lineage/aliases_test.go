package lineage

import (
	"strings"
	"testing"
)

func TestAliases(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "t@1", Kind: "dataset", Version: "1", Series: "t", Digest: "sha256:ab", Aliases: []string{"t@2"}},
		{ID: "t@3", Kind: "dataset", Version: "3", Series: "t"},
	}, Policies: []Policy{{ID: "p", Source: "t@2", Trigger: TriggerUse}}}
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	if got := strings.Join(ix.Resolve("t@2"), " "); got != "t@1" {
		t.Errorf("Resolve(alias) = %q", got)
	}
	if got := strings.Join(ix.Resolve("t"), " "); got != "t@1 t@3" {
		t.Errorf("Resolve(series) = %q", got)
	}
	if got := strings.Join(ix.VersionNames("t"), " "); got != "t@1 t@2 t@3" {
		t.Errorf("VersionNames = %q", got)
	}
	if id, ok := ix.AliasOf("t@2"); !ok || id != "t@1" {
		t.Errorf("AliasOf = %q %v", id, ok)
	}

	for name, arts := range map[string][]Artifact{
		"alias without series": {{ID: "a", Kind: "dataset", Aliases: []string{"b"}}},
		"alias is an artifact": {{ID: "t@1", Kind: "dataset", Version: "1", Series: "t", Aliases: []string{"x"}}, {ID: "x", Kind: "dataset"}},
		"alias twice": {{ID: "t@1", Kind: "dataset", Version: "1", Series: "t", Aliases: []string{"t@2"}},
			{ID: "t@3", Kind: "dataset", Version: "3", Series: "t", Aliases: []string{"t@2"}}},
		"alias is a series": {{ID: "t@1", Kind: "dataset", Version: "1", Series: "t", Aliases: []string{"u"}},
			{ID: "u@1", Kind: "dataset", Version: "1", Series: "u"}},
		"empty alias": {{ID: "t@1", Kind: "dataset", Version: "1", Series: "t", Aliases: []string{""}}},
	} {
		if _, issues := Build(&Graph{Version: Version, Artifacts: arts}); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
}
