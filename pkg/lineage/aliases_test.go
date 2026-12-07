package lineage

import (
	"strings"
	"testing"
)

func TestAliases(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "t@1", Kind: "dataset", Series: []Membership{{Series: "t", Version: "1", Basis: "digest", Source: "graph_v0"}, {Series: "t", Version: "2", Basis: "digest", Source: "graph_v0"}}, Digests: DigestSet("sha256:ab")},
		{ID: "t@3", Kind: "dataset", Series: []Membership{{Series: "t", Version: "3", Basis: "name", Source: "graph_v0"}}},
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

	// Aliases exist only in format v0: Parse refuses the ones v0 refused.
	const head = `{"version":"origin-trace/v0","edges":[],"artifacts":[`
	for name, arts := range map[string]string{
		"alias without series": `{"id":"a","kind":"dataset","aliases":["a@2"]}`,
		"alias is an artifact": `{"id":"t@1","kind":"dataset","series":"t","version":"1","aliases":["t@2"]},{"id":"t@2","kind":"dataset"}`,
		"alias twice": `{"id":"t@1","kind":"dataset","series":"t","version":"1","aliases":["t@2"]},
			{"id":"t@3","kind":"dataset","series":"t","version":"3","aliases":["t@2"]}`,
		"alias is a series": `{"id":"t@1","kind":"dataset","series":"t","version":"1","aliases":["t@u"]},
			{"id":"x","kind":"dataset","series":"t@u","version":"1"}`,
		"empty alias":           `{"id":"t@1","kind":"dataset","series":"t","version":"1","aliases":[""]}`,
		"alias of other series": `{"id":"t@1","kind":"dataset","series":"t","version":"1","aliases":["u@2"]}`,
	} {
		g, err := Parse([]byte(head + arts + "]}"))
		if err != nil {
			continue
		}
		if _, issues := Build(g); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
}
