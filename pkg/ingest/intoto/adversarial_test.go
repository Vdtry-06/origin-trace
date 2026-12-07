package intoto

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// provStatement is a SLSA Provenance v1 statement deriving subject from deps.
func provStatement(t *testing.T, source string, subject ResourceDescriptor, deps ...ResourceDescriptor) Statement {
	t.Helper()
	pred, err := json.Marshal(map[string]any{
		"buildDefinition": map[string]any{"buildType": "https://example.com/build", "resolvedDependencies": deps},
		"runDetails":      map[string]any{"builder": map[string]any{"id": "https://example.com/builder"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Statement{Type: StatementType, PredicateType: SLSAProvenance1, Predicate: pred,
		Subject: []ResourceDescriptor{subject}, Source: source, Verification: lineage.Unverified}
}

func rd(name string, digest map[string]string) ResourceDescriptor {
	return ResourceDescriptor{Name: name, Digest: digest}
}

// TestAdversarialShortIDCollisionNotMerged: two artifacts whose sha256
// digests share the first 12 hex characters (the generated ID) are never
// merged into one artifact: the import fails and names the collision.
func TestAdversarialShortIDCollisionNotMerged(t *testing.T) {
	prefix := "2329964a2db7"
	a := prefix + strings.Repeat("1", 52)
	b := prefix + strings.Repeat("2", 52)
	src := rd("src", map[string]string{"sha256": strings.Repeat("0", 64)})
	stmts := []Statement{
		provStatement(t, "a.json", rd("model-a", map[string]string{"sha256": a}), src),
		provStatement(t, "b.json", rd("model-b", map[string]string{"sha256": b}), src),
	}
	g, issues := ToGraph(stmts, nil)
	if !lineage.HasErrors(issues) {
		t.Fatalf("no error; artifacts: %+v", g.Artifacts)
	}
	found := false
	for _, i := range issues {
		if i.Severity == "error" && strings.Contains(i.Message, `generated id "sha256:`+prefix+`" is already used`) {
			found = true
		}
	}
	if !found {
		t.Errorf("error does not name the ID collision: %v", issues)
	}
}

// TestAdversarialDifferentDigestAlgorithmsNotMerged: artifacts are matched by
// an identical digest under the same algorithm only. A record that names an
// artifact by sha512 only is not merged with one that names it by sha256
// only (origin-trace cannot know they are the same content), and a sha512
// whose hex starts like an existing sha256 is a different artifact.
func TestAdversarialDifferentDigestAlgorithmsNotMerged(t *testing.T) {
	sha := strings.Repeat("a", 64)
	src := rd("src", map[string]string{"sha256": strings.Repeat("0", 64)})
	stmts := []Statement{
		provStatement(t, "a.json", rd("m", map[string]string{"sha256": sha}), src),
		provStatement(t, "b.json", rd("m", map[string]string{"sha512": sha + sha}), src),
		// md5 is not accepted; the descriptor also has sha256, which decides.
		provStatement(t, "c.json", rd("m", map[string]string{"md5": strings.Repeat("a", 32), "sha256": strings.Repeat("c", 64)}), src),
	}
	g, issues := ToGraph(stmts, nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	var ids []string
	for _, a := range g.Artifacts {
		ids = append(ids, a.ID+"="+a.Digest())
	}
	want := []string{ // subjects are created before dependencies
		"sha256:aaaaaaaaaaaa=sha256:" + sha,
		"sha256:000000000000=sha256:" + strings.Repeat("0", 64),
		"sha512:aaaaaaaaaaaa=sha512:" + sha + sha,
		"sha256:cccccccccccc=sha256:" + strings.Repeat("c", 64),
	}
	if strings.Join(ids, "\n") != strings.Join(want, "\n") {
		t.Errorf("artifacts:\n%s\nwant:\n%s", strings.Join(ids, "\n"), strings.Join(want, "\n"))
	}
	// Each subject has exactly its own edge from src.
	if len(g.Edges) != 3 {
		t.Errorf("%d edges, want 3: %+v", len(g.Edges), g.Edges)
	}
}
