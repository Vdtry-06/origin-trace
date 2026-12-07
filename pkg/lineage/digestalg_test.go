package lineage

import (
	"strings"
	"testing"
)

func algGraph(digests ...string) *Graph {
	g := &Graph{Version: Version}
	for i, d := range digests {
		g.Artifacts = append(g.Artifacts, Artifact{ID: string(rune('a' + i)), Kind: KindArtifact, Digests: DigestSet(d)})
	}
	return g
}

func TestDigestAlgorithmUnmatched(t *testing.T) {
	s256 := "sha256:" + strings.Repeat("1", 64)
	s512 := "sha512:" + strings.Repeat("2", 128)
	g1 := "gitCommit:" + strings.Repeat("3", 40)
	for _, c := range []struct {
		name string
		g    *Graph
		want string
	}{
		{"nil", nil, ""},
		{"one algorithm", algGraph(s256, s256, ""), ""},
		{"no digest is not an algorithm", algGraph(s256, "", ""), ""},
		{"majority", algGraph(s512, s256, s256), "a"},
		{"majority sha512", algGraph(s512, s512, s256), "c"},
		{"tie goes to sha256", algGraph(s512, s256), "a"},
		{"tie of two, git left out", algGraph(g1, s512, s256), "b"},
		{"git only", algGraph(g1, g1), ""},
		{"git next to sha256", algGraph(g1, s256, s256), ""},
		{"not accepted any more", algGraph("md5:"+strings.Repeat("4", 32), s256), "a"},
	} {
		if got := strings.Join(DigestAlgorithmUnmatched(c.g), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestDigestAlgorithmIssues: an import warns only for what it split off,
// and for what a change of main algorithm lists.
func TestDigestAlgorithmIssues(t *testing.T) {
	s256 := "sha256:" + strings.Repeat("1", 64)
	s512 := "sha512:" + strings.Repeat("2", 128)
	before := algGraph(s256, s256, s512)
	after := algGraph(s256, s256, s512, s512)
	is := DigestAlgorithmIssues(before, after)
	if len(is) != 1 || is[0].Code != CodeDigestAlgorithmUnmatched || is[0].Severity != "warning" ||
		!strings.HasPrefix(is[0].Message, "d is known by a digest in another algorithm than the 2 artifacts known by sha256;") {
		t.Fatalf("issues %+v", is)
	}
	if is := DigestAlgorithmIssues(after, after); len(is) != 0 {
		t.Errorf("no change, issues %+v", is)
	}
	// Three sha512 make sha512 the main algorithm: the sha256 ones are new.
	more := algGraph(s256, s256, s512, s512, s512)
	if is := DigestAlgorithmIssues(after, more); len(is) != 2 || !strings.HasPrefix(is[0].Message, "a ") || !strings.HasPrefix(is[1].Message, "b ") {
		t.Errorf("main algorithm changed, issues %+v", is)
	}
	if is := DigestAlgorithmIssues(nil, algGraph(s256)); len(is) != 0 {
		t.Errorf("from nil: %+v", is)
	}
}
