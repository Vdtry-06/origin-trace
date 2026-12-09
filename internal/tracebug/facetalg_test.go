package tracebug

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestFacetInOtherAlgorithm (review of #78, round 3, P4c; format v1): a
// digest facet in another algorithm than a dataset's earlier digest.
//
//   - Without a version facet, the dataset is a place whose content
//     changes: each digest is a content of its own, a version of ns/T
//     without a label. Another algorithm is another content (with the
//     digest_algorithm_unmatched warning, as nothing says it is the same),
//     and another sha256 is simply another content.
//   - With a version facet, the version is one content: another algorithm
//     joins it (the content has both digests), and another sha256 is an
//     error, in any order.
func TestFacetInOtherAlgorithm(t *testing.T) {
	sha512 := map[string]string{"sha512": hex("a", 128)}
	src := []openlineage.Dataset{ds("ns", "S", "", nil)}
	writes := func(id, version string, dg map[string]string) []openlineage.Event {
		return run(id, openlineage.Complete, src, []openlineage.Dataset{ds("ns", "T", version, dg)})
	}
	for _, version := range []string{"", "2"} {
		g, _ := importOL(t, nil, writes("r1", version, digE))
		out, issues, _ := openlineage.ToGraphWith(writes("r2", version, sha512), g, openlineage.Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Errorf("version %q: %v", version, issues)
			continue
		}
		warned := countCodeIn(issues, lineage.CodeDigestAlgorithmUnmatched) > 0
		joined := len(out.Artifacts) == len(g.Artifacts)
		if joined != (version != "") || warned == joined {
			t.Errorf("version %q: joined %v (artifacts %d -> %d), warned %v: %v", version, joined, len(g.Artifacts), len(out.Artifacts), warned, issues)
		}
		_, issues, _ = openlineage.ToGraphWith(writes("r9", version, digF), g, openlineage.Options{JoinByURI: true})
		refused := lineage.HasErrors(issues) && strings.Contains(issuesText(issues), "two sha256 digests")
		if refused != (version != "") {
			t.Errorf("version %q: another sha256 refused %v: %v", version, refused, issues)
		}
	}
}
