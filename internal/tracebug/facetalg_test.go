package tracebug

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestFacetInOtherAlgorithm (review of #78, round 3, P4c): a digest facet
// in another algorithm than the digest of the artifact its ID (or version
// alias) names cannot be compared with it. It is a warning,
// digest_algorithm_unmatched, not an error, and joins nothing; the same
// algorithm with another value is still an error.
func TestFacetInOtherAlgorithm(t *testing.T) {
	sha512 := map[string]string{"sha512": hex("a", 128)}
	src := []openlineage.Dataset{ds("ns", "S", "", nil)}
	writes := func(id, version string, dg map[string]string) []openlineage.Event {
		return run(id, openlineage.Complete, src, []openlineage.Dataset{ds("ns", "T", version, dg)})
	}
	for _, c := range []struct {
		name    string
		version string
		before  [][]openlineage.Event
		later   []openlineage.Event
	}{
		// ns/T is named by its ID, with digest e.
		{"by ID", "", [][]openlineage.Event{writes("r1", "", digE)}, writes("r2", "", sha512)},
		// ns/T@2 is an alias of ns/T@1 (same content e).
		{"by version alias", "2", [][]openlineage.Event{writes("r1", "1", digE), writes("r2", "2", digE)}, writes("r3", "2", sha512)},
	} {
		g, _ := importOL(t, nil, c.before...)
		out, issues, _ := openlineage.ToGraphWith(c.later, g, openlineage.Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Errorf("%s: %v", c.name, issues)
			continue
		}
		n := 0
		for _, is := range issues {
			if is.Code == lineage.CodeDigestAlgorithmUnmatched && strings.Contains(is.Message, "cannot be compared") {
				n++
			}
		}
		if n != 1 || len(out.Artifacts) != len(g.Artifacts) {
			t.Errorf("%s: %d warnings, artifacts %d -> %d: %v", c.name, n, len(g.Artifacts), len(out.Artifacts), issues)
		}
		// The same algorithm with another value: still refused.
		_, issues, _ = openlineage.ToGraphWith(writes("r9", c.version, digF), g, openlineage.Options{JoinByURI: true})
		if !lineage.HasErrors(issues) || !strings.Contains(issuesText(issues), "names different content") {
			t.Errorf("%s: another sha256 not refused: %v", c.name, issues)
		}
	}
}
