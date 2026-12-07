package tracebug

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestVersionInTwoArtifactsWarned (review of #78, round 3, P4a): ns/T@5
// with the digest facet joins the in-toto artifact sha256:e…, and gets
// that version; ns/T@5 without the facet gets an artifact of its own. In
// either order the graph holds two artifacts that are version 5 of ns/T,
// and the import that makes the second one warns. An event on ns/T@5
// reaches only the artifact with that ID; resolving a version to every
// artifact of it was tried and withdrawn (final review of #78): a policy
// on one of them then left an event on the other not reached. The split
// itself is trace bug 1.4 in its versioned form (docs/limits.md).
func TestVersionInTwoArtifactsWarned(t *testing.T) {
	for _, digestFirst := range []bool{false, true} {
		g := subjectT(t)
		withFacet := readsT("r1", "ns", "T", "5")
		without := run("r2", openlineage.Complete, []openlineage.Dataset{ds("ns", "T", "5", nil)}, []openlineage.Dataset{ds("s3://o", "y", "", nil)})
		first, second := without, withFacet
		if digestFirst {
			first, second = withFacet, without
		}
		g, issues := importOL(t, g, first)
		if n := countCodeIn(issues, lineage.CodeVersionInTwoArtifacts); n != 0 {
			t.Errorf("digestFirst=%v: first import warned %d times", digestFirst, n)
		}
		g, issues = importOL(t, g, second)
		var versions []string
		for _, a := range g.Artifacts {
			if slices.ContainsFunc(a.Series, func(m lineage.Membership) bool { return m.Ref() == "ns/T@5" }) {
				versions = append(versions, a.ID)
			}
		}
		if len(versions) != 2 || countCodeIn(issues, lineage.CodeVersionInTwoArtifacts) != 1 {
			t.Errorf("digestFirst=%v: versions %v, issues %v", digestFirst, versions, issues)
		}
		// Pinned, not wanted: the event reaches what derives from ns/T@5
		// only, not what derives from the other artifact of the version.
		r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "ns/T@5"})
		if x, y := has(r, "s3://o/x-r1"), has(r, "s3://o/y"); x == y {
			t.Errorf("digestFirst=%v: event on ns/T@5 reaches s3://o/x-r1 %v, s3://o/y %v; want one of them", digestFirst, x, y)
		}
		for _, is := range issues {
			if is.Code == lineage.CodeVersionInTwoArtifacts && !strings.Contains(is.Message, `are both version "5" of "ns/T"`) {
				t.Errorf("message: %s", is.Message)
			}
		}
	}
}

func countCodeIn(issues []lineage.Issue, c lineage.IssueCode) int {
	n := 0
	for _, is := range issues {
		if is.Code == c {
			n++
		}
	}
	return n
}
