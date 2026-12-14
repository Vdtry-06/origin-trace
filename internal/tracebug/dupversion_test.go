package tracebug

import (
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestVersionIsOneArtifact (review of #78, round 3, P4a; format v1):
// ns/T@5 with the digest facet is the content the in-toto subject names
// (sha256:e…); ns/T@5 without the facet is the same version. In either
// order the graph holds one artifact that is version 5 of ns/T, and an
// event on ns/T@5 reaches what derives from both runs. Before format v1
// they were two artifacts (version_in_two_artifacts), and the event
// reached one of them.
func TestVersionIsOneArtifact(t *testing.T) {
	for _, digestFirst := range []bool{false, true} {
		g := subjectT(t)
		withFacet := readsT("r1", "ns", "T", "5")
		without := run("r2", openlineage.Complete, []openlineage.Dataset{ds("ns", "T", "5", nil)}, []openlineage.Dataset{ds("s3://o", "y", "", nil)})
		first, second := without, withFacet
		if digestFirst {
			first, second = withFacet, without
		}
		g, _ = importOL(t, g, first)
		g, issues := importOL(t, g, second)
		var versions []string
		for _, a := range g.Artifacts {
			if slices.ContainsFunc(a.Series, func(m lineage.Membership) bool { return m.Ref() == "ns/T@5" }) {
				versions = append(versions, a.ID)
			}
		}
		if want := "sha256:" + hex("e", 12); len(versions) != 1 || versions[0] != want || countCodeIn(issues, lineage.CodeVersionInTwoArtifacts) != 0 {
			t.Errorf("digestFirst=%v: versions %v, want [%s]; issues %v", digestFirst, versions, want, issues)
		}
		r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "ns/T@5"})
		if x, y := has(r, "s3://o/x-r1"), has(r, "s3://o/y"); !x || !y {
			t.Errorf("digestFirst=%v: event on ns/T@5 reaches s3://o/x-r1 %v, s3://o/y %v; want both", digestFirst, x, y)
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
