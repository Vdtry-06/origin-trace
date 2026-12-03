package audit

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestEdgeIdentity (#43): testdata/edge-identity.json holds the two edges
// of #43, x -[r]-> "y -[r]-> z" and "x -[r]-> y" -[r]-> z, whose plain keys
// were the same text; two identical edges S -[r]-> D with different
// evidence; and an artifact named "A -[r]-> B" next to an edge A -[r]-> B
// that is not on the event's paths.
//
// Each hop shows its own edge's evidence, and coverage gaps are on the
// paths by their edge, not by text equal to a reached artifact's ID.
func TestEdgeIdentity(t *testing.T) {
	g, err := lineage.Load(filepath.Join("testdata", "edge-identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	r := analysed(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"})

	refs := map[string][]string{} // artifact -> refs on its last hop
	for _, p := range r.Policies {
		for _, f := range p.Findings {
			path := f.Path()
			last := path[len(path)-1]
			for _, row := range last.Evidence {
				refs[f.Artifact] = append(refs[f.Artifact], row.Ref)
			}
		}
	}
	for id, want := range map[string][]string{
		"y -[r]-> z": {"run-A"},  // was the rows of "x -[r]-> y" -[r]-> z: none
		"z":          nil,        // was run-A
		"D":          {"run-D1"}, // the edge impact chose, not the last duplicate
		"A -[r]-> B": {"run-2"},
	} {
		if !slices.Equal(refs[id], want) {
			t.Errorf("%s: evidence %q, want %q", id, refs[id], want)
		}
	}

	for _, gap := range r.Coverage.OnPaths {
		if gap.Item == "A -[r]-> B" && (gap.Metric == coverage.DeclaredOnlyEdges || gap.Metric == coverage.EdgesWithoutValid) {
			t.Errorf("edge A -[r]-> B is not on the paths, but %s lists it", gap.Metric)
		}
	}
	want := []string{`"x" -["r"]-> "y -[r]-> z"`, `"x -[r]-> y" -["r"]-> "z"`}
	var got []string
	for _, gap := range r.Coverage.OnPaths {
		if gap.Metric == coverage.EdgesWithoutValid && slices.Contains(want, gap.Item) {
			got = append(got, gap.Item)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("edges without valid evidence on the paths: %q, want %q", got, want)
	}
}
