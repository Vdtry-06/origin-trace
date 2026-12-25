package openlineage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestNotCompleteEdgeLeftOutByLaterImport: import 1 records A -> B from a
// failed run R1; import 2 records B -> A from a completed run R2. Import 2
// works: the failed run's edge is left out of edges, with a warning, and
// kept in left_out_edges, and an event on A still reaches B.
func TestNotCompleteEdgeLeftOutByLaterImport(t *testing.T) {
	a, b := ds("s3://x", "a", ""), ds("s3://x", "b", "")
	r1 := complete("r1", []Dataset{a}, []Dataset{b})
	r1.EventType = Fail
	g, _, _ := mustGraph(t, []Event{r1}, nil)
	if len(g.Edges) != 1 || g.Edges[0].Evidence[0].Outcome != lineage.OutcomeFailed {
		t.Fatalf("import 1: %+v", g.Edges)
	}
	g, issues, _ := mustGraph(t, []Event{complete("r2", []Dataset{b}, []Dataset{a})}, g)
	if len(g.Edges) != 1 || g.Edges[0].From != "s3://x/b" || g.Edges[0].To != "s3://x/a" {
		t.Fatalf("import 2 edges: %+v", g.Edges)
	}
	if countCode(issues, lineage.CodeCycle) != 1 ||
		!strings.Contains(messages(issues), "edge s3://x/a -[airflow/daily]-> s3://x/b (outcome failed) left out of edges") ||
		!strings.Contains(messages(issues), "emit DatasetVersionDatasetFacet") {
		t.Errorf("issues: %v", issues)
	}
	if len(g.LeftOutEdges) != 1 || g.LeftOutEdges[0].From != "s3://x/a" {
		t.Fatalf("import 2 left out: %+v", g.LeftOutEdges)
	}
	// The failed run's lineage is recorded, so an event on its input reaches
	// its output (this reverses P3 of the review of #78, round 3).
	ix, _ := lineage.Build(g)
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "s3://x/a"}, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := rep.Results[0].Findings
	if len(fs) != 1 || fs[0].Artifact != "s3://x/b" || fs[0].Status != impact.NeedsReview {
		t.Errorf("event on a: %+v, want b needs_review", fs)
	}

	// An edge that a completed run records too is certain: it is
	// not left out, and the cycle is still an error.
	ok := complete("r0", []Dataset{a}, []Dataset{b})
	g, _, _ = mustGraph(t, []Event{r1, ok}, nil)
	_, issues, _ = ToGraph([]Event{complete("r2", []Dataset{b}, []Dataset{a})}, g)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), "cycle:") {
		t.Errorf("cycle with a completed edge: %v", issues)
	}
}
