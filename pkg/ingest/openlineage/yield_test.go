package openlineage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestNotCompleteEdgeYieldsToLaterImport (review of #78, F4): import 1
// records A -> B from a failed run R1; import 2 records B -> A from a
// completed run R2. Import 2 works: the failed run's edge is removed with
// a warning and R2's edge kept, as v0.19.1 (which gave R1 no edge) did.
func TestNotCompleteEdgeYieldsToLaterImport(t *testing.T) {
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
		!strings.Contains(messages(issues), "edge s3://x/a -[airflow/daily]-> s3://x/b (outcome failed) removed") {
		t.Errorf("issues: %v", issues)
	}

	// An edge that a completed run records too is certain: it does not
	// yield, and the cycle is still an error.
	ok := complete("r0", []Dataset{a}, []Dataset{b})
	g, _, _ = mustGraph(t, []Event{r1, ok}, nil)
	_, issues, _ = ToGraph([]Event{complete("r2", []Dataset{b}, []Dataset{a})}, g)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), "cycle:") {
		t.Errorf("cycle with a completed edge: %v", issues)
	}
}
