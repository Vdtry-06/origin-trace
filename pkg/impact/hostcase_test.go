package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPostgresTargetHostCase: a Postgres table typed with an uppercase
// scheme or host finds the artifact import wrote in lowercase (#54); a
// graph from an older release, which holds the uppercase spelling, still
// resolves it as typed.
func TestPostgresTargetHostCase(t *testing.T) {
	const lower, upper = "postgres://db.example.com:5432/shop.public.orders", "POSTGRES://DB.Example.com:5432/shop.public.orders"
	graph := func(table string) *lineage.Index {
		ix, _ := lineage.Build(&lineage.Graph{
			Version:   lineage.Version,
			Artifacts: []lineage.Artifact{{ID: table, Kind: "dataset"}, {ID: "M", Kind: "model"}},
			Edges:     []lineage.Edge{{From: table, To: "M", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution}}}},
		})
		return ix
	}

	rep := analyze(t, graph(lower), lineage.Event{Type: lineage.DatasetRightRevoked, Target: upper}, nil)
	if rep.Event.Target != lower || statuses(rep.Results[0])["M"] != Affected {
		t.Errorf("target %q, results %+v", rep.Event.Target, rep.Results)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), upper+" normalized to "+lower) {
		t.Errorf("notes %v", rep.Notes)
	}
	// Database, schema and table are not lowered.
	if _, err := Analyze(graph(lower), lineage.Event{Type: lineage.DatasetRightRevoked, Target: "postgres://db.example.com:5432/Shop.Public.Orders"}, Options{}); err == nil {
		t.Error("an uppercase table name resolved to the lowercase one")
	}

	old := analyze(t, graph(upper), lineage.Event{Type: lineage.DatasetRightRevoked, Target: upper}, nil)
	if old.Event.Target != upper || strings.Contains(strings.Join(old.Notes, "\n"), "normalized") {
		t.Errorf("older graph: target %q, notes %v", old.Event.Target, old.Notes)
	}

	_, err := Analyze(graph(lower), lineage.Event{Type: lineage.DatasetRightRevoked, Target: "postgres://OTHER:5432/shop.public.orders"}, Options{})
	if err == nil || !strings.Contains(err.Error(), `"postgres://OTHER:5432/shop.public.orders"`) {
		t.Errorf("unknown target: %v", err)
	}
}
