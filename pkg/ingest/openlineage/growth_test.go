package openlineage

import (
	"fmt"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// chainImport is an import of n runs, run i reading up to two earlier
// datasets and writing dataset i, into a graph that has an artifact without
// digest at each dataset's URI, joined by URI.
func chainImport(n int) ([]Event, *lineage.Graph) {
	g := &lineage.Graph{Version: lineage.Version}
	var evs []Event
	ds := func(i int) Dataset { return Dataset{Namespace: "s3://b", Name: fmt.Sprintf("d%d", i)} }
	for i := 0; i < n; i++ {
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: fmt.Sprintf("x%d", i), Kind: "dataset", URI: fmt.Sprintf("s3://b/d%d", i)})
		var in []Dataset
		if i > 0 {
			in = append(in, ds(i-1))
		}
		if i > 1 && i/2 != i-1 {
			in = append(in, ds(i/2))
		}
		job := &Job{Namespace: "ns", Name: "job"}
		id := &Run{RunID: fmt.Sprintf("run%d", i)}
		evs = append(evs,
			Event{EventType: "START", EventTime: "2026-01-01T00:00:00Z", Run: id, Job: job, Inputs: in},
			Event{EventType: Complete, EventTime: "2026-01-01T00:01:00Z", Run: id, Job: job, Outputs: []Dataset{ds(i)}})
	}
	return evs, g
}

// TestImportGrowsLinearly (#34): doubling the import at most about doubles
// the edges and artifacts the importer examines (ratio below 3); the code
// before #34 examined ×4. The count is a field of each import's merger, so
// the imports run in parallel (and under -race) and the same import counts
// the same every time.
func TestImportGrowsLinearly(t *testing.T) {
	sizes := []int{500, 1000}
	type count struct{ now, again, ref int }
	got := make([]count, len(sizes))
	t.Run("imports", func(t *testing.T) {
		for k, n := range sizes {
			evs, g := chainImport(n)
			for _, which := range []string{"now", "again", "ref"} {
				t.Run(fmt.Sprintf("%s-%d", which, n), func(t *testing.T) {
					t.Parallel()
					var out *lineage.Graph
					var issues []lineage.Issue
					var c int
					if which == "ref" {
						out, issues, _, c = refToGraphWith(evs, g, Options{JoinByURI: true})
					} else {
						out, issues, _, c = toGraph(evs, g, Options{JoinByURI: true})
					}
					if lineage.HasErrors(issues) || len(out.Edges) < n-1 {
						t.Fatalf("%d edges, %v", len(out.Edges), issues)
					}
					switch which {
					case "now":
						got[k].now = c
					case "again":
						got[k].again = c
					default:
						got[k].ref = c
					}
				})
			}
		}
	})
	for k, n := range sizes {
		if got[k].now != got[k].again {
			t.Errorf("%d runs: one import counted %d, the same import %d", n, got[k].now, got[k].again)
		}
	}
	now := float64(got[1].now) / float64(got[0].now)
	ref := float64(got[1].ref) / float64(got[0].ref)
	t.Logf("examined: %d -> %d (x%.2f); before #34 %d -> %d (x%.2f)", got[0].now, got[1].now, now, got[0].ref, got[1].ref, ref)
	if now >= 3 {
		t.Errorf("the import examines x%.2f when it doubles, want < 3", now)
	}
	if ref < 3 {
		t.Errorf("the code before #34 examines x%.2f when the import doubles: the test no longer tells them apart", ref)
	}
}
