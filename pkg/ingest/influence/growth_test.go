package influence

import (
	"fmt"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// chainImport is a graph of n artifacts, each derived from up to two
// earlier ones, and one report with a result for every edge.
func chainImport(n int) ([]Report, *lineage.Graph) {
	g := &lineage.Graph{Version: lineage.Version}
	rep := Report{Version: "origin-trace/influence-report/v0", Method: "ablation", MeasuredAt: "2026-11-20T09:00:00Z", Source: "rep.json"}
	for i := 0; i < n; i++ {
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: fmt.Sprintf("m%d", i), Kind: "model"})
		var parents []int
		if i > 0 {
			parents = append(parents, i-1)
		}
		if i > 1 && i/2 != i-1 {
			parents = append(parents, i/2)
		}
		for _, j := range parents {
			from, to := fmt.Sprintf("m%d", j), fmt.Sprintf("m%d", i)
			g.Edges = append(g.Edges, lineage.Edge{From: from, To: to, Relation: "fine_tuned_from"})
			s := 0.5
			rep.Results = append(rep.Results, Result{From: from, To: to, Score: &s})
		}
	}
	return []Report{rep}, g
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
			reps, g := chainImport(n)
			for _, which := range []string{"now", "again", "ref"} {
				t.Run(fmt.Sprintf("%s-%d", which, n), func(t *testing.T) {
					t.Parallel()
					var out *lineage.Graph
					var issues []lineage.Issue
					var c int
					if which == "ref" {
						out, issues, c = refToGraph(reps, g)
					} else {
						out, issues, c = toGraph(reps, g)
					}
					if len(issues) > 0 || len(out.Edges[len(out.Edges)-1].Evidence) != 1 {
						t.Fatalf("issues %v", issues)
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
			t.Errorf("%d artifacts: one import counted %d, the same import %d", n, got[k].now, got[k].again)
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

// BenchmarkImport (#34) imports about 10K and 100K results (one per edge)
// with the importer and with the code before #34, for docs/performance.md:
//
//	go test -run '^$' -bench Import -benchtime 1x ./pkg/ingest/influence
func BenchmarkImport(b *testing.B) {
	for _, n := range []int{5000, 50000} {
		in, g := chainImport(n)
		for _, which := range []string{"now", "before"} {
			b.Run(fmt.Sprintf("n=%d/%s", n, which), func(b *testing.B) {
				var out *lineage.Graph
				for b.Loop() {
					if which == "before" {
						out, _, _ = refToGraph(in, g)
					} else {
						out, _, _ = toGraph(in, g)
					}
				}
				b.ReportMetric(float64(len(out.Edges)), "edges")
			})
		}
	}
}
