package intoto

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// chainImport is n provenance statements, statement i building artifact i
// from up to two earlier ones, into a graph that has a dataset without
// digest at each artifact's URI, joined by URI.
func chainImport(n int) ([]Statement, *lineage.Graph) {
	g := &lineage.Graph{Version: lineage.Version}
	desc := func(i int) ResourceDescriptor {
		return ResourceDescriptor{URI: fmt.Sprintf("s3://b/a%d", i), Digest: map[string]string{"sha256": fmt.Sprintf("%064x", i+1)}}
	}
	var sts []Statement
	for i := 0; i < n; i++ {
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: fmt.Sprintf("x%d", i), Kind: "dataset", URI: fmt.Sprintf("s3://b/a%d", i)})
		var deps []ResourceDescriptor
		if i > 0 {
			deps = append(deps, desc(i-1))
		}
		if i > 1 && i/2 != i-1 {
			deps = append(deps, desc(i/2))
		}
		pred, _ := json.Marshal(map[string]any{
			"buildDefinition": map[string]any{"buildType": "t", "resolvedDependencies": deps},
			"runDetails":      map[string]any{"builder": map[string]any{"id": "ci"}},
		})
		sts = append(sts, Statement{Type: "https://in-toto.io/Statement/v1", Subject: []ResourceDescriptor{desc(i)},
			PredicateType: SLSAProvenance1, Predicate: pred, Source: fmt.Sprintf("att%d", i), Verification: lineage.Unverified})
	}
	return sts, g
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
	opt := Options{JoinByURI: true}
	t.Run("imports", func(t *testing.T) {
		for k, n := range sizes {
			sts, g := chainImport(n)
			for _, which := range []string{"now", "again", "ref"} {
				t.Run(fmt.Sprintf("%s-%d", which, n), func(t *testing.T) {
					t.Parallel()
					var out *lineage.Graph
					var issues []lineage.Issue
					var c int
					if which == "ref" {
						out, issues, c = refToGraphWith(sts, g, opt)
					} else {
						out, issues, c = toGraph(sts, g, opt)
					}
					if lineage.HasErrors(issues) || len(out.Edges) < n-1 || len(out.Artifacts) != n {
						t.Fatalf("%d edges, %d artifacts, %v", len(out.Edges), len(out.Artifacts), issues)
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
			t.Errorf("%d statements: one import counted %d, the same import %d", n, got[k].now, got[k].again)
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

// BenchmarkImport (#34) imports about 10K and 100K edges (5K and 50K
// statements, joined by URI) with the importer and with the code before
// #34, for docs/performance.md:
//
//	go test -run '^$' -bench Import -benchtime 1x ./pkg/ingest/intoto
func BenchmarkImport(b *testing.B) {
	for _, n := range []int{5000, 50000} {
		in, g := chainImport(n)
		for _, which := range []string{"now", "before"} {
			b.Run(fmt.Sprintf("n=%d/%s", n, which), func(b *testing.B) {
				var out *lineage.Graph
				for b.Loop() {
					if which == "before" {
						out, _, _ = refToGraphWith(in, g, Options{JoinByURI: true})
					} else {
						out, _, _ = toGraph(in, g, Options{JoinByURI: true})
					}
				}
				b.ReportMetric(float64(len(out.Edges)), "edges")
			})
		}
	}
}
