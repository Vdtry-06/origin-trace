package openlineage

import (
	"fmt"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// BenchmarkImportNotComplete imports 1000 failed runs into a graph of
// 100000 edges from completed runs. Each failed run writes a new dataset,
// so its cycle check is short and the time is in finding whether a
// completed run already recorded the edge (review of #78, F8). The
// origin-perf import benchmark has only completed runs and does not reach
// this code.
func BenchmarkImportNotComplete(b *testing.B) {
	const edges, failed = 100000, 1000
	g := &lineage.Graph{Version: lineage.Version}
	for i := 0; i <= edges; i++ {
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: fmt.Sprintf("s3://b/d%d", i), Kind: lineage.KindDataset, KindAssumed: true, URI: fmt.Sprintf("s3://b/d%d", i)})
		if i > 0 {
			g.Edges = append(g.Edges, lineage.Edge{From: fmt.Sprintf("s3://b/d%d", i-1), To: fmt.Sprintf("s3://b/d%d", i), Relation: "jobs/load",
				Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: fmt.Sprintf("c%d", i), Verification: lineage.Unsigned}}})
		}
	}
	var events []Event
	for i := 0; i < failed; i++ {
		e := complete(fmt.Sprintf("f%d", i), []Dataset{ds("s3://b", fmt.Sprintf("d%d", i*100), "")}, []Dataset{ds("s3://b", fmt.Sprintf("out%d", i), "")})
		e.EventType = Fail
		events = append(events, e)
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		out, issues, st := ToGraphWith(events, g, Options{JoinByURI: true})
		if lineage.HasErrors(issues) || st.Failed != failed || len(out.Edges) != edges+failed {
			b.Fatalf("stats %+v edges %d issues %d", st, len(out.Edges), len(issues))
		}
	}
}
