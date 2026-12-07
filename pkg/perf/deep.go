package perf

import (
	"fmt"
	"strconv"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Deep shapes: graphs whose explanation paths are long, which is what makes
// impact's memory and output grow (issue #35). Generate's random graphs have
// paths of about ln(V) hops; these have paths of up to n hops.
const (
	// ShapeChain is N0 -> N1 -> ... -> N(n-1), every artifact with a digest,
	// every edge with execution evidence, and a use policy on N0.
	ShapeChain = "chain"
	// ShapeClearedChain is the same chain with an influence policy on N0
	// (threshold 0.5, clear_margin 0.1, method ablation) and a 0.01
	// measurement on N0 -> N1, so every other artifact is cleared.
	ShapeClearedChain = "cleared-chain"
	// ShapeSeries is a table merged into daily: T@v1 -> T@v2 -> ... -> T@vn
	// (Phase 11 dataset versions), each version read by 1 or 2 models
	// (alternating), the models without digests as OpenLineage records them,
	// and a use policy on T@v1. n = 1000 is under three years of daily
	// versions.
	ShapeSeries = "series"
)

// SeriesName is the dataset series of ShapeSeries.
const SeriesName = "iceberg://lake.example.com/sales.orders"

// DeepGraph returns the graph of shape with size n (n >= 2), and the ID of
// the artifact that carries the policy, where an event starts.
func DeepGraph(shape string, n int) (*lineage.Graph, string, error) {
	if n < 2 {
		return nil, "", fmt.Errorf("size %d: need at least 2", n)
	}
	g := &lineage.Graph{Version: lineage.Version}
	run := func(ref string) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned}}
	}
	switch shape {
	case ShapeChain, ShapeClearedChain:
		id := func(i int) string { return fmt.Sprintf("N%06d", i) }
		for i := 0; i < n; i++ {
			kind := lineage.KindModel
			if i == 0 {
				kind = lineage.KindDataset
			}
			g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: id(i), Kind: kind, Digests: map[string]string{"sha256": fmt.Sprintf("%064x", i+1)}})
		}
		for i := 1; i < n; i++ {
			e := lineage.Edge{From: id(i - 1), To: id(i), Relation: "built_from", Evidence: run(fmt.Sprintf("run-%d", i))}
			if shape == ShapeClearedChain && i == 1 {
				s := 0.01
				e.Evidence = append(e.Evidence, lineage.Evidence{Type: lineage.Influence, Score: &s, Method: "ablation"})
			}
			g.Edges = append(g.Edges, e)
		}
		p := lineage.Policy{ID: "p", Source: id(0), Trigger: lineage.TriggerUse}
		if shape == ShapeClearedChain {
			p = lineage.Policy{ID: "p", Source: id(0), Trigger: lineage.TriggerInfluence, Threshold: 0.5,
				InfluenceMethods: []string{"ablation"}, ClearMargin: 0.1}
		}
		g.Policies = []lineage.Policy{p}
		return g, id(0), nil
	case ShapeSeries:
		v := func(i int) string { return fmt.Sprintf("%s@v%d", SeriesName, i) }
		for i := 1; i <= n; i++ {
			g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: v(i), Kind: lineage.KindDataset,
				Series: []lineage.Membership{{Series: SeriesName, Version: "v" + strconv.Itoa(i), Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}}})
			if i > 1 {
				g.Edges = append(g.Edges, lineage.Edge{From: v(i - 1), To: v(i), Relation: "airflow://scheduler/orders.daily_merge",
					Evidence: run(fmt.Sprintf("merge-%d", i))})
			}
			for j := 0; j < 1+i%2; j++ {
				m := fmt.Sprintf("s3://models/churn/day-%d-%d", i, j)
				g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: m, Kind: lineage.KindModel})
				g.Edges = append(g.Edges, lineage.Edge{From: v(i), To: m, Relation: "airflow://scheduler/churn.train",
					Evidence: run(fmt.Sprintf("train-%d-%d", i, j))})
			}
		}
		g.Policies = []lineage.Policy{{ID: "p", Source: v(1), Trigger: lineage.TriggerUse}}
		return g, v(1), nil
	}
	return nil, "", fmt.Errorf("unknown shape %q (want %s, %s or %s)", shape, ShapeChain, ShapeClearedChain, ShapeSeries)
}
