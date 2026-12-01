package bench

// GT names a ground-truth model: how true influence carries over several hops.
type GT string

const (
	// Bottleneck: a node is truly affected when some path from the source has
	// every edge's true score >= tau. This is the same rule pkg/impact applies
	// to observed scores, so perfect evidence gives a perfect score by
	// construction (the upper bound).
	Bottleneck GT = "bottleneck"
	// Product: influence attenuates along a path; a node is truly affected when
	// some path's product of true scores is >= tau. pkg/impact does not model
	// this, so it tests the tool under a mismatched influence model.
	Product GT = "product"
)

// GTs lists the models in report order.
var GTs = []GT{Bottleneck, Product}

// Affected returns, for every node, whether it is truly affected when src is
// revoked under model m and threshold tau. src itself is not included.
func (w World) Affected(src int, tau float64, m GT) []bool {
	n := len(w.Nodes)
	in := make([][]int, n)
	for i, e := range w.Edges {
		in[e.To] = append(in[e.To], i)
	}
	// Nodes are in topological order, so one pass computes the best path value.
	best := make([]float64, n) // bottleneck: max over paths of min; product: max over paths of product
	reach := make([]bool, n)
	reach[src] = true
	best[src] = 1
	for v := src + 1; v < n; v++ {
		for _, ei := range in[v] {
			e := w.Edges[ei]
			if !reach[e.From] {
				continue
			}
			var val float64
			if m == Product {
				val = float64(best[e.From] * e.Score)
			} else {
				val = min(best[e.From], e.Score)
			}
			if !reach[v] || val > best[v] {
				best[v], reach[v] = val, true
			}
		}
	}
	out := make([]bool, n)
	for v := range out {
		out[v] = v != src && reach[v] && best[v] >= tau
	}
	return out
}
