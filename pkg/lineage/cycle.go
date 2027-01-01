package lineage

import (
	"fmt"
	"iter"
	"slices"
	"sort"
	"strings"
)

// Uncertain reports whether the evidence on e leaves open which content the
// step used or produced: every record names the input without a digest
// (ByName) or is of a run that did not complete (Outcome). Influence
// evidence is ignored: a measurement on an edge does not record the step.
// An edge with no other evidence is not uncertain.
func Uncertain(e Edge) bool {
	found := false
	for _, ev := range e.Evidence {
		if ev.Type == Influence {
			continue
		}
		if !ev.ByName && ev.Outcome == "" {
			return false
		}
		found = true
	}
	return found
}

// SelfEdge reports whether e joins an artifact to itself: records, one or
// several, give its two ends one digest, version or name (Reassemble). It is
// kept, in LeftOutEdges: the two can be different things, such as a file and
// its copy, and a record that joins them may be wrong.
func SelfEdge(e Edge) bool { return e.From == e.To }

// LeftOutWhy says why n edges are left out, self of them self-edges, after
// "left out": "for a cycle", or what else holds.
func LeftOutWhy(n, self int) string {
	switch self {
	case 0:
		return "for a cycle"
	case n:
		return "with one artifact at both ends"
	}
	return fmt.Sprintf("(%d for a cycle, %d with one artifact at both ends)", n-self, self)
}

// HasUncertain reports whether g has an uncertain edge (see Uncertain) in
// Edges.
func HasUncertain(g *Graph) bool { return slices.ContainsFunc(g.Edges, Uncertain) }

// RestoreLeftOut puts the edges left out for a cycle back into g.Edges, in
// canonical order. Importers call it first, before they index the edges,
// and SplitUncertain last: what is left out is then a function of every
// recorded edge, not of which import came first.
func RestoreLeftOut(g *Graph) {
	if len(g.LeftOutEdges) == 0 {
		return
	}
	g.Edges = append(slices.Clip(g.Edges), g.LeftOutEdges...)
	g.LeftOutEdges = nil
	canonicalizeEdges(g.Edges)
}

// SplitUncertain moves every uncertain edge of g that lies on a cycle (both
// its ends are in one strongly connected component of the edges), and every
// self-edge, whatever its evidence (SelfEdge), to LeftOutEdges, and returns
// the edges moved. An edge whose records name an
// input without a digest, or come from a run that did not complete, is not
// sure enough to make an import fail; a cycle of other edges is left as it
// is, for validation to report. No edge is chosen over another, so the
// split depends on the edges only.
func SplitUncertain(g *Graph) []Edge {
	if !slices.ContainsFunc(g.Edges, func(e Edge) bool { return SelfEdge(e) || Uncertain(e) }) {
		return nil
	}
	comp := components(g.Edges)
	var kept, out []Edge
	for _, e := range g.Edges {
		if SelfEdge(e) || comp[e.From] == comp[e.To] && Uncertain(e) {
			out = append(out, e)
		} else {
			kept = append(kept, e)
		}
	}
	if len(out) > 0 {
		g.Edges, g.LeftOutEdges = kept, append(g.LeftOutEdges, out...)
		if g.Edges == nil {
			g.Edges = []Edge{} // "edges" is always an array
		}
	}
	return out
}

// UncertainOnCycle reports whether an uncertain edge of es lies on a cycle
// of es: whether SplitUncertain would leave an edge of them out.
func UncertainOnCycle(es []Edge) bool {
	if !slices.ContainsFunc(es, Uncertain) {
		return false
	}
	comp := components(es)
	return slices.ContainsFunc(es, func(e Edge) bool { return e.From != e.To && comp[e.From] == comp[e.To] && Uncertain(e) })
}

// NewlyLeftOut returns the edges of out that before did not already leave
// out. rename gives the ID each ID of before now names; nil for none.
func NewlyLeftOut(out []Edge, before *Graph, rename map[string]string) []Edge {
	if before == nil || len(before.LeftOutEdges) == 0 {
		return out
	}
	now := func(id string) string {
		if r, ok := rename[id]; ok {
			return r
		}
		return id
	}
	old := map[EdgeKey]bool{}
	for _, e := range before.LeftOutEdges {
		old[EdgeKey{now(e.From), now(e.To), e.Relation}] = true
	}
	var fresh []Edge
	for _, e := range out {
		if !old[EdgeKey{e.From, e.To, e.Relation}] {
			fresh = append(fresh, e)
		}
	}
	return fresh
}

// components returns, for each end of the edges es, the number of its
// strongly connected component (Tarjan, iterative: a long chain does not
// deepen the stack).
func components(es []Edge) map[string]int {
	id := map[string]int{}
	num := func(s string) int {
		n, ok := id[s]
		if !ok {
			n = len(id)
			id[s] = n
		}
		return n
	}
	ends := make([][2]int, len(es))
	for i, e := range es {
		ends[i] = [2]int{num(e.From), num(e.To)}
	}
	out := make([][]int, len(id))
	for _, e := range ends {
		out[e[0]] = append(out[e[0]], e[1])
	}
	index, low, comp := make([]int, len(id)), make([]int, len(id)), make([]int, len(id))
	for i := range comp {
		comp[i] = -1
	}
	next, found := 1, 0
	var stack []int // visited, component not known yet
	type frame struct{ n, i int }
	for root := range out {
		if index[root] != 0 {
			continue
		}
		var calls []frame
		enter := func(n int) {
			index[n], low[n] = next, next
			next++
			stack = append(stack, n)
			calls = append(calls, frame{n: n})
		}
		enter(root)
		for len(calls) > 0 {
			f := &calls[len(calls)-1]
			n := f.n
			if f.i < len(out[n]) {
				m := out[n][f.i]
				f.i++
				switch {
				case index[m] == 0:
					enter(m)
				case comp[m] < 0:
					low[n] = min(low[n], index[m])
				}
				continue
			}
			calls = calls[:len(calls)-1]
			if len(calls) > 0 {
				p := calls[len(calls)-1].n
				low[p] = min(low[p], low[n])
			}
			if low[n] != index[n] {
				continue
			}
			for {
				m := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				comp[m] = found
				if m == n {
					break
				}
			}
			found++
		}
	}
	byID := make(map[string]int, len(id))
	for s, n := range id {
		byID[s] = comp[n]
	}
	return byID
}

// NumRecorded is the number of recorded edges of g: Edges, then
// LeftOutEdges.
func (g *Graph) NumRecorded() int { return len(g.Edges) + len(g.LeftOutEdges) }

// RecordedEdge returns recorded edge i of g and whether it is left out for
// a cycle: Edges[i], or LeftOutEdges[i-len(Edges)].
func (g *Graph) RecordedEdge(i int) (e *Edge, leftOut bool) {
	if i < len(g.Edges) {
		return &g.Edges[i], false
	}
	return &g.LeftOutEdges[i-len(g.Edges)], true
}

// RecordedEdges yields every recorded edge of g with its number (see
// RecordedEdge): those of Edges, then those left out for a cycle. A reader
// that asks what the records say, rather than walks the acyclic graph,
// reads these.
func (g *Graph) RecordedEdges() iter.Seq2[int, *Edge] {
	return func(yield func(int, *Edge) bool) {
		for i := range g.NumRecorded() {
			if e, _ := g.RecordedEdge(i); !yield(i, e) {
				return
			}
		}
	}
}

// FindCycle returns the edge indices of one cycle in g, or nil.
// Deterministic: nodes and edges are visited in sorted order.
func FindCycle(g *Graph) []int {
	out := map[string][]int{}
	nodes := map[string]bool{}
	for i, e := range g.Edges {
		out[e.From] = append(out[e.From], i)
		nodes[e.From], nodes[e.To] = true, true
	}
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, es := range out {
		sort.Slice(es, func(a, b int) bool { return g.Edges[es[a]].To < g.Edges[es[b]].To })
	}

	const (
		white = iota
		grey
		black
	)
	state := map[string]int{}
	var stack []int
	var visit func(n string) []int
	visit = func(n string) []int {
		state[n] = grey
		for _, ei := range out[n] {
			to := g.Edges[ei].To
			switch state[to] {
			case grey:
				path := append(append([]int(nil), stack...), ei)
				for k := range path {
					if g.Edges[path[k]].From == to {
						return path[k:]
					}
				}
			case white:
				stack = append(stack, ei)
				if c := visit(to); c != nil {
					return c
				}
				stack = stack[:len(stack)-1]
			}
		}
		state[n] = black
		return nil
	}
	for _, id := range ids {
		if state[id] == white {
			if c := visit(id); c != nil {
				return c
			}
		}
	}
	return nil
}

// LeftOutIssue is the warning for an edge SplitUncertain left out; hint, if
// any, follows the message of an edge left out for a cycle.
func LeftOutIssue(e Edge, hint string) (IssueCode, string) {
	if SelfEdge(e) {
		return CodeSelfEdgeKept, fmt.Sprintf("edge %s left out of edges: its two ends are one artifact, since records give both the same digest, version or name. It is kept in left_out_edges, and impact counts it needs_review at most", e.Key())
	}
	return CodeCycle, LeftOutMessage(e) + hint
}

// LeftOutMessage is the warning for an edge left out for a cycle.
func LeftOutMessage(e Edge) string {
	var outcomes []string
	byName := false
	for _, ev := range e.Evidence {
		if ev.Type == Influence {
			continue
		}
		if ev.Outcome != "" {
			if !slices.Contains(outcomes, string(ev.Outcome)) {
				outcomes = append(outcomes, string(ev.Outcome))
			}
		} else {
			byName = true
		}
	}
	slices.Sort(outcomes)
	switch {
	case !byName:
		return fmt.Sprintf("edge %s -[%s]-> %s (outcome %s) left out of edges: recorded only by runs that did not complete, it lies on a cycle. It is kept in left_out_edges, and impact counts it needs_review at most",
			e.From, e.Relation, e.To, strings.Join(outcomes, ","))
	case len(outcomes) == 0:
		return fmt.Sprintf("edge %s -[%s]-> %s left out of edges: recorded only by records that name the input without a digest (by_name), it lies on a cycle. It is kept in left_out_edges, and impact counts it needs_review at most",
			e.From, e.Relation, e.To)
	}
	return fmt.Sprintf("edge %s -[%s]-> %s (outcome %s) left out of edges: recorded only by records that name the input without a digest (by_name) or by runs that did not complete, it lies on a cycle. It is kept in left_out_edges, and impact counts it needs_review at most",
		e.From, e.Relation, e.To, strings.Join(outcomes, ","))
}
