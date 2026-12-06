package lineage

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Uncertain reports whether every evidence on e leaves open which content
// the step used or produced: each names the input without a digest
// (ByName) or is of a run that did not complete (Outcome). An edge with no
// evidence is not uncertain.
func Uncertain(e Edge) bool {
	if len(e.Evidence) == 0 {
		return false
	}
	for _, ev := range e.Evidence {
		if !ev.ByName && ev.Outcome == "" {
			return false
		}
	}
	return true
}

// HasUncertain reports whether g has an uncertain edge (see Uncertain).
func HasUncertain(g *Graph) bool {
	for _, e := range g.Edges {
		if Uncertain(e) {
			return true
		}
	}
	return false
}

// YieldUncertain removes, while g has a cycle with an uncertain edge on
// it, the uncertain edge of that cycle with the smallest Key, and calls
// warn for each edge removed. Importers call it before the graph is
// checked: an edge whose records name an input without a digest, or come
// from a run that did not complete, is not sure enough to make an import
// fail, and releases before v0.20.0 did not record it. A cycle of edges
// that are not uncertain is left as it is, for validation to report.
func YieldUncertain(g *Graph, warn func(Edge)) {
	if !HasUncertain(g) {
		return
	}
	for {
		cycle := FindCycle(g)
		if cycle == nil {
			return
		}
		drop := -1
		for _, ei := range cycle {
			if Uncertain(g.Edges[ei]) && (drop < 0 || g.Edges[ei].Key() < g.Edges[drop].Key()) {
				drop = ei
			}
		}
		if drop < 0 {
			return
		}
		warn(g.Edges[drop])
		g.Edges = append(g.Edges[:drop], g.Edges[drop+1:]...)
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

// YieldMessage is the warning for an edge YieldUncertain removed.
func YieldMessage(e Edge) string {
	var outcomes []string
	byName := false
	for _, ev := range e.Evidence {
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
		return fmt.Sprintf("edge %s -[%s]-> %s (outcome %s) removed: recorded only by runs that did not complete, it closes a cycle with lineage of completed runs",
			e.From, e.Relation, e.To, strings.Join(outcomes, ","))
	case len(outcomes) == 0:
		return fmt.Sprintf("edge %s -[%s]-> %s removed: recorded only by records that name the input without a digest (by_name), it closes a cycle with lineage that other records bind by digest",
			e.From, e.Relation, e.To)
	}
	return fmt.Sprintf("edge %s -[%s]-> %s (outcome %s) removed: recorded only by records that name the input without a digest (by_name) or by runs that did not complete, it closes a cycle with lineage that other records bind by digest",
		e.From, e.Relation, e.To, strings.Join(outcomes, ","))
}
