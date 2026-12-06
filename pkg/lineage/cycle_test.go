package lineage

import (
	"strings"
	"testing"
)

func TestYieldUncertain(t *testing.T) {
	sure := Evidence{Type: Execution, Ref: "s"}
	byName := Evidence{Type: Execution, Ref: "n", ByName: true}
	failed := Evidence{Type: Execution, Ref: "f", Outcome: OutcomeFailed}
	edge := func(from, to string, evs ...Evidence) Edge {
		return Edge{From: from, To: to, Relation: "derived_from", Evidence: evs}
	}
	keys := func(g *Graph) string {
		var out []string
		for _, e := range g.Edges {
			out = append(out, e.From+">"+e.To)
		}
		return strings.Join(out, " ")
	}
	cases := []struct {
		name    string
		edges   []Edge
		want    string // edges left
		removed int
	}{
		{"by_name edge on a cycle", []Edge{edge("a", "b", sure), edge("b", "a", byName)}, "a>b", 1},
		{"outcome edge on a cycle", []Edge{edge("a", "b", sure), edge("b", "a", failed)}, "a>b", 1},
		{"by_name and outcome evidence", []Edge{edge("a", "b", sure), edge("b", "a", byName, failed)}, "a>b", 1},
		// One evidence binds by digest: the edge is sure, the cycle stays.
		{"sure evidence next to by_name", []Edge{edge("a", "b", sure), edge("b", "a", byName, sure)}, "a>b b>a", 0},
		{"cycle of sure edges", []Edge{edge("a", "b", sure), edge("b", "a", sure)}, "a>b b>a", 0},
		{"edge without evidence", []Edge{edge("a", "b"), edge("b", "a")}, "a>b b>a", 0},
		// Two uncertain edges on the cycle: the one with the smaller key
		// goes, whatever the graph order; one is enough.
		{"smallest key", []Edge{edge("c", "a", byName), edge("a", "c", byName)}, "c>a", 1},
		{"smallest key, other order", []Edge{edge("a", "c", byName), edge("c", "a", byName)}, "c>a", 1},
		// Two cycles through the same by_name edge, and one more.
		{"two cycles", []Edge{edge("a", "b", sure), edge("b", "a", byName), edge("b", "c", sure), edge("c", "b", failed)}, "a>b b>c", 2},
		{"no cycle", []Edge{edge("a", "b", byName), edge("b", "c", failed)}, "a>b b>c", 0},
	}
	for _, c := range cases {
		g := &Graph{Edges: append([]Edge(nil), c.edges...)}
		var msgs []string
		YieldUncertain(g, func(e Edge) { msgs = append(msgs, YieldMessage(e)) })
		if got := keys(g); got != c.want || len(msgs) != c.removed {
			t.Errorf("%s: edges %q, %d removed (%v); want %q, %d", c.name, got, len(msgs), msgs, c.want, c.removed)
		}
	}
}

func TestYieldMessage(t *testing.T) {
	e := Edge{From: "a", To: "b", Relation: "derived_from"}
	for _, c := range []struct {
		evs  []Evidence
		want string
	}{
		{[]Evidence{{Outcome: OutcomeFailed}}, "(outcome failed) removed: recorded only by runs that did not complete"},
		{[]Evidence{{ByName: true}}, "removed: recorded only by records that name the input without a digest (by_name)"},
		{[]Evidence{{ByName: true}, {Outcome: OutcomeFailed}}, "(outcome failed) removed: recorded only by records that name the input without a digest (by_name) or by runs"},
	} {
		e.Evidence = c.evs
		if got := YieldMessage(e); !strings.Contains(got, c.want) {
			t.Errorf("%v: %q, want %q", c.evs, got, c.want)
		}
	}
}
