package importreport

import (
	"slices"
	"testing"
)

// write is a report of a write from before to after; after "" is a failed
// import, which wrote nothing.
func write(before, after string) *Report {
	r := New("openlineage", "dev")
	r.Graph.Before, r.Graph.After = before, after
	if after == "" {
		r.Fail(ErrParse)
	}
	return r
}

func TestChain(t *testing.T) {
	a, b, c, d, x := Digest([]byte("a")), Digest([]byte("b")), Digest([]byte("c")), Digest([]byte("d")), Digest([]byte("x"))
	v1 := New("intoto", "dev")
	v1.Schema, v1.Graph = SchemaV1, nil
	for _, tc := range []struct {
		name    string
		reports []*Report
		graph   string
		status  string
		on      []bool
		gaps    int
	}{
		{"none given", nil, a, ChainUnknown, []bool{}, 0},
		{"one import", []*Report{write(NoGraph, a)}, a, ChainComplete, []bool{true}, 0},
		{"three in order", []*Report{write(NoGraph, a), write(a, b), write(b, c)}, c, ChainComplete, []bool{true, true, true}, 0},
		{"given in any order", []*Report{write(b, c), write(NoGraph, a), write(a, b)}, c, ChainComplete, []bool{true, true, true}, 0},
		{"stale: the graph changed after", []*Report{write(NoGraph, a), write(a, b)}, c, ChainStale, []bool{true, true}, 1},
		{"stale: another graph's reports", []*Report{write(x, d)}, c, ChainStale, []bool{false}, 1},
		{"broken in the middle", []*Report{write(NoGraph, a), write(b, c)}, c, ChainBroken, []bool{true, true}, 1},
		{"broken at the start", []*Report{write(a, b), write(b, c)}, c, ChainBroken, []bool{true, true}, 1},
		{"between two breaks: stray", []*Report{write(NoGraph, a), write(b, c), write(d, x)}, x, ChainBroken, []bool{true, false, true}, 1},
		{"stray report", []*Report{write(NoGraph, a), write(x, d), write(a, b)}, b, ChainComplete, []bool{true, false, true}, 0},
		{"given twice", []*Report{write(NoGraph, a), write(NoGraph, a)}, a, ChainComplete, []bool{false, true}, 0},
		{"changed nothing", []*Report{write(NoGraph, a), write(a, a), write(a, b), write(b, b)}, b, ChainComplete, []bool{true, true, true, true}, 0},
		{"back to an earlier state", []*Report{write(NoGraph, a), write(a, b), write(b, a)}, a, ChainComplete, []bool{true, true, true}, 0},
		{"failed on the chain", []*Report{write(NoGraph, a), write(a, ""), write(a, b), write(b, "")}, b, ChainComplete, []bool{true, true, true, true}, 0},
		{"failed creating the graph", []*Report{write(NoGraph, ""), write(NoGraph, a)}, a, ChainComplete, []bool{true, true}, 0},
		{"failed elsewhere", []*Report{write(NoGraph, a), write(x, "")}, a, ChainComplete, []bool{true, false}, 0},
		{"failed before reading", []*Report{write(NoGraph, a), write("", "")}, a, ChainComplete, []bool{true, false}, 0},
		{"failed on the root part", []*Report{write(NoGraph, a), write(a, ""), write(b, c)}, c, ChainBroken, []bool{true, true, true}, 1},
		{"a v1 report: unknown", []*Report{write(NoGraph, a), v1, write(x, d)}, a, ChainUnknown, []bool{true, true, true}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Chain(tc.reports, tc.graph)
			if got.Status != tc.status || !slices.Equal(got.OnChain, tc.on) || got.Gaps != tc.gaps {
				t.Errorf("got %s %v gaps %d, want %s %v gaps %d", got.Status, got.OnChain, got.Gaps, tc.status, tc.on, tc.gaps)
			}
		})
	}
}

// TestChainLoops: walking back from a graph that went A -> B -> A -> B
// stops, and takes every report.
func TestChainLoops(t *testing.T) {
	a, b := Digest([]byte("a")), Digest([]byte("b"))
	rs := []*Report{write(NoGraph, a), write(a, b), write(b, a), write(a, b)}
	got := Chain(rs, b)
	if got.Status != ChainComplete || got.Stray() != 0 {
		t.Errorf("%+v", got)
	}
	// Without the first report the walk ends, at a, without looping.
	if got := Chain(rs[1:], b); got.Status != ChainBroken || got.Stray() != 0 {
		t.Errorf("%+v", got)
	}
}
