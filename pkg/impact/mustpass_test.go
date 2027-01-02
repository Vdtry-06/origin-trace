package impact

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
)

// randomSupport is a support graph over arts artifacts (two nodes each) with
// edges in both directions, so most have cycles, and gaps that label and
// block some of them. Every node with an in-edge is reached from a source,
// as in the support graph newGapAnalysis builds.
func randomSupport(r *rand.Rand, arts, gaps int) *gapAnalysis {
	a := &gapAnalysis{order: make([]string, arts), isSrc: make([]bool, arts), sup: make([][]supIn, 2*arts)}
	for i := range gaps {
		a.gaps = append(a.gaps, &Gap{id: i})
	}
	some := func() []int32 {
		var out []int32
		for i := range gaps {
			if r.Intn(2*gaps) == 0 {
				out = append(out, int32(i))
			}
		}
		return out
	}
	a.isSrc[r.Intn(arts)] = true
	reached := []int32{int32(2 * slices.Index(a.isSrc, true))}
	in := map[int32]bool{reached[0]: true}
	for range r.Intn(4 * arts) {
		from, to := reached[r.Intn(len(reached))], int32(r.Intn(2*arts))
		a.sup[to] = append(a.sup[to], supIn{from: from, labels: some(), blocks: some()})
		if !in[to] {
			in[to] = true
			reached = append(reached, to)
		}
	}
	return a
}

// The sparse must pass gives what the dense one does on support graphs with
// backward edges and cycles, for every node a source reaches, and keeps
// nothing from one call to the next.
func TestMustPassSparseDense(t *testing.T) {
	back, cyclic, nonzero := 0, 0, 0
	for seed := range int64(20_000) {
		r := rand.New(rand.NewSource(seed))
		a := randomSupport(r, 2+r.Intn(8), 1+r.Intn(5))
		a.prepareMust()
		if a.supBack {
			back++
			if len(a.comps.start)-1 < len(a.sup) {
				cyclic++
			}
		}
		for range 3 {
			chunk := slices.Clone(a.gaps)
			r.Shuffle(len(chunk), func(i, j int) { chunk[i], chunk[j] = chunk[j], chunk[i] })
			chunk = chunk[:1+r.Intn(len(chunk))]
			blocks := r.Intn(2) == 0
			got, touched := a.mustPass(chunk, blocks)
			got, touched = slices.Clone(got), slices.Clone(touched)
			denseGapPasses = true
			want, _ := a.mustPass(chunk, blocks)
			denseGapPasses = false
			for n := range a.sup {
				if len(a.sup[n]) == 0 {
					continue // a source, or not reached
				}
				if got[n] != want[n] {
					t.Fatalf("seed %d, blocks %v: node %d: sparse %b, dense %b\n%v", seed, blocks, n, got[n], want[n], a.sup)
				}
				if (got[n] != 0) != slices.Contains(touched, int32(n)) {
					t.Fatalf("seed %d, blocks %v: node %d: must %b, touched %v", seed, blocks, n, got[n], touched)
				}
				if got[n] != 0 {
					nonzero++
				}
			}
		}
	}
	t.Logf("%d support graphs with a backward edge, %d with a cycle, %d nodes with a must", back, cyclic, nonzero)
	if back == 0 || cyclic == 0 || nonzero == 0 {
		t.Error("the generated support graphs do not cover the pass")
	}
}

// One backward edge that closes no cycle must not make the pass visit the
// whole graph (#175).
func TestMustPassVisitsWhatLabelsReach(t *testing.T) {
	const arts = 1000
	a := &gapAnalysis{order: make([]string, arts), isSrc: make([]bool, arts), sup: make([][]supIn, 2*arts), gaps: []*Gap{{id: 0}}}
	a.isSrc[1] = true
	for i := 2; i < arts; i++ {
		a.sup[2*i] = []supIn{{from: int32(2 * (i - 1))}}
	}
	a.sup[0] = []supIn{{from: int32(2 * (arts - 1)), labels: []int32{0}}}
	must, touched := a.mustPass(a.gaps, false)
	if !a.supBack {
		t.Fatal("the support graph has no backward edge")
	}
	if fmt.Sprint(touched) != "[0]" || must[0] != 1 {
		t.Errorf("touched %v, must[0] = %b; want only node 0", touched, must[0])
	}
}

// findComponents against the definition: two nodes are in one component
// when each reaches the other, and an edge between two components goes to
// the higher number.
func TestFindComponents(t *testing.T) {
	for seed := range int64(3_000) {
		r := rand.New(rand.NewSource(seed))
		n := 1 + r.Intn(10)
		out := make([][]int32, n)
		reach := make([][]bool, n)
		for v := range reach {
			reach[v] = make([]bool, n)
			reach[v][v] = true
		}
		for range r.Intn(2 * n) {
			v, w := r.Intn(n), r.Intn(n)
			out[v] = append(out[v], int32(w))
			reach[v][w] = true
		}
		for k := range n {
			for v := range n {
				for w := range n {
					reach[v][w] = reach[v][w] || reach[v][k] && reach[k][w]
				}
			}
		}
		c := findComponents(out)
		for v := range n {
			if !slices.Contains(c.members(c.of[v]), int32(v)) {
				t.Fatalf("seed %d: node %d is not a member of its component", seed, v)
			}
			for w := range n {
				if (c.of[v] == c.of[w]) != (reach[v][w] && reach[w][v]) {
					t.Fatalf("seed %d: nodes %d and %d: components %d and %d, out %v", seed, v, w, c.of[v], c.of[w], out)
				}
			}
			for _, w := range out[v] {
				if c.of[w] < c.of[v] {
					t.Fatalf("seed %d: edge %d to %d goes from component %d to %d", seed, v, w, c.of[v], c.of[w])
				}
			}
		}
		if len(c.nodes) != n {
			t.Fatalf("seed %d: %d members of %d nodes", seed, len(c.nodes), n)
		}
	}
}

// TestCandidates: a pass that touched few nodes gives only the needs_review
// findings among them, in report order; one that touched many gives them all.
func TestCandidates(t *testing.T) {
	const n = 400
	a := &gapAnalysis{order: make([]string, n)}
	for f := n - 1; f >= 0; f -= 2 { // the odd artifacts, in reverse
		a.nr = append(a.nr, f)
	}
	few := newCandidates(a)
	few.add([]int32{2 * 7, 2*9 + 1, 2 * 10, 2 * 31}, 2)
	few.add([]int32{5, 7, 8}, 1)
	if got := few.findings(); !slices.Equal(got, []int{31, 7, 5}) {
		t.Errorf("few touched: %v, want [31 7 5]", got)
	}
	many := newCandidates(a)
	many.add([]int32{5}, 1)
	many.add(make([]int32, len(a.nr)/8+1), 2)
	many.add([]int32{5}, 1) // a later pass over few nodes does not narrow it
	if got := many.findings(); !slices.Equal(got, a.nr) {
		t.Errorf("many touched: %d findings, want all %d", len(got), len(a.nr))
	}
}
