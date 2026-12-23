package impact

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// bestWithoutAlternatives is the most needs_review findings that any set of
// at most k gaps settles once imported, among the sets with no two
// alternatives (the copy decides, as for the suggestion). ok is false when
// there are too many gaps to try them all.
func bestWithoutAlternatives(a *gapAnalysis, k int) (best int, ok bool) {
	var cand []*Gap
	for _, g := range a.gaps {
		if g.Kind.confirms() && g.na == "" {
			cand = append(cand, g)
		}
	}
	if len(cand) > 12 {
		return 0, false
	}
	var rec func(i int, cur []*Gap)
	rec = func(i int, cur []*Gap) {
		if len(cur) > 0 && !alternatives(cur) {
			if m, ok := a.settledOnCopy(cur); ok && m > best {
				best = m
			}
		}
		if i == len(cand) || len(cur) == k {
			return
		}
		rec(i+1, append(slices.Clone(cur), cand[i]))
		rec(i+1, cur)
	}
	rec(0, nil)
	return best, true
}

// hasAlternatives reports whether two gaps of a that can confirm are
// alternatives.
func hasAlternatives(a *gapAnalysis) bool {
	var pool []*Gap
	for _, g := range a.gaps {
		if g.Kind.confirms() && g.na == "" {
			pool = append(pool, g)
		}
	}
	return alternatives(pool)
}

// checkAllGaps fails when an all_gaps suggestion of gc settles fewer
// findings than a set of at most k gaps without alternatives, holds two
// alternatives, or reports a count the copy does not give.
func checkAllGaps(t *testing.T, name string, gc *gapCase, k int) (method string, n, best int) {
	t.Helper()
	S, n, method := gc.a.suggest(k)
	if alternatives(S) {
		t.Errorf("%s k=%d: %s suggestion holds two alternatives", name, k, method)
	}
	if m, ok := gc.a.settledOnCopy(S); ok && m != n {
		t.Errorf("%s k=%d: %s suggestion claims %d, the copy gives %d", name, k, method, n, m)
	}
	best, ok := bestWithoutAlternatives(gc.a, k)
	if !ok {
		return method, n, -1
	}
	if method == SuggestAll && n < best {
		t.Errorf("%s k=%d: all_gaps settles %d, a set of at most %d gaps without alternatives settles %d", name, k, n, k, best)
	}
	return method, n, best
}

// The cases of the review where all_gaps kept the first alternative found
// and a set with another settled more: P56 (k=3, 4) settled 1 of 2, P3013 1
// of 3, A5222 0 of 2. "P" draws a property case first, as forEachCase does.
func TestAllGapsTriesEveryAlternative(t *testing.T) {
	cases := []struct {
		name string
		seed uint64
		prop bool
		ks   []int
	}{
		{"P56", 56, true, []int{3, 4}},
		{"P3013", 3013, true, []int{2, 3, 4}},
		{"A5222", 5222, false, []int{2, 3, 4}},
	}
	for _, c := range cases {
		r := rand.New(rand.NewPCG(c.seed, 0x6f726967))
		if c.prop {
			genCase(r)
		}
		lc := genLeverageCase(r)
		gc := gapsOf(t, lc.g, lc.event, 0)
		if gc == nil {
			t.Fatalf("%s: no gaps", c.name)
		}
		if !hasAlternatives(gc.a) {
			t.Fatalf("%s: no gaps are alternatives: the case no longer tests them", c.name)
		}
		improved := false
		for _, k := range c.ks {
			method, n, best := checkAllGaps(t, c.name, gc, k)
			t.Logf("%s k=%d: %s settles %d, best without alternatives %d", c.name, k, method, n, best)
			if best > 0 && n == best {
				improved = true
			}
		}
		if !improved {
			t.Errorf("%s: no k gives the best set", c.name)
		}
	}
}

// Every generated case with alternatives, from both generators: all_gaps
// is never below the best set without alternatives.
func TestAllGapsNotBelowBestSweep(t *testing.T) {
	seeds := uint64(8000)
	if testing.Short() {
		seeds = 1000
	}
	checked := 0
	for _, prop := range []bool{false, true} {
		for s := range seeds {
			r := rand.New(rand.NewPCG(s, 0x6f726967))
			if prop {
				genCase(r)
			}
			lc := genLeverageCase(r)
			gc := gapsOf(t, lc.g, lc.event, 0)
			if gc == nil || !hasAlternatives(gc.a) {
				continue
			}
			for k := 2; k <= 4; k++ {
				if _, _, best := checkAllGaps(t, fmt.Sprintf("%s%d", map[bool]string{false: "A", true: "P"}[prop], s), gc, k); best >= 0 {
					checked++
				}
			}
		}
	}
	t.Logf("%d suggestions with alternatives checked", checked)
	if checked == 0 {
		t.Fatal("no case with alternatives")
	}
}
