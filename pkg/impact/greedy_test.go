package impact

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// How far the greedy suggestion of -gaps-k is from the best combination
// (RFC 0002, "Greedy, measured"). Nothing here is used by the tool: pair lookahead
// and bounded enumeration are compared with greedy, not offered.
//
// Full measurement (the default is a sample, for CI):
//
//	go test ./pkg/impact -run '^TestGreedyMeasure$' -v -count=1 -greedy-full
//	go test ./pkg/impact -run '^TestGreedyTiming$' -v -count=1 -greedy-full
var greedyFull = flag.Bool("greedy-full", false, "greedy measurement: all cases, not a sample")

const (
	greedyMaxK    = 4
	greedyMaxGaps = 20 // enumeration: at most 6,195 combinations of 1 to 4
)

// gapEval counts what a set of fills makes affected. Sets whose fills add
// edges, or raise a cleared edge, are analysed by impact on a filled copy,
// the others by the model greedy uses.
type gapEval struct {
	a     *gapAnalysis
	cands []*Gap
	copy  map[*Gap]bool
	sets  int
}

func newGapEval(a *gapAnalysis) *gapEval {
	e := &gapEval{a: a, copy: map[*Gap]bool{}}
	for _, g := range a.gaps {
		if !g.Kind.confirms() || g.na != "" {
			continue // greedy does not consider it either
		}
		e.cands = append(e.cands, g)
		e.copy[g] = a.needsCopy(g)
	}
	return e
}

// filled is the count by impact on a filled copy; ok is false when import
// would refuse the fills together (they close a cycle), or when two of them
// answer one question (alternative), which no suggestion takes.
func (e *gapEval) filled(S []*Gap) (n int, ok bool) {
	if alternatives(S) {
		return 0, false
	}
	st, ok := e.a.statusesUnder(S)
	for _, f := range e.a.nr {
		if st[e.a.statusKey(f)] == Affected {
			n++
		}
	}
	return n, ok
}

func (e *gapEval) count(S []*Gap) (n int, ok bool) {
	e.sets++
	if alternatives(S) {
		return 0, false
	}
	if slices.ContainsFunc(S, func(g *Gap) bool { return e.copy[g] }) {
		return e.filled(S)
	}
	aff := e.a.affectedUnder(S)
	for _, f := range e.a.nr {
		if aff[f] {
			n++
		}
	}
	return n, true
}

// best returns, for each size up to k, the most findings that a set of at
// most that size settles.
func (e *gapEval) best(k int) []int {
	out := make([]int, k+1)
	var S []*Gap
	var rec func(from int)
	rec = func(from int) {
		for i := from; i < len(e.cands); i++ {
			S = append(S, e.cands[i])
			if n, ok := e.count(S); ok && n > out[len(S)] {
				out[len(S)] = n
			}
			if len(S) < k {
				rec(i + 1)
			}
			S = S[:len(S)-1]
		}
	}
	rec(0)
	for i := 1; i <= k; i++ {
		out[i] = max(out[i], out[i-1])
	}
	return out
}

// pairs is greedy with lookahead on pairs: each step adds the gap, or the
// two gaps, with the most further findings per gap added.
func (e *gapEval) pairs(k int) int {
	var S []*Gap
	settled := 0
	for len(S) < k {
		var add []*Gap
		gain := 0
		try := func(T ...*Gap) {
			n, ok := e.count(append(slices.Clone(S), T...))
			if n -= settled; ok && n > 0 && (add == nil || n*len(add) > gain*len(T)) {
				add, gain = T, n
			}
		}
		for i, g := range e.cands {
			if slices.Contains(S, g) {
				continue
			}
			try(g)
			if len(S)+2 > k {
				continue
			}
			for _, h := range e.cands[i+1:] {
				if !slices.Contains(S, h) {
					try(g, h)
				}
			}
		}
		if add == nil {
			break
		}
		S = append(S, add...)
		settled += gain
	}
	return settled
}

// combos is the number of sets of 1 to k of n gaps.
func combos(n, k int) int {
	sum, c := 0, 1
	for i := 1; i <= k && i <= n; i++ {
		c = c * (n - i + 1) / i
		sum += c
	}
	return sum
}

// greedyGraph builds graphs from runs.
type greedyGraph struct{ g *lineage.Graph }

func newGreedyGraph(p lineage.Policy) *greedyGraph {
	b := &greedyGraph{g: &lineage.Graph{Version: lineage.Version, Policies: []lineage.Policy{p}}}
	b.art("S", true)
	return b
}

func usePolicy() lineage.Policy {
	return lineage.Policy{ID: "p", Source: "S", Trigger: lineage.TriggerUse, RequireVerified: true}
}

func (b *greedyGraph) art(id string, digest bool) string {
	a := lineage.Artifact{ID: id, Kind: lineage.KindDataset}
	if digest {
		a.SetDigest(fmt.Sprintf("sha256:%064x", len(b.g.Artifacts)+1))
	}
	b.g.Artifacts = append(b.g.Artifacts, a)
	return id
}

func (b *greedyGraph) edge(from, to string, ev ...lineage.Evidence) {
	b.g.Edges = append(b.g.Edges, lineage.Edge{From: from, To: to, Relation: "r", Evidence: ev})
}

func unsignedRun(ref string) lineage.Evidence {
	return lineage.Evidence{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned}
}

// trap is the family where greedy has no constant bound. decoys runs, each
// with two exports of S, look better than the first run of a chain of depth
// runs whose last run writes n models: only the whole chain is worth n.
func trap(n, decoys, depth int) *lineage.Graph {
	b := newGreedyGraph(usePolicy())
	for d := range decoys {
		for x := range 2 {
			b.edge("S", b.art(fmt.Sprintf("D%d-%d", d, x), true), unsignedRun(fmt.Sprintf("decoy-%d", d)))
		}
	}
	prev := "S"
	for i := range depth - 1 {
		next := b.art(fmt.Sprintf("C%d", i), true)
		b.edge(prev, next, unsignedRun(fmt.Sprintf("chain-%d", i)))
		prev = next
	}
	for i := range n {
		b.edge(prev, b.art(fmt.Sprintf("M%d", i), true), unsignedRun("train"))
	}
	return b.g
}

// both has one run that is unsigned and has no COMPLETE event, then n
// models, by a signed run. The attestation settles all of it alone: import
// adds it as a record of its own, with no failed outcome (#113). The event of
// a completed run settles nothing alone.
func both(n int) *lineage.Graph {
	b := newGreedyGraph(usePolicy())
	run := unsignedRun("run")
	run.Outcome = lineage.OutcomeNoEnd
	b.edge("S", b.art("A", true), run)
	for i := range n {
		b.edge("A", b.art(fmt.Sprintf("M%d", i), true), lineage.Evidence{Type: lineage.Execution, Ref: "train", Signer: "k1", Verification: lineage.SignatureValid})
	}
	return b.g
}

// pipeline draws a graph shaped like a training pipeline: layers of runs
// (export, clean, train, derive), each run reading one to three outputs of
// the layers before it and writing one or more. Some runs are signed, some
// did not complete, and some outputs are places, read by name. With
// unsigned > 0, exactly that many runs are unsigned and the rest signed.
func pipeline(r *rand.Rand, size, unsigned int) *lineage.Graph {
	p := usePolicy()
	influence := unsigned == 0 && r.IntN(4) == 0
	if influence {
		p.Trigger, p.Threshold = lineage.TriggerInfluence, 0.5
	}
	b := newGreedyGraph(p)
	type out struct {
		id    string
		place bool
	}
	high := 0.9
	signed, place := 0.2+0.6*r.Float64(), 0.3*r.Float64()
	prev, all := []out{{id: "S"}}, []out{{id: "S"}}
	fan := []int{3, 2, 3, 2}
	type run struct{ edges []int }
	var runs []run
	for layer := 0; len(all) < size; layer++ {
		var cur []out
		width := max(1, size/12+r.IntN(3))
		for w := 0; w < width && len(all) < size; w++ {
			ev := unsignedRun(fmt.Sprintf("run-%d-%d", layer, w))
			if unsigned == 0 {
				switch {
				case r.Float64() < signed:
					ev.Verification, ev.Signer = lineage.SignatureValid, "k1"
				case r.IntN(10) == 0:
					ev.Outcome = lineage.OutcomeNoEnd
				}
			}
			in := []out{prev[r.IntN(len(prev))]}
			for range r.IntN(3) {
				if o := all[r.IntN(len(all))]; !slices.Contains(in, o) {
					in = append(in, o)
				}
			}
			var rn run
			for range 1 + r.IntN(fan[layer%len(fan)]) {
				o := out{id: fmt.Sprintf("N%d", len(all)), place: unsigned == 0 && ev.Verification == lineage.Unsigned && r.Float64() < place}
				b.art(o.id, !o.place)
				for _, i := range in {
					e := ev
					e.ByName = i.place
					evs := []lineage.Evidence{e}
					if influence && r.IntN(3) > 0 {
						evs = append(evs, lineage.Evidence{Type: lineage.Influence, Method: "tracin", Score: &high, Signer: "k1", Verification: lineage.SignatureValid})
					}
					rn.edges = append(rn.edges, len(b.g.Edges))
					b.edge(i.id, o.id, evs...)
				}
				cur, all = append(cur, o), append(all, o)
			}
			runs = append(runs, rn)
		}
		prev = cur
	}
	if unsigned > 0 {
		for x, i := range r.Perm(len(runs)) {
			if x < unsigned {
				continue
			}
			for _, j := range runs[i].edges {
				b.g.Edges[j].Evidence[0].Verification, b.g.Edges[j].Evidence[0].Signer = lineage.SignatureValid, "k1"
			}
		}
	}
	return b.g
}

// search climbs from a random graph of unsigned runs to one where the best
// two gaps settle the most times what greedy's two settle.
func search(t *testing.T, seed uint64, steps int) *lineage.Graph {
	r := rand.New(rand.NewPCG(seed, 0x736561726368))
	const n, runs = 12, 8
	type genome [n - 1]struct{ from, run int } // edge into artifact i+1
	build := func(x genome) *lineage.Graph {
		b := newGreedyGraph(usePolicy())
		for i := range x {
			b.art(fmt.Sprintf("N%d", i+1), true)
		}
		for i, e := range x {
			from := "S"
			if e.from > 0 {
				from = fmt.Sprintf("N%d", e.from)
			}
			b.edge(from, fmt.Sprintf("N%d", i+1), unsignedRun(fmt.Sprintf("run-%d", e.run)))
		}
		return b.g
	}
	mutate := func(x genome) genome {
		i := r.IntN(len(x))
		x[i].from, x[i].run = r.IntN(i+1), r.IntN(runs)
		return x
	}
	fitness := func(x genome) float64 {
		gc := gapsOf(t, build(x), lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, 0)
		_, got := gc.a.greedy(2)
		return float64(newGapEval(gc.a).best(2)[2]) / float64(max(got, 1))
	}
	var cur genome
	for range 50 {
		cur = mutate(cur)
	}
	f := fitness(cur)
	for range steps {
		if x := mutate(cur); x != cur {
			if fx := fitness(x); fx >= f {
				cur, f = x, fx
			}
		}
	}
	return build(cur)
}

type greedyCase struct {
	family, name string
	g            *lineage.Graph
	event        lineage.Event
}

type greedyRow struct {
	family, name       string
	gaps, k            int
	greedy, pair, best int
	short              bool // greedy stopped before k gaps
}

func revoked(id string) lineage.Event {
	return lineage.Event{Type: lineage.DatasetRightRevoked, Target: id}
}

func exampleCases(t *testing.T) []greedyCase {
	files, err := filepath.Glob("../../examples/*/graph.json")
	if err != nil || len(files) == 0 {
		t.Fatal("no examples", err)
	}
	var out []greedyCase
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// Each source, with the graph's policies, and with one that
		// requires verified evidence.
		base, err := lineage.Parse(raw)
		if err != nil {
			t.Fatal(f, err)
		}
		for _, a := range base.Artifacts {
			if slices.ContainsFunc(base.Edges, func(e lineage.Edge) bool { return e.To == a.ID }) {
				continue
			}
			name := filepath.Base(filepath.Dir(f)) + " " + a.ID
			strict := *base
			strict.Policies = []lineage.Policy{{ID: "strict", Source: a.ID, Trigger: lineage.TriggerUse, RequireVerified: true}}
			out = append(out, greedyCase{"C examples", name, base, revoked(a.ID)}, greedyCase{"C examples", name + " (require_verified)", &strict, revoked(a.ID)})
		}
	}
	return out
}

// TestGreedyMeasure compares greedy with the best combination and with
// pair lookahead for k = 1 to 4. With k = 1 greedy must be the best.
func TestGreedyMeasure(t *testing.T) {
	random, pipes, seeds, steps := 200, 60, 2, 40
	if *greedyFull {
		random, pipes, seeds, steps = 6000, 2000, 20, 400
	}
	cases := exampleCases(t)
	for i := range random {
		c := genLeverageCase(rand.New(rand.NewPCG(uint64(i+1), 0x6f726967)))
		cases = append(cases, greedyCase{"A random", fmt.Sprintf("seed %d", i+1), c.g, c.event})
	}
	for i := range pipes {
		r := rand.New(rand.NewPCG(uint64(i+1), 0x70697065))
		cases = append(cases, greedyCase{"B pipeline", fmt.Sprintf("seed %d", i+1), pipeline(r, 10+r.IntN(51), 0), revoked("S")})
	}
	for n := 1; n <= 50; n++ {
		for d := 1; d <= 3; d++ {
			cases = append(cases, greedyCase{"D trap, 2 in series", fmt.Sprintf("N=%d decoys=%d", n, d), trap(n, d, 2), revoked("S")})
		}
		for d := 1; d <= 2; d++ {
			cases = append(cases, greedyCase{"D trap, 3 in series", fmt.Sprintf("N=%d decoys=%d", n, d), trap(n, d+1, 3), revoked("S")})
		}
	}
	rows := make([][]greedyRow, len(cases)+seeds)
	skipped := make([]string, len(rows))
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				if i < len(cases) {
					rows[i], skipped[i] = measureGreedy(t, cases[i], i%20 == 0)
				} else {
					s := uint64(i - len(cases) + 1)
					rows[i], skipped[i] = measureGreedy(t, greedyCase{"E search", fmt.Sprintf("seed %d", s), search(t, s, steps), revoked("S")}, true)
				}
			}
		}()
	}
	for i := range rows {
		next <- len(rows) - 1 - i // the searches, which take longest, first
	}
	close(next)
	wg.Wait()

	skips := map[string]int{}
	for i, s := range skipped {
		if s != "" {
			fam := "E search"
			if i < len(cases) {
				fam = cases[i].family
			}
			skips[fam+": "+s]++
		}
	}
	t.Logf("not measured: %v", skips)
	reportGreedy(t, slices.Concat(rows...))
}

func measureGreedy(t *testing.T, c greedyCase, check bool) ([]greedyRow, string) {
	gc := gapsOf(t, c.g, c.event, 0)
	if gc == nil {
		return nil, "no needs_review finding"
	}
	e := newGapEval(gc.a)
	switch {
	case len(e.cands) == 0:
		return nil, "no gap to choose"
	case len(e.cands) > greedyMaxGaps:
		return nil, fmt.Sprintf("more than %d gaps", greedyMaxGaps)
	}
	best := e.best(greedyMaxK)
	if best[greedyMaxK] == 0 {
		return nil, "no combination settles anything"
	}
	var out []greedyRow
	for k := 1; k <= greedyMaxK; k++ {
		S, got := gc.a.greedy(k)
		n, ok := e.count(S)
		if !ok {
			t.Errorf("%s %s k=%d: import refuses greedy's gaps together", c.family, c.name, k)
			return nil, ""
		}
		if n != got {
			t.Errorf("%s %s k=%d: greedy says %d, impact %d", c.family, c.name, k, got, n)
		}
		if check { // the model against impact on the filled graph
			if m, _ := e.filled(S); m != n {
				t.Errorf("%s %s k=%d: the model counts %d, impact %d", c.family, c.name, k, n, m)
			}
		}
		// The suggestion: with at most k gaps, the best combination,
		// unless import refuses to fill them all together.
		sug, settles, method := gc.a.suggest(k)
		if m, ok := e.filled(sug); !ok || m != settles || settles < got || len(sug) > k {
			t.Errorf("%s %s k=%d: %d gaps suggested for %d findings, impact %d", c.family, c.name, k, len(sug), settles, m)
		}
		if _, ok := e.filled(e.cands); len(e.cands) <= k && ok && (settles != best[k] || method != SuggestAll) {
			t.Errorf("%s %s k=%d: %s suggestion settles %d, best %d", c.family, c.name, k, method, settles, best[k])
		}
		row := greedyRow{c.family, c.name, len(e.cands), k, got, e.pairs(k), best[k], len(S) < k}
		if row.greedy > row.best || row.pair > row.best || (k == 1 && row.greedy != row.best) {
			t.Errorf("not possible: %+v", row)
		}
		out = append(out, row)
	}
	return out, ""
}

func reportGreedy(t *testing.T, rows []greedyRow) {
	type key struct {
		family string
		k      int
	}
	groups := map[key][]greedyRow{}
	var keys []key
	easy := map[key]int{}
	for _, r := range rows {
		if r.best == 0 {
			continue
		}
		k := key{r.family, r.k}
		if r.gaps <= r.k {
			easy[k]++
			if r.greedy < r.best {
				easy[key{r.family, -r.k}]++
			}
			continue
		}
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], r)
	}
	slices.SortFunc(keys, func(x, y key) int {
		if x.family != y.family {
			return strings.Compare(x.family, y.family)
		}
		return x.k - y.k
	})
	var b strings.Builder
	b.WriteString("more gaps than k only\n| Graphs | k | Cases | Greedy best | Mean | 5% | Worst | Findings missed | Stopped early / chose wrong | Pairs best | Pairs worst |\n|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---|\n")
	for _, k := range keys {
		g := groups[k]
		ratio := func(r greedyRow) float64 { return float64(r.greedy) / float64(r.best) }
		pair := func(r greedyRow) float64 { return float64(r.pair) / float64(r.best) }
		slices.SortStableFunc(g, func(x, y greedyRow) int { return x.pair*y.best - y.pair*x.best })
		wp := g[0]
		slices.SortStableFunc(g, func(x, y greedyRow) int { return x.greedy*y.best - y.greedy*x.best })
		var ok, okPair, early, wrong, missed, total int
		var sum float64
		for _, r := range g {
			sum += ratio(r)
			missed, total = missed+r.best-r.greedy, total+r.best
			if r.pair == r.best {
				okPair++
			}
			switch {
			case r.greedy == r.best:
				ok++
			case r.short:
				early++
			default:
				wrong++
			}
		}
		n := len(g)
		fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% | %.3f | %.2f | %.2f (%d of %d, %s) | %d of %d | %d / %d | %.1f%% | %.2f (%d of %d, %s) |\n",
			k.family, k.k, n, 100*float64(ok)/float64(n), sum/float64(n), ratio(g[n/20]), ratio(g[0]), g[0].greedy, g[0].best, g[0].name,
			missed, total, early, wrong, 100*float64(okPair)/float64(n), pair(wp), wp.pair, wp.best, wp.name)
	}
	t.Log(b.String())
	b.Reset()
	for _, k := range keys {
		if easy[k] > 0 {
			fmt.Fprintf(&b, "%s k=%d: %d of %d; ", k.family, k.k, easy[key{k.family, -k.k}], easy[k])
		}
	}
	t.Logf("at most k gaps, greedy below the best: %s", b.String())
	for _, budget := range []int{100, 1000, 10000} {
		in, all := 0, 0
		for _, r := range rows {
			if r.family == "B pipeline" && r.k == 3 {
				all++
				if combos(r.gaps, 3) <= budget {
					in++
				}
			}
		}
		t.Logf("B pipeline, k=3: %d of %d cases have at most %d combinations", in, all, budget)
	}
}

// TestGreedyTrap pins the counterexample: greedy settles 2(k-1)+1 findings
// whatever n is, and the best k gaps n+2(k-2)+1, so the ratio goes to 0.
func TestGreedyTrap(t *testing.T) {
	for k := 2; k <= 4; k++ {
		for _, n := range []int{1, 10, 50} {
			gc := gapsOf(t, trap(n, k-1, 2), revoked("S"), k)
			_, got := gc.a.greedy(k)
			best := newGapEval(gc.a).best(k)[k]
			if want := 2*(k-1) + 1; got != want || best != max(want, n+1+2*(k-2)) {
				t.Errorf("k=%d n=%d: greedy %d, best %d", k, n, got, best)
			}
		}
	}
}

// TestUnverifiedFillOfIncompleteRun (#113): signing is enough for a run that
// is unsigned and did not complete.
func TestUnverifiedFillOfIncompleteRun(t *testing.T) {
	gc := gapsOf(t, both(5), revoked("S"), 2)
	if len(gc.r.Ranked) != 1 || gc.r.Ranked[0].Kind != GapUnverified || *gc.r.Ranked[0].IfConfirmed != 6 || gc.r.NoLeverage != 1 {
		t.Errorf("ranked %+v, %d that settle nothing", gc.r.Ranked, gc.r.NoLeverage)
	}
}

// TestGapsNotMonotone: filling more can settle less. A declared edge the
// policy accepts is affected; the version the failed run read, recorded,
// puts a record of a run that did not complete on the same edge, which
// declared evidence does not lift. Import does the same
// (TestVersionFillLowersByImport).
func TestGapsNotMonotone(t *testing.T) {
	c := genLeverageCase(rand.New(rand.NewPCG(946, 0x6f726967)))
	gc := gapsOf(t, c.g, c.event, 0)
	e := newGapEval(gc.a)
	gap := func(key string) *Gap {
		for _, g := range e.cands {
			if g.key == key {
				return g
			}
		}
		t.Fatalf("no gap %q", key)
		return nil
	}
	edge, version := gap("not_accepted\x00e\x0012"), gap("version_unknown\x00v\x00N05\x00N00")
	one, _ := e.filled([]*Gap{edge})
	two, ok := e.filled([]*Gap{edge, version})
	if one != 1 || two != 0 || !ok {
		t.Errorf("one gap settles %d, both %d, want 1 and 0", one, two)
	}
}

// twoVersions is table T, written from S, and its versions V0 and V1, each
// derived from T by another run. Recording that every run read V0, or V1, is
// possible; both close the cycle V0 -> V1 -> V0.
func twoVersions() *lineage.Graph {
	p := usePolicy()
	p.RequireVerified = false
	p.AcceptEvidence = []lineage.EvidenceType{lineage.Declared}
	b := newGreedyGraph(p)
	table := b.art("T", false)
	b.edge("S", table, lineage.Evidence{Type: lineage.Declared, Ref: "load", Verification: lineage.Unsigned})
	for i := range 2 {
		v := b.art(fmt.Sprintf("V%d", i), true)
		b.g.Artifacts[len(b.g.Artifacts)-1].Series = []lineage.Membership{{Series: table, Version: fmt.Sprint(i),
			Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		b.edge(table, v, unsignedRun(fmt.Sprintf("update-%d", i)))
	}
	return b.g
}

// TestGreedyNeverSuggestsACycle: each version settles its own finding, but
// import refuses the records of both together, so greedy takes one of them.
func TestGreedyNeverSuggestsACycle(t *testing.T) {
	gc := gapsOf(t, twoVersions(), revoked("S"), 2)
	var versions []*Gap
	for _, g := range gc.a.gaps {
		if g.Kind == GapVersionUnknown {
			versions = append(versions, g)
			if _, ok := gc.a.filledGraph([]*Gap{g}); !ok || g.confirmed != 1 {
				t.Errorf("%q alone: settles %d, builds %t", g.key, g.confirmed, ok)
			}
		}
	}
	if len(versions) != 2 {
		t.Fatalf("%d version gaps", len(versions))
	}
	if _, ok := gc.a.filledGraph(versions); ok {
		t.Error("both versions together close no cycle")
	}
	S, n := gc.a.greedy(4)
	if _, ok := gc.a.filledGraph(S); !ok || n != 2 {
		t.Errorf("greedy chose %d gaps, %d findings, builds %t", len(S), n, ok)
	}
	if !slices.ContainsFunc(S, func(g *Gap) bool { return g.Kind == GapVersionUnknown }) {
		t.Error("greedy chose no version gap: the case tests nothing")
	}
}

// TestSuggestAllGaps: with at most k gaps to fill, the suggestion compares
// greedy with filling all of them.
func TestSuggestAllGaps(t *testing.T) {
	// The one generated pipeline (RFC 0002, "Greedy, measured") where greedy
	// settles less than the best with at most 3 gaps: the by_name gap of a
	// run and its unverified gap help only together.
	r := rand.New(rand.NewPCG(892, 0x70697065))
	gc := gapsOf(t, pipeline(r, 10+r.IntN(51), 0), revoked("S"), 3)
	if S, got := gc.a.greedy(3); len(S) != 1 || got != 1 {
		t.Errorf("seed 892: greedy chose %d gaps, %d findings", len(S), got)
	}
	if s := gc.r.Suggestion; s == nil || len(s.Gaps) != 3 || s.Settles != 2 || s.Method != SuggestAll {
		t.Errorf("seed 892: suggestion %+v", s)
	}
	// A gap that adds nothing is left out: of 3, greedy takes none, and 2
	// together settle 1 finding.
	c := genLeverageCase(rand.New(rand.NewPCG(2368, 0x6f726967)))
	gc = gapsOf(t, c.g, c.event, 3)
	if len(newGapEval(gc.a).cands) != 3 {
		t.Fatalf("seed 2368: %d gaps", len(newGapEval(gc.a).cands))
	}
	if s := gc.r.Suggestion; s == nil || len(s.Gaps) != 2 || s.Settles != 1 || s.Method != SuggestAll {
		t.Errorf("seed 2368: suggestion %+v", s)
	}
	// More gaps than k: greedy, as before.
	if s := gapsOf(t, trap(10, 1, 2), revoked("S"), 2).r.Suggestion; s == nil || s.Method != SuggestGreedy || s.Settles != 3 {
		t.Errorf("3 gaps, k=2: suggestion %+v", s)
	}
	// Fills that import refuses together, because they close a cycle, and
	// that are alternatives (two versions of T, each copying T's record
	// "load"): not suggested together. Every other gap is in greedy's
	// choice, so filling all that can be filled together is that choice.
	gc = gapsOf(t, twoVersions(), revoked("S"), 4)
	cands := newGapEval(gc.a).cands
	if _, ok := gc.a.filledGraph(cands); ok || len(cands) > 4 || !alternatives(cands) {
		t.Fatal("twoVersions: the gaps fit in k, and import accepts them all or none are alternatives")
	}
	S, want := gc.a.greedy(4)
	sug, n, method := gc.a.suggest(4)
	versions := 0
	for _, g := range sug {
		if g.Kind == GapVersionUnknown {
			versions++
		}
	}
	if _, ok := gc.a.filledGraph(sug); !ok || n != want || len(sug) != len(S) || versions != 1 || method != SuggestAll {
		t.Errorf("twoVersions: %s suggestion of %d gaps (%d versions) settles %d, builds %t; greedy %d", method, len(sug), versions, n, ok, want)
	}
}

// TestGreedyTiming times the three on pipelines with 20 unsigned runs, for
// k = 3. Pairs and enumeration analyse one set at a time; greedy analyses
// 64 gaps per pass.
func TestGreedyTiming(t *testing.T) {
	sizes := []int{100}
	if *greedyFull {
		sizes = []int{100, 1000, 10000, 100000}
	}
	for _, n := range sizes {
		g := pipeline(rand.New(rand.NewPCG(1, 0x74696d65)), n, 20)
		gc := gapsOf(t, g, revoked("S"), 0)
		if gc == nil {
			t.Fatalf("%d artifacts: nothing needs review", n)
		}
		e := newGapEval(gc.a)
		start := time.Now()
		_, got := gc.a.greedy(3)
		dg := time.Since(start)
		e.sets = 0
		start = time.Now()
		p := e.pairs(3)
		dp, sp := time.Since(start), e.sets
		e.sets = 0
		start = time.Now()
		best := e.best(3)[3]
		db, sb := time.Since(start), e.sets
		t.Logf("| %d | %d | %d | %v (%d) | %v (%d, %d sets) | %v (%d, %d sets) |", len(g.Artifacts), len(g.Edges), len(e.cands), dg, got, dp, p, sp, db, best, sb)
	}
}

// TestVersionGapsAreAlternatives: the version_unknown gaps of one table,
// for different versions, that copy a record in common answer one
// question, which version that record wrote or read. A suggestion takes at
// most one of them, though import accepts both records. Before, greedy and
// all_gaps took both and promised what each settles alone, added up. The
// seeds are those where they did: the property tests' stream (P) and
// TestGreedyMeasure's random graphs (A).
func TestVersionGapsAreAlternatives(t *testing.T) {
	cases := []struct {
		name string
		r    *rand.Rand
		prop bool
	}{
		{"P seed 56", rand.New(rand.NewPCG(56, 0x6f726967)), true},
		{"P seed 249", rand.New(rand.NewPCG(249, 0x6f726967)), true},
		{"P seed 1695", rand.New(rand.NewPCG(1695, 0x6f726967)), true},
		{"A seed 3461", rand.New(rand.NewPCG(3461, 0x6f726967)), false},
		{"A seed 4859", rand.New(rand.NewPCG(4859, 0x6f726967)), false},
	}
	for _, c := range cases {
		if c.prop {
			genCase(c.r) // forEachCase draws its graph first
		}
		lc := genLeverageCase(c.r)
		gc := gapsOf(t, lc.g, lc.event, 0)
		if gc == nil {
			t.Fatalf("%s: no gaps", c.name)
		}
		pairs := 0 // version gaps of one table that share a record
		for i, g := range gc.a.gaps {
			for _, h := range gc.a.gaps[i+1:] {
				if g.Kind == GapVersionUnknown && h.Kind == GapVersionUnknown && g.table == h.table && alternative(g, []*Gap{h}) {
					pairs++
				}
			}
		}
		if pairs == 0 {
			t.Errorf("%s: no two versions of one table share a record", c.name)
		}
		for k := 2; k <= 4; k++ {
			S, n, method := gc.a.suggest(k)
			tables := map[string]string{}
			for _, g := range S {
				if g.Kind != GapVersionUnknown {
					continue
				}
				if v, ok := tables[g.table]; ok {
					t.Errorf("%s k=%d: %s suggestion fills %s and %s of %s (settles %d)", c.name, k, method, v, g.version, g.table, n)
				}
				tables[g.table] = g.version
			}
		}
	}
}
