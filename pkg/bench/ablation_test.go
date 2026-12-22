package bench

// Ablation of the model on the benchmark: which part of it (signatures,
// the third state) changes the results. The tool is not changed. Level L1
// rewrites the observed graph before the tool sees it, so that every
// measurement whose signature fails reads as valid; two-state levels read
// the tool's three states as yes/no.
//
// TestAblation writes docs/bench/ablation.md with -update and otherwise
// fails when that file differs from what it computes:
//
//	go test ./pkg/bench -run 'TestAblation$' -update
//
// It runs the benchmark's setting (seed 1, 20 graphs, 5 queries per
// setting) in a few seconds, so CI runs it in full. L2 and L3 at the
// default setting are the evidence-conservative row of docs/bench/results.csv.

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var update = flag.Bool("update", false, "TestAblation: rewrite docs/bench/ablation.md")

const ablationFile = "../../docs/bench/ablation.md"

// Levels of the ablation, in order.
const (
	lAncestry = iota // L0: ancestry
	lNoSig           // L1: evidence, signatures ignored, needs_review counted as yes
	lSig             // L2: evidence, signatures checked, needs_review counted as yes
	lSigNo           // L2': as L2, needs_review counted as no
	lThree           // L3: three states: L2's flagged set, needs_review reported apart
	nLevels
)

var levelNames = [nLevels]string{"L0 ancestry", "L1 signatures ignored", "L2 signatures checked, doubt = yes", "L2' signatures checked, doubt = no", "L3 three states"}

// ignoreSignatures returns og with every invalid signature read as valid.
func ignoreSignatures(og *lineage.Graph) *lineage.Graph {
	c := *og
	c.Edges = make([]lineage.Edge, len(og.Edges))
	for i, e := range og.Edges {
		e.Evidence = append([]lineage.Evidence(nil), e.Evidence...)
		for j := range e.Evidence {
			if e.Evidence[j].Verification == lineage.InvalidSignature {
				e.Evidence[j].Verification = lineage.SignatureValid
			}
		}
		c.Edges[i] = e
	}
	return &c
}

type ablationKey struct {
	cfg string
	gt  GT
	l   int
}

// ablation computes the counts of every level, setting and ground truth,
// and the names of the settings in order.
func ablation(t *testing.T, o Options) (map[ablationKey]*Counts, []string) {
	tot := map[ablationKey]*Counts{}
	var cfgs []string
	for _, c := range Configs() {
		name := c.Group + " " + c.Value
		cfgs = append(cfgs, name)
		for gi := 0; gi < o.Graphs; gi++ {
			w := Generate(c.Shape, newRNG(o.Seed, uint64(4*gi)))
			og := Observe(w, c.Evid, newRNG(o.Seed, uint64(4*gi+1)), newRNG(o.Seed, uint64(4*gi+2)))
			sources := pick(newRNG(o.Seed, uint64(4*gi+3)), w.Raw, o.Queries)
			for _, s := range sources {
				og.Policies = append(og.Policies, lineage.Policy{ID: "q-" + w.Nodes[s].ID, Source: w.Nodes[s].ID,
					Trigger: lineage.TriggerInfluence, Threshold: c.Tau, InfluenceMethods: []string{Method}, ClearMargin: c.ClearMargin})
			}
			ix, _ := lineage.Build(og)
			ixU, _ := lineage.Build(ignoreSignatures(og))
			index := map[string]int{}
			for i, n := range w.Nodes {
				index[n.ID] = i
			}
			run := func(ix *lineage.Index, mode impact.Mode, id string) []impact.Status {
				rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: id}, impact.Options{Mode: mode, PolicyID: "q-" + id})
				if err != nil {
					t.Fatal(err)
				}
				st := make([]impact.Status, len(w.Nodes))
				for i := range st {
					st[i] = -1
				}
				for _, f := range rep.Results[0].Findings {
					st[index[f.Artifact]] = f.Status
				}
				return st
			}
			for _, s := range sources {
				id := w.Nodes[s].ID
				anc, evU, ev := run(ix, impact.ModeAncestry, id), run(ixU, impact.ModeEvidence, id), run(ix, impact.ModeEvidence, id)
				for _, gt := range GTs {
					truth := w.Affected(s, c.Tau, gt)
					for l := 0; l < nLevels; l++ {
						k := ablationKey{name, gt, l}
						if tot[k] == nil {
							tot[k] = &Counts{}
						}
						cnt := Counts{Queries: 1}
						for v, aff := range truth {
							var st []impact.Status
							var flag bool
							switch l {
							case lAncestry:
								st, flag = anc, anc[v] == impact.Affected
							case lNoSig:
								st, flag = evU, evU[v] == impact.Affected || evU[v] == impact.NeedsReview
							case lSig, lThree:
								st, flag = ev, ev[v] == impact.Affected || ev[v] == impact.NeedsReview
							case lSigNo:
								st, flag = ev, ev[v] == impact.Affected
							}
							if l == lThree && st[v] == impact.NeedsReview {
								cnt.Review++
							}
							if l != lAncestry && st[v] == impact.Cleared && aff {
								cnt.FalseClear++
							}
							if aff {
								cnt.GTAffected++
							}
							if flag {
								cnt.Flagged++
							}
							switch {
							case flag && aff:
								cnt.TP++
							case flag:
								cnt.FP++
							case aff:
								cnt.FN++
							}
						}
						tot[k].add(cnt)
					}
				}
			}
		}
	}
	return tot, cfgs
}

// duplicates of the default setting, left out of the comparison as in
// docs/benchmark.md.
var ablationDup = map[string]bool{"noise_sd 0.05": true, "tau 0.1": true, "clear_margin sd=0.05 margin=0": true}

func ablationMarkdown(tot map[ablationKey]*Counts, cfgs []string, o Options) string {
	pr := func(c *Counts) (float64, float64) { p, _ := c.Precision(); r, _ := c.Recall(); return p, r }
	perQ := func(n int, c *Counts) float64 { return float64(n) / float64(c.Queries) }
	get := func(cfg string, gt GT, l int) *Counts { return tot[ablationKey{cfg, gt, l}] }
	const def = "default "
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Generated by `go test ./pkg/bench -run 'TestAblation$' -update` (pkg/bench/ablation_test.go). Do not edit by hand. -->\n\n")
	fmt.Fprintf(&b, "# Ablation on the benchmark\n\n")
	fmt.Fprintf(&b, "Which parts of the model change the [benchmark](../benchmark.md)'s results: checking signatures, and the third state (`needs_review`). Same setting as the benchmark: seed %d, %d graphs × %d queries per setting. The tool is not changed:\n\n", o.Seed, o.Graphs, o.Queries)
	b.WriteString("- **L0**: ancestry (`impact -mode ancestry`).\n")
	b.WriteString("- **L1**: evidence mode, signatures ignored: before the tool sees the graph, every measurement whose signature fails (`invalid_signature`, the benchmark's tampered measurements with an arbitrary score) is rewritten as valid. Two states: `needs_review` counted as yes.\n")
	b.WriteString("- **L2**: evidence mode, signatures checked, two states, `needs_review` counted as yes. **L2'**: the same, counted as no.\n")
	b.WriteString("- **L3**: three states: the same flagged set as L2, with `needs_review` reported apart.\n\n")
	b.WriteString("In the benchmark, signatures matter only through tampered measurements (`p_bad_sig`, 0.02 by default); no policy requires verified evidence. Flagged and review are artifacts per query (bottleneck); wrong `cleared` is the number of truly affected artifacts reported `cleared`, over all queries.\n\n")

	b.WriteString("## Default setting\n\n| Level | bottleneck R / P | product R / P | Flagged | Review | Wrong `cleared` (b / p) |\n|---|---|---|---:|---:|---|\n")
	for l := 0; l < nLevels; l++ {
		cb, cp := get(def, Bottleneck, l), get(def, Product, l)
		pb, rb := pr(cb)
		pp, rp := pr(cp)
		rv := "–"
		if l == lThree {
			rv = fmt.Sprintf("%.1f", perQ(cb.Review, cb))
		}
		fmt.Fprintf(&b, "| %s | %.3f / %.3f | %.3f / %.3f | %.1f | %s | %d / %d |\n", levelNames[l], rb, pb, rp, pp, perQ(cb.Flagged, cb), rv, cb.FalseClear, cp.FalseClear)
	}

	b.WriteString("\n## Tampered measurements (bottleneck)\n\n| `p_bad_sig` | L1 R / P, wrong `cleared` | L2 = L3 R / P, wrong `cleared` | L3 review |\n|---|---|---|---:|\n")
	var prod []string
	for _, v := range []string{"0.2", "0.5"} {
		cfg := "p_bad_sig " + v
		c1, c2 := get(cfg, Bottleneck, lNoSig), get(cfg, Bottleneck, lThree)
		p1, r1 := pr(c1)
		p2, r2 := pr(c2)
		fmt.Fprintf(&b, "| %s | %.3f / %.3f, %d | %.3f / %.3f, %d | %.1f |\n", v, r1, p1, c1.FalseClear, r2, p2, c2.FalseClear, perQ(c2.Review, c2))
		prod = append(prod, fmt.Sprintf("%s gives %d against %d wrong `cleared`", v, get(cfg, Product, lNoSig).FalseClear, get(cfg, Product, lThree).FalseClear))
	}
	fmt.Fprintf(&b, "\nUnder product: %s.\n", strings.Join(prod, ", "))

	n, maxBetter := 0, 0
	for _, cfg := range cfgs {
		if !ablationDup[cfg] {
			n++
		}
	}
	fmt.Fprintf(&b, "\n## Better than ancestry, over %d settings\n\nThe rule of the benchmark: a level loses recall when its recall is more than 0.005 below ancestry's, and is better when it does not and its precision is more than 0.01 above.\n\n| Level | bottleneck better / loses recall / tie | product |\n|---|---|---|\n", n)
	for _, row := range []struct {
		name string
		l    int
	}{{"L1", lNoSig}, {"L2 = L3", lSig}, {"L2'", lSigNo}} {
		var cell [2]string
		for gi, gt := range GTs {
			var better, loses, tie int
			for _, cfg := range cfgs {
				if ablationDup[cfg] {
					continue
				}
				pa, ra := pr(get(cfg, gt, lAncestry))
				pl, rl := pr(get(cfg, gt, row.l))
				switch {
				case rl-ra < -0.005:
					loses++
				case pl-pa > 0.01:
					better++
				default:
					tie++
				}
			}
			cell[gi] = fmt.Sprintf("%d / %d / %d", better, loses, tie)
			maxBetter = max(maxBetter, better)
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", row.name, cell[0], cell[1])
	}

	d1, d2 := get(def, Bottleneck, lNoSig), get(def, Bottleneck, lSig)
	h1, h3 := get("p_bad_sig 0.5", Bottleneck, lNoSig), get("p_bad_sig 0.5", Bottleneck, lThree)
	_, rh1 := pr(h1)
	_, rh3 := pr(h3)
	d3, dNo := get(def, Bottleneck, lThree), get(def, Bottleneck, lSigNo)
	pNo, rNo := pr(dNo)
	b.WriteString("\n## Reading\n\n")
	fmt.Fprintf(&b, "- Checking signatures changes little at the default rate of tampering (%d against %d wrong `cleared`), and more as it grows: at `p_bad_sig` 0.5, %d against %d, with recall %.3f against %.3f.\n",
		d2.FalseClear, d1.FalseClear, h3.FalseClear, h1.FalseClear, rh3, rh1)
	fmt.Fprintf(&b, "- The third state does not change the flagged set: L2 and L3 have the same recall and precision by construction. What it adds is the split: %.1f of %.1f flagged artifacts per query are marked as undecided. Reading it as \"no\" instead (L2') keeps precision %.3f but recall falls to %.3f.\n",
		perQ(d3.Review, d3), perQ(d3.Flagged, d3), pNo, rNo)
	if 2*maxBetter < n {
		fmt.Fprintf(&b, "- No level makes the model a better filter than ancestry in most settings: at most %d of %d, under either ground truth.\n", maxBetter, n)
	} else {
		fmt.Fprintf(&b, "- A level is a better filter than ancestry in %d of %d settings.\n", maxBetter, n)
	}
	return b.String()
}

func TestAblation(t *testing.T) {
	o := Options{Seed: 1, Graphs: 20, Queries: 5}
	tot, cfgs := ablation(t, o)
	got := ablationMarkdown(tot, cfgs, o)
	if *update {
		if err := os.WriteFile(ablationFile, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(ablationFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), []byte(got)) {
		t.Errorf("%s is not what the benchmark gives: run go test ./pkg/bench -run 'TestAblation$' -update and review the diff", ablationFile)
	}
}

// L2 and L3 at the default setting must be the evidence-conservative row
// of the benchmark, which docs/bench/results.csv holds: the ablation runs
// the same worlds and queries.
func TestAblationMatchesBenchmark(t *testing.T) {
	o := Options{Seed: 1, Graphs: 20, Queries: 5}
	tot, _ := ablation(t, o)
	csv, err := os.ReadFile("../../docs/bench/results.csv")
	if err != nil {
		t.Fatal(err)
	}
	for _, gt := range GTs {
		c := tot[ablationKey{"default ", gt, lThree}]
		p, _ := c.Precision()
		r, _ := c.Recall()
		row := fmt.Sprintf("default,,,%s,evidence-conservative,%d,%d,%d,%d,%d,%d,%d,%d,%.4f,%.4f,", gt, c.Queries, c.GTAffected, c.Flagged, c.TP, c.FP, c.FN, c.FalseClear, c.Review, p, r)
		if !bytes.Contains(csv, []byte(row)) {
			t.Errorf("%s: no row %q in results.csv", gt, row)
		}
	}
}
