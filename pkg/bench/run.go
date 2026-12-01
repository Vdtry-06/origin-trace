package bench

import (
	"fmt"
	"math"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Strategy names a way to turn impact findings into an "affected" set.
type Strategy string

const (
	// Ancestry: every descendant in the observed graph (impact -mode ancestry).
	Ancestry Strategy = "ancestry"
	// EvidenceStrict: only findings with status affected.
	EvidenceStrict Strategy = "evidence"
	// EvidenceConservative: affected plus needs_review.
	EvidenceConservative Strategy = "evidence-conservative"
)

// Strategies lists the strategies in report order.
var Strategies = []Strategy{Ancestry, EvidenceStrict, EvidenceConservative}

// Config is one benchmark configuration.
type Config struct {
	Group string // sweep name, e.g. "p_measured"; "default" or "upper-bound"
	Param string // the parameter varied ("" for default / upper bound)
	Value string // its value, as printed
	Shape Shape
	Evid  Evidence
	Tau   float64
	// ClearMargin is the policy's clear_margin.
	ClearMargin float64
}

// MarginNoise and MarginValues define the clearing-margin sweep.
var (
	MarginNoise  = []float64{0.05, 0.1, 0.2}
	MarginValues = []float64{0, 0.02, 0.05, 0.1}
)

// Defaults are the main configuration's parameters.
var (
	DefaultEvidence = Evidence{PMeasured: 0.6, NoiseSD: 0.05, PDeclaredOnly: 0.2, PFalseEdge: 0.05, PBadSig: 0.02, PMissingEdge: 0}
	DefaultTau      = 0.1
)

// Configs returns the default, the upper bound and every sweep point.
func Configs() []Config {
	base := Config{Group: "default", Shape: DefaultShape, Evid: DefaultEvidence, Tau: DefaultTau}
	out := []Config{base}
	up := base
	up.Group = "upper-bound"
	up.Evid = Evidence{PMeasured: 1}
	out = append(out, up)

	sweep := func(param string, values []float64, set func(*Config, float64)) {
		for _, v := range values {
			c := base
			c.Group, c.Param, c.Value = param, param, fmt.Sprintf("%g", v)
			set(&c, v)
			out = append(out, c)
		}
	}
	sweep("p_measured", []float64{0, 0.25, 0.5, 0.75, 1}, func(c *Config, v float64) { c.Evid.PMeasured = v })
	sweep("noise_sd", []float64{0, 0.02, 0.05, 0.1, 0.2, 0.3}, func(c *Config, v float64) { c.Evid.NoiseSD = v })
	sweep("p_declared_only", []float64{0, 0.2, 0.5, 0.8}, func(c *Config, v float64) { c.Evid.PDeclaredOnly = v })
	sweep("p_false_edge", []float64{0, 0.05, 0.1, 0.2}, func(c *Config, v float64) { c.Evid.PFalseEdge = v })
	sweep("p_bad_sig", []float64{0, 0.05, 0.2, 0.5}, func(c *Config, v float64) { c.Evid.PBadSig = v })
	sweep("p_missing_edge", []float64{0, 0.05, 0.1, 0.2}, func(c *Config, v float64) { c.Evid.PMissingEdge = v })
	sweep("p_read_only", []float64{0, 0.15, 0.3, 0.5}, func(c *Config, v float64) { c.Shape.PReadOnly = v })
	sweep("tau", []float64{0.01, 0.05, 0.1, 0.2}, func(c *Config, v float64) { c.Tau = v })
	sweep("lying_signer", []float64{0.05, 0.1, 0.2}, func(c *Config, v float64) {
		c.Evid.PFalseEdge, c.Evid.LyingSigner = v, true
	})
	// Clearing margin: clear_margin values and the stderr mode, crossed with noise.
	for _, sd := range MarginNoise {
		for _, m := range MarginValues {
			c := base
			c.Group, c.Param, c.Value = "clear_margin", "noise_sd, clear_margin", fmt.Sprintf("sd=%g margin=%g", sd, m)
			c.Evid.NoiseSD, c.ClearMargin = sd, m
			out = append(out, c)
		}
		c := base
		c.Group, c.Param, c.Value = "clear_margin", "noise_sd, clear_margin", fmt.Sprintf("sd=%g stderr", sd)
		c.Evid.NoiseSD, c.Evid.ReportStdErr = sd, true
		out = append(out, c)
	}
	return out
}

// Options control a run.
type Options struct {
	Seed    uint64
	Graphs  int // worlds per configuration
	Queries int // revoked raw datasets per world
	Timing  bool
}

// Counts accumulates confusion counts.
type Counts struct {
	Queries, GTAffected, Flagged, TP, FP, FN, FalseClear, Review int
}

func (c *Counts) add(o Counts) {
	c.Queries += o.Queries
	c.GTAffected += o.GTAffected
	c.Flagged += o.Flagged
	c.TP += o.TP
	c.FP += o.FP
	c.FN += o.FN
	c.FalseClear += o.FalseClear
	c.Review += o.Review
}

// Precision is TP/(TP+FP); ok is false when nothing was flagged.
func (c Counts) Precision() (float64, bool) {
	if c.TP+c.FP == 0 {
		return 0, false
	}
	return float64(c.TP) / float64(c.TP+c.FP), true
}

// Recall is TP/(TP+FN); ok is false when nothing was truly affected.
func (c Counts) Recall() (float64, bool) {
	if c.TP+c.FN == 0 {
		return 0, false
	}
	return float64(c.TP) / float64(c.TP+c.FN), true
}

// Spread summarises a per-graph metric: min, max, population std, and how
// many graphs had it defined.
type Spread struct {
	Min, Max, Std float64
	N             int
}

func spread(xs []float64) Spread {
	if len(xs) == 0 {
		return Spread{}
	}
	s := Spread{Min: xs[0], Max: xs[0], N: len(xs)}
	sum := 0.0
	for _, x := range xs {
		s.Min, s.Max = min(s.Min, x), max(s.Max, x)
		sum += x
	}
	mean := sum / float64(len(xs))
	ss := 0.0
	for _, x := range xs {
		d := x - mean
		ss += float64(d * d)
	}
	s.Std = math.Sqrt(ss / float64(len(xs)))
	return s
}

// Result is one (configuration, ground truth, strategy) row.
type Result struct {
	Config    Config
	GT        GT
	Strategy  Strategy
	Total     Counts
	Precision Spread // per graph
	Recall    Spread // per graph
}

// Timing is the machine-dependent run time of one (configuration, mode).
type Timing struct {
	Config  Config
	Mode    impact.Mode
	Queries int
	Elapsed time.Duration
}

// Run evaluates every configuration. World i of every configuration with the
// same shape is the same world, and observation streams are shared too, so
// sweep points differ only in the parameter varied.
func Run(o Options) ([]Result, []Timing, error) {
	var results []Result
	var timings []Timing
	for _, c := range Configs() {
		res, tim, err := runConfig(c, o)
		if err != nil {
			return nil, nil, fmt.Errorf("%s %s=%s: %w", c.Group, c.Param, c.Value, err)
		}
		results = append(results, res...)
		timings = append(timings, tim...)
	}
	return results, timings, nil
}

func runConfig(c Config, o Options) ([]Result, []Timing, error) {
	type key struct {
		gt GT
		s  Strategy
	}
	total := map[key]*Counts{}
	perGraphP := map[key][]float64{}
	perGraphR := map[key][]float64{}
	for _, gt := range GTs {
		for _, s := range Strategies {
			total[key{gt, s}] = &Counts{}
		}
	}
	elapsed := map[impact.Mode]time.Duration{}

	for gi := 0; gi < o.Graphs; gi++ {
		w := Generate(c.Shape, newRNG(o.Seed, uint64(4*gi)))
		og := Observe(w, c.Evid, newRNG(o.Seed, uint64(4*gi+1)), newRNG(o.Seed, uint64(4*gi+2)))
		sources := pick(newRNG(o.Seed, uint64(4*gi+3)), w.Raw, o.Queries)
		for _, s := range sources {
			og.Policies = append(og.Policies, lineage.Policy{ID: "q-" + w.Nodes[s].ID, Source: w.Nodes[s].ID,
				Trigger: lineage.TriggerInfluence, Threshold: c.Tau, InfluenceMethods: []string{Method}, ClearMargin: c.ClearMargin})
		}
		ix, issues := lineage.Build(og)
		if lineage.HasErrors(issues) {
			return nil, nil, fmt.Errorf("graph %d invalid: %v", gi, issues)
		}
		index := map[string]int{}
		for i, n := range w.Nodes {
			index[n.ID] = i
		}

		graph := map[key]*Counts{}
		for _, gt := range GTs {
			for _, s := range Strategies {
				graph[key{gt, s}] = &Counts{}
			}
		}
		for _, s := range sources {
			id := w.Nodes[s].ID
			ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: id}
			status := map[impact.Mode][]impact.Status{}
			for _, mode := range []impact.Mode{impact.ModeAncestry, impact.ModeEvidence} {
				start := time.Now()
				rep, err := impact.Analyze(ix, ev, impact.Options{Mode: mode, PolicyID: "q-" + id})
				if o.Timing {
					elapsed[mode] += time.Since(start)
				}
				if err != nil {
					return nil, nil, err
				}
				st := make([]impact.Status, len(w.Nodes))
				for i := range st {
					st[i] = -1 // not reached
				}
				for _, f := range rep.Results[0].Findings {
					st[index[f.Artifact]] = f.Status
				}
				status[mode] = st
			}
			for _, gt := range GTs {
				truth := w.Affected(s, c.Tau, gt)
				for _, strat := range Strategies {
					graph[key{gt, strat}].add(score(truth, status, strat))
				}
			}
		}
		for _, gt := range GTs {
			for _, strat := range Strategies {
				k := key{gt, strat}
				gc := *graph[k]
				total[k].add(gc)
				if p, ok := gc.Precision(); ok {
					perGraphP[k] = append(perGraphP[k], p)
				}
				if r, ok := gc.Recall(); ok {
					perGraphR[k] = append(perGraphR[k], r)
				}
			}
		}
	}

	var results []Result
	for _, gt := range GTs {
		for _, s := range Strategies {
			k := key{gt, s}
			results = append(results, Result{Config: c, GT: gt, Strategy: s, Total: *total[k],
				Precision: spread(perGraphP[k]), Recall: spread(perGraphR[k])})
		}
	}
	var timings []Timing
	if o.Timing {
		for _, m := range []impact.Mode{impact.ModeAncestry, impact.ModeEvidence} {
			timings = append(timings, Timing{Config: c, Mode: m, Queries: o.Graphs * o.Queries, Elapsed: elapsed[m]})
		}
	}
	return results, timings, nil
}

// score compares one query's predictions with the truth.
func score(truth []bool, status map[impact.Mode][]impact.Status, s Strategy) Counts {
	c := Counts{Queries: 1}
	st := status[impact.ModeEvidence]
	if s == Ancestry {
		st = status[impact.ModeAncestry]
	}
	for v, affected := range truth {
		var flagged bool
		switch s {
		case Ancestry, EvidenceStrict:
			flagged = st[v] == impact.Affected
		case EvidenceConservative:
			flagged = st[v] == impact.Affected || st[v] == impact.NeedsReview
		}
		if s != Ancestry {
			if st[v] == impact.NeedsReview {
				c.Review++
			}
			if st[v] == impact.Cleared && affected {
				c.FalseClear++
			}
		}
		if affected {
			c.GTAffected++
		}
		if flagged {
			c.Flagged++
		}
		switch {
		case flagged && affected:
			c.TP++
		case flagged:
			c.FP++
		case affected:
			c.FN++
		}
	}
	return c
}
