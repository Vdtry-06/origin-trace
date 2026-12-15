package perf

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// The Go benchmarks of docs/performance.md: the core operations in one
// process, without the CLI around them, on the graphs of Generate at
// density 1.5, seed 1. Load, Resolve, impact and coverage use the graph
// without evidence; verify the signed one, with its attestations.
//
// OT_BENCH_SIZES picks the node counts (default 10000,100000); generating
// a graph is set-up, not timed, and done once per shape for every
// benchmark. Run:
//
//	go test ./pkg/perf -run '^$' -bench . -benchmem
//	OT_BENCH_SIZES=1000000 go test ./pkg/perf -run '^$' -bench . -benchmem -benchtime 1x -timeout 3h
func benchSizes(b *testing.B) []int {
	s := os.Getenv("OT_BENCH_SIZES")
	if s == "" {
		s = "10000,100000"
	}
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 2 {
			b.Fatalf("OT_BENCH_SIZES: %q is not a node count", f)
		}
		out = append(out, n)
	}
	return out
}

// benchDensity is the density of every benchmark graph.
const benchDensity = 1.5

var (
	benchMu   sync.Mutex
	benchDirs = map[Shape]string{}
	benchRoot string
)

// benchGraph returns the directory of the graph of shape s, generated on
// first use into a directory removed when the benchmarks end (TestMain).
func benchGraph(b *testing.B, s Shape) string {
	b.Helper()
	benchMu.Lock()
	defer benchMu.Unlock()
	if d, ok := benchDirs[s]; ok {
		return d
	}
	if benchRoot == "" {
		var err error
		if benchRoot, err = os.MkdirTemp("", "origin-trace-bench-*"); err != nil {
			b.Fatal(err)
		}
	}
	d := filepath.Join(benchRoot, fmt.Sprintf("n%d-d%g-e%t", s.Nodes, s.Density, s.Evidence))
	if err := os.MkdirAll(d, 0o755); err != nil {
		b.Fatal(err)
	}
	if _, err := Generate(d, s); err != nil {
		b.Fatal(err)
	}
	benchDirs[s] = d
	return d
}

func TestMain(m *testing.M) {
	code := m.Run()
	if benchRoot != "" {
		os.RemoveAll(benchRoot)
	}
	os.Exit(code)
}

// benchIndex loads and indexes the graph of shape s.
func benchIndex(b *testing.B, s Shape) *lineage.Index {
	b.Helper()
	g, err := lineage.Load(filepath.Join(benchGraph(b, s), GraphFile))
	if err != nil {
		b.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		b.Fatal(issues)
	}
	return ix
}

// eachSize runs fn as a sub-benchmark per node count.
func eachSize(b *testing.B, fn func(b *testing.B, n int)) {
	for _, n := range benchSizes(b) {
		b.Run(fmt.Sprintf("nodes=%d", n), func(b *testing.B) { fn(b, n) })
	}
}

// BenchmarkLoad: read graph.json, decode it, and build the index every
// command works on (lineage.Load, lineage.Build).
func BenchmarkLoad(b *testing.B) {
	eachSize(b, func(b *testing.B, n int) {
		path := filepath.Join(benchGraph(b, Shape{Nodes: n, Density: benchDensity, Seed: 1}), GraphFile)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			g, err := lineage.Load(path)
			if err != nil {
				b.Fatal(err)
			}
			if _, issues := lineage.Build(g); lineage.HasErrors(issues) {
				b.Fatal(issues)
			}
		}
	})
}

// BenchmarkResolve: resolve an event's target to artifacts, by ID.
func BenchmarkResolve(b *testing.B) {
	eachSize(b, func(b *testing.B, n int) {
		ix := benchIndex(b, Shape{Nodes: n, Density: benchDensity, Seed: 1})
		target := ID(n / 2)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if len(ix.Resolve(target)) == 0 {
				b.Fatal("nothing resolved")
			}
		}
	})
}

// BenchmarkImpact: dataset_right_revoked on the source, which reaches most
// of the graph, in evidence mode.
func BenchmarkImpact(b *testing.B) {
	eachSize(b, func(b *testing.B, n int) {
		ix := benchIndex(b, Shape{Nodes: n, Density: benchDensity, Seed: 1})
		ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: ID(0)}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if _, err := impact.Analyze(ix, ev, impact.Options{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkRankGaps: the gap ranking of the audit (RFC 0002) after impact,
// with the default suggestion of 3 gaps. The graph has no evidence: every
// edge needs review for want of accepted evidence, a gap of its own, so
// there are as many gaps as edges, the most a graph of this size can have.
// trigger=influence adds an influence policy on the source with no
// measurement anywhere: every edge then has an influence gap, which can
// also refute, so every gap goes through the must pass.
func BenchmarkRankGaps(b *testing.B) {
	for _, trig := range []lineage.Trigger{lineage.TriggerUse, lineage.TriggerInfluence} {
		b.Run("trigger="+string(trig), func(b *testing.B) {
			eachSize(b, func(b *testing.B, n int) {
				ix := benchIndex(b, Shape{Nodes: n, Density: benchDensity, Seed: 1})
				if trig == lineage.TriggerInfluence {
					g := *ix.Graph
					g.Policies = append(slices.Clip(g.Policies), lineage.Policy{ID: "influence", Source: ID(0), Trigger: trig, Threshold: 0.5})
					var issues []lineage.Issue
					if ix, issues = lineage.Build(&g); lineage.HasErrors(issues) {
						b.Fatal(issues)
					}
				}
				ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: ID(0)}
				rep, err := impact.Analyze(ix, ev, impact.Options{})
				if err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					if r := impact.RankGaps(ix, rep, impact.Options{}, 3); r[0] == nil {
						b.Fatal("no gaps ranked")
					}
				}
			})
		})
	}
}

// BenchmarkRankGapsExact: the worst case of the ranking, fills that it
// cannot count in its passes and analyses by impact on a copy of the graph
// (a fill that raises a cleared edge into an artifact the event does not
// reach, or that lowers an edge). The generated graph gets an influence
// policy that requires verified evidence, and lifts=L pairs of edges from
// the source: S -> X_i, cleared by a valid measurement of 0.1 next to one of
// 0.9 whose key is unknown, and S -> Z_i, with only that second report.
// Signing report i (an unverified gap) settles Z_i and raises S -> X_i, so
// each of the L gaps is analysed on its own copy. exact=all analyses every
// one (no limit); exact=8 and exact=default(N) (audit -gaps-exact's default
// for the graph's size, when it is not 8) run only when L is above them.
// OT_BENCH_LIFTS sets the lifts (default 0,1,10,40).
func BenchmarkRankGapsExact(b *testing.B) {
	lifts := []int{0, 1, 10, 40}
	if s := os.Getenv("OT_BENCH_LIFTS"); s != "" {
		lifts = nil
		for _, f := range strings.Split(s, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(f))
			if err != nil || n < 0 {
				b.Fatalf("OT_BENCH_LIFTS: %q", f)
			}
			lifts = append(lifts, n)
		}
	}
	eachSize(b, func(b *testing.B, n int) {
		base := benchIndex(b, Shape{Nodes: n, Density: benchDensity, Seed: 1})
		for _, l := range lifts {
			def := impact.DefaultGapsExact(base)
			limits := []int{-1}
			if l > impact.GapsExactMax {
				limits = append(limits, impact.GapsExactMax)
			}
			if l > def && def != impact.GapsExactMax {
				limits = append(limits, -2)
			}
			for _, limit := range limits {
				name := fmt.Sprintf("lifts=%d/exact=%d", l, limit)
				switch limit {
				case -1:
					name = fmt.Sprintf("lifts=%d/exact=all", l)
				case -2:
					name = fmt.Sprintf("lifts=%d/exact=default(%d)", l, def)
				}
				b.Run(name, func(b *testing.B) {
					g := *base.Graph
					g.Artifacts = slices.Clone(g.Artifacts)
					g.Edges = slices.Clone(g.Edges)
					g.Policies = []lineage.Policy{{ID: "influence", Source: ID(0), Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true}}
					low, high := 0.1, 0.9
					m := func(ref string, s *float64, v lineage.Verification) lineage.Evidence {
						return lineage.Evidence{Type: lineage.Influence, Ref: ref, Method: "tracin", Score: s, Signer: "k1", Verification: v}
					}
					for i := range l {
						x, z := fmt.Sprintf("X%06d", i), fmt.Sprintf("Z%06d", i)
						rep := fmt.Sprintf("report-%d", i)
						g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: x, Kind: lineage.KindDataset}, lineage.Artifact{ID: z, Kind: lineage.KindDataset})
						g.Edges = append(g.Edges,
							lineage.Edge{From: ID(0), To: x, Relation: "r", Evidence: []lineage.Evidence{m(fmt.Sprintf("ok-%d", i), &low, lineage.SignatureValid), m(rep, &high, lineage.UnknownKey)}},
							lineage.Edge{From: ID(0), To: z, Relation: "r", Evidence: []lineage.Evidence{m(rep, &high, lineage.UnknownKey)}})
					}
					ix, issues := lineage.Build(&g)
					if lineage.HasErrors(issues) {
						b.Fatal(issues)
					}
					rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: ID(0)}, impact.Options{})
					if err != nil {
						b.Fatal(err)
					}
					b.ReportAllocs()
					b.ResetTimer()
					exact := limit
					switch limit {
					case -1:
						exact = l
					case -2:
						exact = -1 // the default for the graph's size
					}
					for b.Loop() {
						if r := impact.RankGapsN(ix, rep, impact.Options{}, 3, exact); r[0] == nil {
							b.Fatal("no gaps ranked")
						}
					}
				})
			}
		}
	})
}

// BenchmarkCoverage: the coverage report of the whole graph.
func BenchmarkCoverage(b *testing.B) {
	eachSize(b, func(b *testing.B, n int) {
		ix := benchIndex(b, Shape{Nodes: n, Density: benchDensity, Seed: 1})
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			_ = coverage.Compute(ix, coverage.Options{})
		}
	})
}

// BenchmarkVerify: re-verify every evidence of the signed graph against
// its attestations (one DSSE-signed statement per node, Ed25519).
func BenchmarkVerify(b *testing.B) {
	eachSize(b, func(b *testing.B, n int) {
		dir := benchGraph(b, Shape{Nodes: n, Density: benchDensity, Evidence: true, Seed: 1})
		g, err := lineage.Load(filepath.Join(dir, GraphFile))
		if err != nil {
			b.Fatal(err)
		}
		root, err := trust.Load(filepath.Join(dir, TrustFile))
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			rep, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: root})
			if err != nil {
				b.Fatal(err)
			}
			if rep.Discrepancies != 0 {
				b.Fatalf("%d discrepancies", rep.Discrepancies)
			}
		}
	})
}
