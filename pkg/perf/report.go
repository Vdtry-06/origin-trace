package perf

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Meta describes a run for the report.
type Meta struct {
	Machine  string // Machine(), from the measuring process
	Hardware string // free text: CPU, memory, OS, as given by the user
	Command  string // command that reproduces the run
	Date     string
	Reps     int
	Timeout  time.Duration
	// OneRunAfter and SingleRunFrom as in Options.
	OneRunAfter   time.Duration
	SingleRunFrom int
	// Bench is the output of the Go benchmarks (ReadBench), shown in the
	// section Go benchmarks.
	Bench []BenchFile
}

// runs says how many runs a result has, and why when fewer than m.Reps.
func (m Meta) runs(r Result) string {
	n := len(r.Times)
	switch {
	case r.Status != "ok" || n >= m.Reps:
		return strconv.Itoa(n)
	case m.SingleRunFrom > 0 && r.Shape.Nodes >= m.SingleRunFrom:
		return fmt.Sprintf("%d (size %d: one run)", n, r.Shape.Nodes)
	}
	return fmt.Sprintf("%d (first run over %s)", n, fmtDuration(m.OneRunAfter))
}

func fmtDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%.0f ms", float64(d)/float64(time.Millisecond))
	case d < time.Minute:
		return fmt.Sprintf("%.2f s", d.Seconds())
	}
	return fmt.Sprintf("%.1f min", d.Minutes())
}

func fmtBytes(n int64) string {
	switch {
	case n < 0:
		return "not measured"
	case n < 1<<20:
		return fmt.Sprintf("%.0f KiB", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.0f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30))
}

func evidenceLabel(s Shape) string {
	if s.Evidence {
		return "signed"
	}
	return "none"
}

// SwapNote explains why a timeout near the memory limit is about memory.
const SwapNote = "- **A *timeout* near the memory limit is usually about memory, not a slow algorithm.** The system has swap: when a process nears the memory limit it starts swapping and slows down sharply, so it may hit the time limit before it runs out of memory. Peak RSS of the smaller levels shows how close a level comes to the limit."

// WriteMarkdown writes docs/performance.md.
func WriteMarkdown(w io.Writer, m Meta, results []Result) error {
	p := func(f string, a ...any) { fmt.Fprintf(w, f+"\n", a...) }
	p("# Performance")
	p("")
	p("How long origin-trace takes, and how much memory it uses, on synthetic lineage graphs of 1K to 1M nodes. **These numbers hold only for the shapes and the machine below**; they are not a prediction for other graphs or machines.")
	p("")
	p("## How it was measured")
	p("")
	p("- **Graphs** ([`pkg/perf`](../pkg/perf/gen.go)): node `N0000000` is the source; every later node derives from distinct earlier nodes chosen at random (seeded), on average 1.5 (sparse) or 5 (dense) per node, so the source reaches most of the graph. The first tenth of the nodes are datasets, the rest models; every artifact has a digest; one `use` policy is attached to the source.")
	p("- **Evidence**: *none* (edges carry no evidence), or *signed*: each edge carries the `execution` and `integrity` evidence that `import intoto` records for a valid signed attestation, and the DSSE-signed attestations (Ed25519 test key, one per node) are written next to the graph so that `verify` re-checks every one.")
	p("- **Operations**, each in its own process: *read + write graph.json* (`origin-perf -roundtrip`: `lineage.Load`, then the indented JSON write `import` does), `validate`, `impact` (`dataset_right_revoked` on the source, JSON output), `coverage` (JSON output), `verify` (signed shapes only), and `import openlineage` into an empty graph (one run per node with inputs, START and COMPLETE, in a Postgres namespace, so no URI join; measured once per size and density, under *none*).")
	p("- **Time**: wall-clock time of the process, median of %d runs. An operation whose first run took longer than %s ran once, and at %d nodes every operation ran once: the *Runs* column says so, and **those figures are single measurements, not medians**. **Memory**: peak resident set size of the process (`getrusage` `ru_maxrss`), the largest over the runs; Windows does not report it here (*not measured*).", m.Reps, fmtDuration(m.OneRunAfter), m.SingleRunFrom)
	p("- **Limits**: a run that takes longer than %s is stopped and recorded as *timeout*; a process the system kills, or that reports `out of memory`, is recorded as *OOM*. Either way the measurement moves on, and the same operation is not tried on a larger graph of the same density and evidence (*not run*): it would need more time and memory still. At %d nodes, when reading and writing the graph hits a limit, the configuration's other operations are not run either. Every run is written to [`perf/runs.csv`](perf/runs.csv) as soon as it ends.", fmtDuration(m.Timeout), m.SingleRunFrom)
	p("")
	p("## Machine")
	p("")
	p("- Measured on: %s", m.Hardware)
	p("- Process: %s", m.Machine)
	p("- **Every *timeout* and *OOM* below is a limit of this configuration** (the CPUs and memory given to the measuring system, and the time limit), not of origin-trace in general. On a machine with more memory, a level marked *OOM* may run, and was not measured.")
	p("%s", SwapNote)
	p("- Windows: not measured. Peak RSS is read with `getrusage`, which Windows does not have; the Windows build is tested in CI but its time and memory are not measured here.")
	p("- Date: %s", m.Date)
	p("- Reproduce: `%s`", m.Command)
	p("")
	p("## Results")
	p("")
	p("| Nodes | Edges | Density | Evidence | graph.json | Operation | Runs | Median time | Peak RSS | Status |")
	p("|---:|---:|---:|---|---:|---|---|---:|---:|---|")
	for _, r := range results {
		t, rss := "", ""
		if len(r.Times) > 0 && r.Status == "ok" {
			t = fmtDuration(r.Median())
		}
		if r.PeakRSS >= 0 || r.Status == "ok" {
			rss = fmtBytes(r.PeakRSS)
		}
		edges, size := "", ""
		if r.Edges > 0 {
			edges, size = strconv.Itoa(r.Edges), fmtBytes(r.GraphBytes)
		}
		p("| %d | %s | %g | %s | %s | %s | %s | %s | %s | %s |", r.Shape.Nodes, edges, r.Shape.Density, evidenceLabel(r.Shape),
			size, r.Op, m.runs(r), t, rss, strings.ReplaceAll(r.Status, "|", `\|`))
	}
	p("")
	_, err := io.WriteString(w, BenchSection(m.Bench))
	return err
}
