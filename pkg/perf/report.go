package perf

import (
	"encoding/csv"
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
	p("- **Time**: wall-clock time of the process, median of %d runs. **Memory**: peak resident set size of the process (`getrusage` `ru_maxrss`), the largest over the runs; Windows does not report it here (*not measured*).", m.Reps)
	p("- **Limits**: a run that takes longer than %s is stopped (*timeout*); a process the system kills or that reports `out of memory` is *out of memory*. Either way the same operation is not tried on a larger graph of the same density and evidence (*not run*).", fmtDuration(m.Timeout))
	p("")
	p("## Machine")
	p("")
	p("- Measured on: %s", m.Hardware)
	p("- Process: %s", m.Machine)
	p("- Date: %s", m.Date)
	p("- Reproduce: `%s`", m.Command)
	p("")
	p("## Results")
	p("")
	p("| Nodes | Edges | Density | Evidence | graph.json | Operation | Median time | Peak RSS | Status |")
	p("|---:|---:|---:|---|---:|---|---:|---:|---|")
	for _, r := range results {
		t, rss := "", ""
		if len(r.Times) > 0 && r.Status == "ok" {
			t = fmtDuration(r.Median())
		}
		if r.PeakRSS >= 0 || r.Status == "ok" {
			rss = fmtBytes(r.PeakRSS)
		}
		p("| %d | %d | %g | %s | %s | %s | %s | %s | %s |", r.Shape.Nodes, r.Edges, r.Shape.Density, evidenceLabel(r.Shape),
			fmtBytes(r.GraphBytes), r.Op, t, rss, strings.ReplaceAll(r.Status, "|", `\|`))
	}
	return nil
}

// WriteCSV writes one row per result, with every repetition's time in ms.
func WriteCSV(w io.Writer, results []Result) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"nodes", "edges", "density", "evidence", "graph_bytes", "operation", "status", "median_ms", "times_ms", "peak_rss_bytes"})
	for _, r := range results {
		var ts []string
		for _, t := range r.Times {
			ts = append(ts, strconv.FormatInt(t.Milliseconds(), 10))
		}
		med := ""
		if len(r.Times) > 0 {
			med = strconv.FormatInt(r.Median().Milliseconds(), 10)
		}
		cw.Write([]string{strconv.Itoa(r.Shape.Nodes), strconv.Itoa(r.Edges), strconv.FormatFloat(r.Shape.Density, 'g', -1, 64),
			evidenceLabel(r.Shape), strconv.FormatInt(r.GraphBytes, 10), r.Op, r.Status, med, strings.Join(ts, " "),
			strconv.FormatInt(r.PeakRSS, 10)})
	}
	cw.Flush()
	return cw.Error()
}
