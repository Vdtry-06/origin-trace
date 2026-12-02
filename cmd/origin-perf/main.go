// Command origin-perf measures origin-trace on synthetic lineage graphs and
// writes docs/performance.md and docs/perf/results.csv.
//
//	go build -o bin/origin-trace ./cmd/origin-trace
//	go build -o bin/origin-perf ./cmd/origin-perf
//	bin/origin-perf -bin bin/origin-trace -hardware "CPU, memory, OS" -out docs
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("origin-perf", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bin := fs.String("bin", "", "origin-trace binary to measure (required)")
	sizes := fs.String("sizes", "1000,10000,100000,1000000", "node counts, comma-separated")
	densities := fs.String("densities", "1.5,5", "mean incoming edges per node, comma-separated")
	reps := fs.Int("reps", 3, "runs per operation (the median is reported)")
	timeout := fs.Duration("timeout", 10*time.Minute, "stop a run after this long")
	seed := fs.Uint64("seed", 1, "graph generator seed")
	work := fs.String("work", "", "work directory for generated graphs (default: a temporary directory)")
	out := fs.String("out", "docs", "write performance.md and perf/results.csv here")
	hardware := fs.String("hardware", "", "description of the machine (CPU, memory, OS) for the report")
	roundtrip := fs.String("roundtrip", "", "internal: read and write this graph, then exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *roundtrip != "" {
		if err := perf.Roundtrip(*roundtrip); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return 0
	}
	ns, err1 := parseInts(*sizes)
	ds, err2 := parseFloats(*densities)
	if *bin == "" || fs.NArg() != 0 || err1 != nil || err2 != nil || *reps < 1 || *hardware == "" {
		fmt.Fprintln(stderr, "usage: origin-perf -bin <origin-trace> -hardware <description> [-sizes 1000,...] [-densities 1.5,5] [-reps 3] [-timeout 10m] [-work dir] [-out docs]")
		return 2
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	binAbs, err := filepath.Abs(*bin)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	dir := *work
	if dir == "" {
		if dir, err = os.MkdirTemp("", "origin-perf-*"); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		defer os.RemoveAll(dir)
	}
	results, err := perf.Run(perf.Options{Bin: binAbs, Self: self, Dir: dir, Sizes: ns, Densities: ds, Reps: *reps,
		Timeout: *timeout, Seed: *seed, Logf: func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) }})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	meta := perf.Meta{Machine: perf.Machine(), Hardware: *hardware, Date: time.Now().UTC().Format("2006-01-02"), Reps: *reps, Timeout: *timeout,
		Command: fmt.Sprintf("origin-perf -bin bin/origin-trace -sizes %s -densities %s -reps %d -timeout %s -seed %d -hardware ...", *sizes, *densities, *reps, *timeout, *seed)}
	var md, csv bytes.Buffer
	if err := perf.WriteMarkdown(&md, meta, results); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := perf.WriteCSV(&csv, results); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Join(*out, "perf"), 0o755); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for name, b := range map[string][]byte{"performance.md": md.Bytes(), filepath.Join("perf", "results.csv"): csv.Bytes()} {
		if err := os.WriteFile(filepath.Join(*out, name), b, 0o644); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "ok: %d results -> %s\n", len(results), filepath.Join(*out, "performance.md"))
	return 0
}

func parseInts(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 2 {
			return nil, fmt.Errorf("bad size %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}

func parseFloats(s string) ([]float64, error) {
	var out []float64
	for _, f := range strings.Split(s, ",") {
		x, err := strconv.ParseFloat(strings.TrimSpace(f), 64)
		if err != nil || x < 1 {
			return nil, fmt.Errorf("bad density %q", f)
		}
		out = append(out, x)
	}
	return out, nil
}
