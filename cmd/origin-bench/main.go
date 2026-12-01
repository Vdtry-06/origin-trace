// Command origin-bench runs the synthetic benchmark comparing evidence-typed
// impact analysis with the ancestry baseline and writes docs/benchmark.md,
// docs/bench/results.csv and docs/bench/timing.csv.
//
//	go run ./cmd/origin-bench -seed 1 -graphs 20 -queries 5 -out docs
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Vdtry-06/origin-trace/pkg/bench"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("origin-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.Uint64("seed", 1, "random seed")
	graphs := fs.Int("graphs", 20, "worlds per configuration")
	queries := fs.Int("queries", 5, "revoked raw datasets per world")
	out := fs.String("out", "docs", "output directory (benchmark.md, bench/results.csv, bench/timing.csv)")
	timing := fs.Bool("timing", true, "measure run time and write bench/timing.csv (machine-dependent)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *graphs < 1 || *queries < 1 || *queries > bench.DefaultShape.Raw {
		fmt.Fprintf(stderr, "usage: origin-bench [-seed N] [-graphs N] [-queries 1..%d] [-out DIR] [-timing=false]\n", bench.DefaultShape.Raw)
		return 2
	}
	results, err := bench.WriteFiles(*out, bench.Options{Seed: *seed, Graphs: *graphs, Queries: *queries, Timing: *timing})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d rows -> %s/benchmark.md, %s/bench/results.csv\n", len(results), *out, *out)
	return 0
}
