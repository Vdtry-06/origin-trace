package perf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BenchDir holds the output of the Go benchmarks (pkg/perf/bench_test.go),
// one file per machine, under the output directory of origin-perf: what
// go test -bench printed, after lines that start with "# " and describe the
// run. performance.md shows them in its section Go benchmarks.
const BenchDir = "perf/bench"

// BenchFile is one file of benchmark output.
type BenchFile struct {
	Name string   // file name, without .txt
	Note []string // the "# " lines, without "# "
	CPU  string   // the cpu: line of go test
	Runs []BenchRun
}

// BenchRun is one line of go test -bench output.
type BenchRun struct {
	Op       string // the benchmark's name without Benchmark: Load, Verify
	Nodes    int
	NsOp     float64
	BOp      float64
	AllocsOp float64
}

// ParseBench reads the output of go test -bench -benchmem for the
// benchmarks of bench_test.go.
func ParseBench(name string, r io.Reader) (BenchFile, error) {
	f := BenchFile{Name: name}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(line, "# "):
			f.Note = append(f.Note, strings.TrimPrefix(line, "# "))
		case strings.HasPrefix(line, "cpu: "):
			f.CPU = strings.TrimSpace(strings.TrimPrefix(line, "cpu: "))
		case strings.HasPrefix(line, "Benchmark"):
			run, err := parseBenchLine(line)
			if err != nil {
				return f, fmt.Errorf("%s: %w", name, err)
			}
			f.Runs = append(f.Runs, run)
		}
	}
	return f, sc.Err()
}

// parseBenchLine reads "BenchmarkLoad/nodes=10000-2  12  95312345 ns/op
// 1234 B/op  12 allocs/op".
func parseBenchLine(line string) (BenchRun, error) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return BenchRun{}, fmt.Errorf("not a benchmark result: %q", line)
	}
	name := strings.TrimPrefix(fields[0], "Benchmark")
	op, size, ok := strings.Cut(name, "/nodes=")
	if !ok {
		return BenchRun{}, fmt.Errorf("no node count in %q", fields[0])
	}
	if i := strings.LastIndex(size, "-"); i >= 0 {
		size = size[:i] // the GOMAXPROCS suffix
	}
	run := BenchRun{Op: op, BOp: -1, AllocsOp: -1}
	var err error
	if run.Nodes, err = strconv.Atoi(size); err != nil {
		return run, fmt.Errorf("node count in %q: %w", fields[0], err)
	}
	for i := 2; i+1 < len(fields); i += 2 {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil {
			return run, fmt.Errorf("value %q in %q: %w", fields[i], line, err)
		}
		switch fields[i+1] {
		case "ns/op":
			run.NsOp = v
		case "B/op":
			run.BOp = v
		case "allocs/op":
			run.AllocsOp = v
		}
	}
	if run.NsOp == 0 {
		return run, fmt.Errorf("no ns/op in %q", line)
	}
	return run, nil
}

// ReadBench reads every .txt file of dir, by name; none when dir does not
// exist.
func ReadBench(dir string) ([]BenchFile, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.txt"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []BenchFile
	for _, p := range paths {
		r, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		f, err := ParseBench(strings.TrimSuffix(filepath.Base(p), ".txt"), r)
		r.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// benchOps is the order of the operations in the tables.
var benchOps = []string{"Load", "Resolve", "Impact", "Coverage", "Verify"}

// BenchSection is the section Go benchmarks of performance.md for files:
// per file, the median over its runs of each operation and size.
func BenchSection(files []BenchFile) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("## Go benchmarks")
	p("")
	p("The core operations in one process, without the CLI around them (`go test -bench` in [`pkg/perf/bench_test.go`](../pkg/perf/bench_test.go)): *Load* reads `graph.json` and builds the index every command works on, *Resolve* finds an event's target by ID, *Impact* is `dataset_right_revoked` on the source in evidence mode, *Coverage* the whole report, and *Verify* re-verifies every evidence of the signed graph against its attestations. Graphs are those above at density 1.5, seed 1: without evidence, and signed for *Verify*. Time, bytes allocated and allocations are per operation (bytes allocated in total, not peak memory: see the table above for peak RSS); with several runs (`-count`), the median of each. The raw output is in [`perf/bench/`](perf/bench/), one file per machine.")
	if len(files) == 0 {
		p("")
		p("Not measured yet.")
	}
	for _, f := range files {
		p("")
		p("### %s", f.Name)
		p("")
		for _, n := range f.Note {
			p("- %s", n)
		}
		if f.CPU != "" {
			p("- CPU (go test): %s", f.CPU)
		}
		p("")
		p("| Operation | Nodes | Runs | Time/op | Allocated/op | Allocations/op |")
		p("|---|---:|---:|---:|---:|---:|")
		type key struct {
			op    string
			nodes int
		}
		groups := map[key][]BenchRun{}
		var keys []key
		for _, r := range f.Runs {
			k := key{r.Op, r.Nodes}
			if _, ok := groups[k]; !ok {
				keys = append(keys, k)
			}
			groups[k] = append(groups[k], r)
		}
		rank := func(op string) int {
			if i := slices.Index(benchOps, op); i >= 0 {
				return i
			}
			return len(benchOps)
		}
		sort.SliceStable(keys, func(i, j int) bool {
			if a, c := rank(keys[i].op), rank(keys[j].op); a != c {
				return a < c
			}
			if keys[i].op != keys[j].op {
				return keys[i].op < keys[j].op
			}
			return keys[i].nodes < keys[j].nodes
		})
		for _, k := range keys {
			rs := groups[k]
			ns := median(rs, func(r BenchRun) float64 { return r.NsOp })
			bop := median(rs, func(r BenchRun) float64 { return r.BOp })
			allocs := median(rs, func(r BenchRun) float64 { return r.AllocsOp })
			p("| %s | %d | %d | %s | %s | %s |", k.op, k.nodes, len(rs), fmtNs(ns), fmtBenchBytes(bop), fmtCount(allocs))
		}
	}
	return b.String()
}

func median(rs []BenchRun, f func(BenchRun) float64) float64 {
	v := make([]float64, len(rs))
	for i, r := range rs {
		v[i] = f(r)
	}
	slices.Sort(v)
	if len(v)%2 == 1 {
		return v[len(v)/2]
	}
	return (v[len(v)/2-1] + v[len(v)/2]) / 2
}

func fmtNs(ns float64) string {
	switch {
	case ns < 1e3:
		return fmt.Sprintf("%.0f ns", ns)
	case ns < 1e6:
		return fmt.Sprintf("%.1f µs", ns/1e3)
	}
	return fmtDuration(time.Duration(ns))
}

func fmtBenchBytes(n float64) string {
	if n < 0 {
		return "not measured"
	}
	if n < 1<<10 {
		return fmt.Sprintf("%.0f B", n)
	}
	return fmtBytes(int64(n))
}

func fmtCount(n float64) string {
	if n < 0 {
		return "not measured"
	}
	s := strconv.FormatFloat(n, 'f', 0, 64)
	// Thousands separators, for reading large counts.
	var out []byte
	for i := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, s[i])
	}
	return string(out)
}
