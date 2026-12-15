package perf

import (
	"flag"
	"os"
	"strings"
	"testing"
)

var updateBench = flag.Bool("update-bench", false, "rewrite the section Go benchmarks of docs/performance.md from docs/perf/bench")

const perfDoc = "../../docs/performance.md"

// TestPerformanceBenchSection: the section Go benchmarks of
// docs/performance.md is what origin-perf writes from docs/perf/bench, so
// that a new run of origin-perf keeps it. -update-bench rewrites it.
func TestPerformanceBenchSection(t *testing.T) {
	files, err := ReadBench("../../docs/" + BenchDir)
	if err != nil {
		t.Fatal(err)
	}
	want := BenchSection(files)
	b, err := os.ReadFile(perfDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	head, _, found := strings.Cut(doc, "## Go benchmarks\n")
	if *updateBench {
		if !found {
			head = strings.TrimRight(doc, "\n") + "\n\n"
		}
		if err := os.WriteFile(perfDoc, []byte(head+want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !found {
		t.Fatal("docs/performance.md has no section Go benchmarks; run go test ./pkg/perf -run TestPerformanceBenchSection -update-bench")
	}
	if got := doc[len(head):]; got != want {
		t.Errorf("the section Go benchmarks of docs/performance.md is not what origin-perf writes from docs/perf/bench; run go test ./pkg/perf -run TestPerformanceBenchSection -update-bench\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// TestParseBench: go test -bench output, with notes, several runs and the
// GOMAXPROCS suffix, gives the medians in the table, operations in their
// order and sizes ascending.
func TestParseBench(t *testing.T) {
	out := `# Machine: test
goos: linux
cpu: Some CPU
BenchmarkVerify/nodes=10000-2          1   2000000000 ns/op   5242880 B/op   1500 allocs/op
BenchmarkLoad/nodes=100000-2           1   3000000000 ns/op   1073741824 B/op   2000000 allocs/op
BenchmarkLoad/nodes=10000-2            5    100000000 ns/op   1048576 B/op   1000 allocs/op
BenchmarkLoad/nodes=10000-2            5    300000000 ns/op   3145728 B/op   3000 allocs/op
BenchmarkLoad/nodes=10000-2            5    200000000 ns/op   2097152 B/op   2000 allocs/op
BenchmarkResolve/nodes=10000-2   1000000         512 ns/op       64 B/op      2 allocs/op
PASS
`
	f, err := ParseBench("test", strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if f.CPU != "Some CPU" || len(f.Note) != 1 || len(f.Runs) != 6 {
		t.Fatalf("%+v", f)
	}
	s := BenchSection([]BenchFile{f})
	for _, want := range []string{
		"### test\n\n- Machine: test\n- CPU (go test): Some CPU\n",
		"| Load | 10000 | 3 | 200 ms | 2 MiB | 2,000 |\n| Load | 100000 | 1 | 3.00 s | 1.00 GiB | 2,000,000 |\n| Resolve | 10000 | 1 | 512 ns | 64 B | 2 |\n| Verify | 10000 | 1 | 2.00 s | 5 MiB | 1,500 |\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("section lacks %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"BenchmarkLoad-2 1 5 ns/op", "BenchmarkLoad/nodes=x-2 1 5 ns/op", "BenchmarkLoad/nodes=10-2 1 5 B/op"} {
		if _, err := ParseBench("bad", strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
