package perf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// TestGeneratedGraphIsFaithful: generated graphs validate, their mean
// in-degree is close to the density, the source reaches most nodes, and with
// evidence every recorded verification is backed by its attestation.
func TestGeneratedGraphIsFaithful(t *testing.T) {
	for _, s := range []Shape{{Nodes: 300, Density: 1.5, Seed: 1}, {Nodes: 300, Density: 5, Evidence: true, Seed: 1}} {
		t.Run(s.String(), func(t *testing.T) {
			dir := t.TempDir()
			gen, err := Generate(dir, s)
			if err != nil {
				t.Fatal(err)
			}
			g, err := lineage.Load(filepath.Join(dir, GraphFile))
			if err != nil {
				t.Fatal(err)
			}
			ix, issues := lineage.Build(g)
			if lineage.HasErrors(issues) {
				t.Fatal(issues)
			}
			if len(g.Artifacts) != s.Nodes || len(g.Edges) != gen.Edges {
				t.Errorf("%d artifacts, %d edges; generator says %d edges", len(g.Artifacts), len(g.Edges), gen.Edges)
			}
			if mean := float64(gen.Edges) / float64(s.Nodes-1); mean < s.Density*0.85 || mean > s.Density*1.15 {
				t.Errorf("mean in-degree %.2f, want about %g", mean, s.Density)
			}
			if st, _ := os.Stat(filepath.Join(dir, GraphFile)); st.Size() != gen.GraphBytes {
				t.Errorf("size %d, generator says %d", st.Size(), gen.GraphBytes)
			}
			rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: ID(0)}, impact.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if n := len(rep.Results[0].Findings); n < s.Nodes/2 {
				t.Errorf("source reaches %d of %d nodes", n, s.Nodes)
			}
			if !s.Evidence {
				return
			}
			root, err := trust.Load(filepath.Join(dir, TrustFile))
			if err != nil {
				t.Fatal(err)
			}
			vr, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: root})
			if err != nil {
				t.Fatal(err)
			}
			if vr.Discrepancies != 0 || len(vr.Counts) != 1 || vr.Counts[0].Result != reverify.OK {
				t.Errorf("verify: %+v", vr.Counts)
			}
		})
	}
}

// TestGeneratedEventsImport: the OpenLineage events give the same edges as
// the generated graph (same seed, same parents).
func TestGeneratedEventsImport(t *testing.T) {
	s := Shape{Nodes: 200, Density: 5, Seed: 3}
	dir := t.TempDir()
	gen, err := Generate(dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := GenerateEvents(dir, s); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := openlineage.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	g, issues, st := openlineage.ToGraph(evs, nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if st.Complete != s.Nodes-1 || len(g.Edges) != gen.Edges {
		t.Errorf("%d complete runs, %d edges; want %d, %d", st.Complete, len(g.Edges), s.Nodes-1, gen.Edges)
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	s := Shape{Nodes: 100, Density: 1.5, Evidence: true, Seed: 7}
	a, b := t.TempDir(), t.TempDir()
	if _, err := Generate(a, s); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(b, s); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{GraphFile, AttestFile, TrustFile} {
		x, _ := os.ReadFile(filepath.Join(a, f))
		y, _ := os.ReadFile(filepath.Join(b, f))
		if !bytes.Equal(x, y) || len(x) == 0 {
			t.Errorf("%s differs between two runs", f)
		}
	}
}

func TestClassify(t *testing.T) {
	ok := exec.Command(os.Args[0], "-test.run=^$")
	ok.Run()
	if s := classify(nil, nil, ok.ProcessState, []int{0}, ""); s != "ok" {
		t.Errorf("exit 0: %s", s)
	}
	if s := classify(nil, nil, ok.ProcessState, []int{3}, "a\nlast line\n"); s != "error: exit 0: last line" {
		t.Errorf("unexpected exit: %s", s)
	}
	if s := classify(context.DeadlineExceeded, errors.New("killed"), nil, []int{0}, ""); s != "timeout" {
		t.Errorf("timeout: %s", s)
	}
	if s := classify(nil, errors.New("exit 2"), ok.ProcessState, []int{0}, "fatal error: runtime: out of memory\n"); s != "OOM" {
		t.Errorf("oom: %s", s)
	}
	if s := classify(nil, errors.New("not found"), nil, []int{0}, ""); s != "error: not found" {
		t.Errorf("start failure: %s", s)
	}
}

func TestReport(t *testing.T) {
	results := Aggregate([]RunRecord{
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "validate", Edges: 1500, GraphBytes: 250 << 10, Rep: 1, Status: "ok", Time: 30 * time.Millisecond, PeakRSS: 12 << 20},
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "validate", Edges: 1500, GraphBytes: 250 << 10, Rep: 2, Status: "ok", Time: 10 * time.Millisecond, PeakRSS: 11 << 20},
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "validate", Edges: 1500, GraphBytes: 250 << 10, Rep: 3, Status: "ok", Time: 20 * time.Millisecond, PeakRSS: 12 << 20},
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "impact", Edges: 1500, GraphBytes: 250 << 10, Rep: 1, Status: "ok", Time: 3 * time.Minute, PeakRSS: -1},
		{Shape: Shape{Nodes: 100000, Density: 5, Evidence: true}, Op: "verify", Edges: 500000, GraphBytes: 3 << 30, Rep: 1, Status: "timeout", Time: 10 * time.Minute, PeakRSS: -1},
		{Shape: Shape{Nodes: 1000000, Density: 5, Evidence: true}, Op: "verify", Rep: 1, Status: "not run: timeout at 100000 nodes", PeakRSS: -1},
		{Shape: Shape{Nodes: 1000000, Density: 1.5}, Op: "coverage", Edges: 1500000, GraphBytes: 300 << 20, Rep: 1, Status: "ok", Time: 90 * time.Second, PeakRSS: 2 << 30},
	})
	var md bytes.Buffer
	if err := WriteMarkdown(&md, Meta{Machine: "m", Hardware: "h", Command: "c", Date: "d", Reps: 3, Timeout: 10 * time.Minute,
		OneRunAfter: 2 * time.Minute, SingleRunFrom: 1000000}, results); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| 1000 | 1500 | 1.5 | none | 250 KiB | validate | 3 | 20 ms | 12 MiB | ok |",
		"| 1000 | 1500 | 1.5 | none | 250 KiB | impact | 1 (first run over 2.0 min) | 3.0 min | not measured | ok |",
		"| 100000 | 500000 | 5 | signed | 3.00 GiB | verify | 0 |  |  | timeout |",
		"| 1000000 |  | 5 | signed |  | verify | 0 |  |  | not run: timeout at 100000 nodes |",
		"| 1000000 | 1500000 | 1.5 | none | 300 MiB | coverage | 1 (size 1000000: one run) | 1.5 min | 2.00 GiB | ok |",
		"longer than 10.0 min",
		"single measurements, not medians",
		SwapNote,
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md.String())
		}
	}
}

func TestRunsFileRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runs.csv")
	w, err := openRuns(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []RunRecord{
		{Shape: Shape{Nodes: 10, Density: 1.5, Seed: 1}, Edges: 14, GraphBytes: 900, Op: "validate", Rep: 1, Status: "ok", Time: 1500 * time.Microsecond, PeakRSS: 4096},
		{Shape: Shape{Nodes: 10, Density: 5, Evidence: true, Seed: 1}, Op: "verify", Rep: 1, Status: "error: exit 1: a, \"quoted\" line", Time: time.Second, PeakRSS: -1},
	}
	for _, r := range want {
		if err := w.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	got, err := ReadRuns(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if _, err := ReadRuns(filepath.Join(t.TempDir(), "missing.csv")); err != nil {
		t.Errorf("missing file: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.csv")
	os.WriteFile(bad, []byte("a,b\n"), 0o644)
	if _, err := ReadRuns(bad); err == nil {
		t.Error("a file with another header was read")
	}
}

// fakeRuns stands in for measure: it records each run and returns the
// status and time set for its operation (ok, 1 ms, by default).
type fakeRuns struct {
	calls  []string
	status map[string]string        // "<nodes>|<op>" -> status
	took   map[string]time.Duration // "<nodes>|<op>" -> time
}

func opOf(bin string, args []string) string {
	if strings.Contains(bin, "self") {
		return OpRoundtrip
	}
	if args[0] == "import" {
		return "import openlineage"
	}
	return args[0]
}

func (f *fakeRuns) install(t *testing.T) {
	t.Cleanup(func() { measureFn = measure })
	measureFn = func(dir, bin string, args []string, want []int, timeout time.Duration) (time.Duration, int64, string) {
		var n int
		fmt.Sscanf(filepath.Base(dir), "n%d-", &n)
		op := opOf(bin, args)
		f.calls = append(f.calls, fmt.Sprintf("%d|%s|%s", n, filepath.Base(dir), op))
		sk := fmt.Sprintf("%d|%s", n, op)
		st, ok := f.status[sk]
		if !ok {
			st = "ok"
		}
		d, ok := f.took[sk]
		if !ok {
			d = time.Millisecond
		}
		return d, 1 << 20, st
	}
}

func fakeOptions(t *testing.T, sizes ...int) Options {
	return Options{Bin: "origin-trace", Self: "self", Dir: t.TempDir(), Runs: filepath.Join(t.TempDir(), "runs.csv"),
		Sizes: sizes, Densities: []float64{1.5}, Reps: 3, OneRunAfter: 2 * time.Minute, Timeout: 10 * time.Minute, Seed: 1}
}

func statuses(recs []RunRecord) string {
	var out []string
	for _, r := range Aggregate(recs) {
		out = append(out, fmt.Sprintf("%d/%s/%s=%s×%d", r.Shape.Nodes, evidenceLabel(r.Shape), r.Op, r.Status, len(r.Times)))
	}
	return strings.Join(out, "\n")
}

// TestResumeSkipsRecordedRuns: an interrupted runs file (its last line cut
// off) is resumed: the recorded runs are not run again, the cut-off run is.
func TestResumeSkipsRecordedRuns(t *testing.T) {
	var f fakeRuns
	f.install(t)
	o := fakeOptions(t, 20)
	full, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 30 || len(full) != 30 {
		t.Fatalf("%d runs, %d records; want 30 (10 operations × 3)", len(f.calls), len(full))
	}

	// Keep the header and the first 11 runs, plus half of the 12th.
	b, _ := os.ReadFile(o.Runs)
	lines := strings.SplitAfter(string(b), "\n")
	cut := strings.Join(lines[:12], "") + lines[12][:len(lines[12])/2]
	o.Runs = filepath.Join(t.TempDir(), "runs.csv")
	os.WriteFile(o.Runs, []byte(cut), 0o644)

	f.calls = nil
	resumed, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 30-11 {
		t.Errorf("resume ran %d runs, want %d", len(f.calls), 30-11)
	}
	if statuses(resumed) != statuses(full) {
		t.Errorf("resumed:\n%s\nwant:\n%s", statuses(resumed), statuses(full))
	}
	if got, _ := ReadRuns(o.Runs); len(got) != 30 {
		t.Errorf("runs file has %d runs, want 30", len(got))
	}

	// A complete file: nothing runs.
	f.calls = nil
	if _, err := Run(o); err != nil || len(f.calls) != 0 {
		t.Errorf("complete file: %d runs, %v", len(f.calls), err)
	}
	// Another seed: refused.
	o.Seed = 2
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "seed") {
		t.Errorf("other seed: %v", err)
	}
}

// TestLimitsSkipLargerSizes: a timeout or OOM is not retried and the same
// operation is not run at larger sizes, also after a resume.
func TestLimitsSkipLargerSizes(t *testing.T) {
	f := fakeRuns{status: map[string]string{"20|impact": StatusTimeout, "20|import openlineage": StatusOOM}}
	f.install(t)
	o := fakeOptions(t, 20)
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	o.Sizes = []int{20, 40} // resume with a larger size
	f.calls = nil
	recs, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.HasSuffix(c, "|impact") || strings.HasSuffix(c, "|import openlineage") || strings.HasPrefix(c, "20|") {
			t.Errorf("ran %s", c)
		}
	}
	s := statuses(recs)
	for _, want := range []string{
		"20/none/impact=timeout×0", "20/signed/impact=timeout×0", "20/none/import openlineage=OOM×0",
		"40/none/impact=not run: timeout at 20 nodes×0", "40/signed/impact=not run: timeout at 20 nodes×0",
		"40/none/import openlineage=not run: OOM at 20 nodes×0", "40/none/validate=ok×3",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %s:\n%s", want, s)
		}
	}
}

// TestFewerRuns: an operation whose first run is slow runs once; at
// SingleRunFrom nodes every operation runs once, and when reading and
// writing the graph hits a limit there, the shape's other operations do
// not run.
func TestFewerRuns(t *testing.T) {
	f := fakeRuns{took: map[string]time.Duration{"20|verify": 3 * time.Minute}, status: map[string]string{"40|" + OpRoundtrip: StatusOOM}}
	f.install(t)
	o := fakeOptions(t, 20, 40)
	o.SingleRunFrom = 40
	recs, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	s := statuses(recs)
	for _, want := range []string{
		"20/signed/verify=ok×1", "20/signed/validate=ok×3",
		"40/none/" + OpRoundtrip + "=OOM×0", "40/none/validate=not run: " + OpRoundtrip + " OOM at 40 nodes×0",
		"40/none/import openlineage=not run: " + OpRoundtrip + " OOM at 40 nodes×0",
		"40/signed/" + OpRoundtrip + "=OOM×0", "40/signed/verify=not run: " + OpRoundtrip + " OOM at 40 nodes×0",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %s:\n%s", want, s)
		}
	}
}

// TestNotRunKeepsSize (#42): a "not run" row written on a resume that does
// not generate the graph keeps the shape's edge count and graph size from
// the runs already recorded, instead of 0.
func TestNotRunKeepsSize(t *testing.T) {
	f := fakeRuns{status: map[string]string{"40|" + OpRoundtrip: StatusOOM}}
	f.install(t)
	o := fakeOptions(t, 40)
	o.SingleRunFrom = 40
	if _, err := Run(o); err != nil {
		t.Fatal(err)
	}
	// Drop the impact rows, as when re-measuring one operation, and resume.
	b, _ := os.ReadFile(o.Runs)
	var kept []string
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if !strings.Contains(l, ",impact,") {
			kept = append(kept, l)
		}
	}
	os.WriteFile(o.Runs, []byte(strings.Join(kept, "")), 0o644)
	f.calls = nil
	recs, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 0 {
		t.Errorf("resume ran %v", f.calls)
	}
	size := map[bool]RunRecord{}
	for _, r := range recs {
		if r.Op == OpRoundtrip {
			size[r.Shape.Evidence] = r
		}
	}
	n := 0
	for _, r := range recs {
		if r.Op != "impact" {
			continue
		}
		n++
		want := size[r.Shape.Evidence]
		if !strings.HasPrefix(r.Status, notRunPrefix) || want.Edges == 0 || r.Edges != want.Edges || r.GraphBytes != want.GraphBytes {
			t.Errorf("%s impact %q: %d edges, %d bytes; want %d, %d", r.Shape, r.Status, r.Edges, r.GraphBytes, want.Edges, want.GraphBytes)
		}
	}
	if n != 2 {
		t.Errorf("%d impact rows after the resume, want 2", n)
	}
}

// TestHelperPerf is not a test: TestRunEndToEnd runs the test binary as
// origin-perf -roundtrip.
func TestHelperPerf(t *testing.T) {
	path := os.Getenv("ORIGIN_PERF_ROUNDTRIP")
	if path == "" {
		t.Skip("helper process only")
	}
	if err := Roundtrip(path); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// TestRunEndToEnd measures a small graph with a real origin-trace binary.
func TestRunEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds origin-trace")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "origin-trace")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/origin-trace").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	// The roundtrip operation runs Self with "-roundtrip graph.json"; a small
	// script stands in for origin-perf.
	self := writeSelf(t, dir)
	recs, err := Run(Options{Bin: bin, Self: self, Dir: dir, Runs: filepath.Join(dir, "runs.csv"), Sizes: []int{50}, Densities: []float64{1.5}, Reps: 2, Timeout: time.Minute, Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, r := range Aggregate(recs) {
		ops = append(ops, r.Op+"/"+evidenceLabel(r.Shape)+"="+r.Status)
		if r.Status == "ok" && len(r.Times) != 2 {
			t.Errorf("%s: %d times", r.Op, len(r.Times))
		}
		if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && r.PeakRSS <= 0 {
			t.Errorf("%s: no peak RSS", r.Op)
		}
	}
	want := "read + write graph.json/none=ok validate/none=ok impact/none=ok coverage/none=ok import openlineage/none=ok " +
		"read + write graph.json/signed=ok validate/signed=ok impact/signed=ok coverage/signed=ok verify/signed=ok"
	if got := strings.Join(ops, " "); got != want {
		t.Errorf("results:\n%s\nwant:\n%s", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "n50-d1.5-efalse")); !os.IsNotExist(err) {
		t.Error("shape directory not removed")
	}
}

// writeSelf returns a command that behaves as "origin-perf -roundtrip <file>":
// the test binary itself, through TestHelperPerf.
func writeSelf(t *testing.T, dir string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, "self.cmd")
		script := "@set ORIGIN_PERF_ROUNDTRIP=%2\r\n@\"" + os.Args[0] + "\" -test.run=^TestHelperPerf$\r\n"
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(dir, "self.sh")
	script := "#!/bin/sh\nORIGIN_PERF_ROUNDTRIP=\"$2\" exec '" + os.Args[0] + "' -test.run='^TestHelperPerf$'\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRunsFileRejectsOutOfRangeCounts: a count that does not fit in int, or
// is negative, is an error naming the line, not a wrapped or nonsensical
// value (on 386 or arm, int is 32 bits: 3000000000 nodes would wrap).
func TestRunsFileRejectsOutOfRangeCounts(t *testing.T) {
	head := strings.Join(runsHeader, ",") + "\n"
	ok := []string{"1000", "1.5", "none", "1", "1500", "4096", "validate", "1", "ok", "12.500", "-1"}
	for _, c := range []struct {
		field int
		value string
	}{
		{0, "3000000000000000000000"}, {0, "-5"},
		{4, "99999999999999999999"}, {4, "-1"},
		{7, "-2"}, {7, "1e3"},
	} {
		row := append([]string(nil), ok...)
		row[c.field] = c.value
		p := filepath.Join(t.TempDir(), "runs.csv")
		if err := os.WriteFile(p, []byte(head+strings.Join(row, ",")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRuns(p); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%s=%s: err %v, want an error on line 2", runsHeader[c.field], c.value, err)
		}
	}
	// 3000000000 nodes fits a 64-bit int and is read as is; on a 32-bit
	// platform it does not fit and is an error.
	row := append([]string(nil), ok...)
	row[0] = "3000000000"
	p := filepath.Join(t.TempDir(), "runs.csv")
	os.WriteFile(p, []byte(head+strings.Join(row, ",")+"\n"), 0o644)
	recs, err := ReadRuns(p)
	if strconv.IntSize == 64 {
		if err != nil || len(recs) != 1 || int64(recs[0].Shape.Nodes) != 3000000000 {
			t.Errorf("64-bit: %v %+v", err, recs)
		}
	} else if err == nil {
		t.Errorf("32-bit: 3000000000 nodes read as %d", recs[0].Shape.Nodes)
	}
}
