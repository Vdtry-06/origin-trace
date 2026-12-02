package perf

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	if s := classify(nil, errors.New("exit 2"), ok.ProcessState, []int{0}, "fatal error: runtime: out of memory\n"); s != "out of memory" {
		t.Errorf("oom: %s", s)
	}
	if s := classify(nil, errors.New("not found"), nil, []int{0}, ""); s != "error: not found" {
		t.Errorf("start failure: %s", s)
	}
}

func TestReport(t *testing.T) {
	results := []Result{
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "validate", Edges: 1500, GraphBytes: 250 << 10, Status: "ok",
			Times: []time.Duration{30 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}, PeakRSS: 12 << 20},
		{Shape: Shape{Nodes: 1000, Density: 1.5}, Op: "impact", Edges: 1500, GraphBytes: 250 << 10, Status: "ok",
			Times: []time.Duration{time.Second}, PeakRSS: -1},
		{Shape: Shape{Nodes: 100000, Density: 5, Evidence: true}, Op: "verify", Edges: 500000, GraphBytes: 3 << 30, Status: "timeout", PeakRSS: -1},
		{Shape: Shape{Nodes: 1000000, Density: 5, Evidence: true}, Op: "verify", Edges: 5000000, GraphBytes: 30 << 30, Status: "not run: timeout at 100000 nodes", PeakRSS: -1},
	}
	var md, csv bytes.Buffer
	if err := WriteMarkdown(&md, Meta{Machine: "m", Hardware: "h", Command: "c", Date: "d", Reps: 3, Timeout: 10 * time.Minute}, results); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"| 1000 | 1500 | 1.5 | none | 250 KiB | validate | 20 ms | 12 MiB | ok |",
		"| 1000 | 1500 | 1.5 | none | 250 KiB | impact | 1.00 s | not measured | ok |",
		"| 100000 | 500000 | 5 | signed | 3.00 GiB | verify |  |  | timeout |",
		"| 1000000 | 5000000 | 5 | signed | 30.00 GiB | verify |  |  | not run: timeout at 100000 nodes |",
		"longer than 10.0 min",
	} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md.String())
		}
	}
	if err := WriteCSV(&csv, results); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(csv.String(), "1000,1500,1.5,none,256000,validate,ok,20,30 10 20,12582912") {
		t.Errorf("csv:\n%s", csv.String())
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
	results, err := Run(Options{Bin: bin, Self: self, Dir: dir, Sizes: []int{50}, Densities: []float64{1.5}, Reps: 2, Timeout: time.Minute, Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, r := range results {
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
