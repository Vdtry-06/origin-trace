package perf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Op is one measured operation, run as its own process in the shape's
// directory.
type Op struct {
	Name string
	// Self: run origin-perf itself (Options.Self) with these arguments, for
	// operations the CLI has no command for.
	Self bool
	Args []string
	// Want lists the exit codes that mean success.
	Want []int
	// Evidence: only for shapes with evidence; NoEvidence: only without
	// (operations that do not read the generated graph run once per size
	// and density).
	Evidence, NoEvidence bool
	// Before runs before each run (cleanup).
	Before func(dir string)
}

// OpRoundtrip is the first operation: reading and writing the graph. When it
// hits a limit at a single-run size, the shape's other operations are not run.
const OpRoundtrip = "read + write graph.json"

// Ops are the measured operations, in report order.
var Ops = []Op{
	{Name: OpRoundtrip, Self: true, Args: []string{"-roundtrip", GraphFile}, Want: []int{0}},
	{Name: "validate", Args: []string{"validate", GraphFile}, Want: []int{0}},
	{Name: "impact", Args: []string{"impact", "-g", GraphFile, "-e", "dataset_right_revoked:" + ID(0), "-o", "json"}, Want: []int{0, 3}},
	{Name: "coverage", Args: []string{"coverage", "-g", GraphFile, "-o", "json"}, Want: []int{0}},
	{Name: "verify", Args: []string{"verify", "-g", GraphFile, "-trust", TrustFile}, Want: []int{0}, Evidence: true},
	{Name: "import openlineage", Args: []string{"import", "openlineage", EventsFile, "-into", "ol.json"}, Want: []int{0}, NoEvidence: true,
		Before: func(dir string) {
			os.Remove(filepath.Join(dir, "ol.json"))
			os.Remove(filepath.Join(dir, "ol.json.lock"))
		}},
}

// Roundtrip reads the graph at path and writes it back next to it, as
// import does with the graph it extends (without validation).
func Roundtrip(path string) error {
	g, err := lineage.Load(path)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".roundtrip.tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path+".roundtrip")
}

// Options control Run.
type Options struct {
	Bin  string // origin-trace binary
	Self string // origin-perf binary (for Roundtrip)
	Dir  string // work directory; each shape gets a subdirectory, removed afterwards
	// Runs is the CSV file every run is appended to as soon as it ends. If
	// it exists, the runs it holds are not repeated (see Run).
	Runs string
	// Sizes, Densities: the shapes, every combination, each with and
	// without evidence.
	Sizes     []int
	Densities []float64
	// Reps is the number of runs per operation, reduced to one when the
	// first run takes longer than OneRunAfter, or when the graph has at
	// least SingleRunFrom nodes (0: never).
	Reps          int
	OneRunAfter   time.Duration
	SingleRunFrom int
	Timeout       time.Duration
	Seed          uint64
	Logf          func(format string, a ...any)
}

// Statuses of a run that hit a limit.
const (
	StatusTimeout = "timeout"
	StatusOOM     = "OOM"
	notRunPrefix  = "not run: "
)

func hitLimit(status string) bool { return status == StatusTimeout || status == StatusOOM }

// measureFn runs one process; tests replace it.
var measureFn = measure

// Run measures every operation on every shape and appends each run to
// o.Runs, synced, as soon as it ends. It resumes from the runs already in
// that file: an operation whose recorded runs include a failure, a timeout,
// an OOM or "not run", or that has all the runs it needs, is not run again.
//
// An operation that times out or runs out of memory is not run on a larger
// graph of the same density and evidence ("not run"). At SingleRunFrom nodes
// and above, if reading and writing the graph hits a limit, the shape's
// other operations are not run either.
func Run(o Options) ([]RunRecord, error) {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	recs, err := ReadRuns(o.Runs)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if r.Shape.Seed != o.Seed {
			return nil, fmt.Errorf("%s holds runs with seed %d, not %d: use another file", o.Runs, r.Shape.Seed, o.Seed)
		}
	}
	if len(recs) > 0 {
		o.Logf("resuming: %d runs already in %s", len(recs), o.Runs)
	}
	w, err := openRuns(o.Runs)
	if err != nil {
		return recs, err
	}
	defer w.Close()

	done := map[string][]RunRecord{} // shape|op -> recorded runs
	failed := map[string]string{}    // op|density|evidence -> why larger sizes are not run
	for _, r := range recs {
		done[opKey(r.Shape, r.Op)] = append(done[opKey(r.Shape, r.Op)], r)
		if hitLimit(r.Status) {
			failed[cfgKey(r.Shape, r.Op)] = fmt.Sprintf("%s at %d nodes", r.Status, r.Shape.Nodes)
		}
	}
	add := func(r RunRecord) error {
		recs = append(recs, r)
		done[opKey(r.Shape, r.Op)] = append(done[opKey(r.Shape, r.Op)], r)
		return w.Append(r)
	}
	for _, n := range o.Sizes {
		for _, d := range o.Densities {
			for _, ev := range []bool{false, true} {
				s := Shape{Nodes: n, Density: d, Evidence: ev, Seed: o.Seed}
				if err := runShape(o, s, done, failed, add); err != nil {
					return recs, err
				}
			}
		}
	}
	return recs, nil
}

func (o Options) singleRun(s Shape) bool { return o.SingleRunFrom > 0 && s.Nodes >= o.SingleRunFrom }

// reps is how many runs an operation needs, given its first run.
func (o Options) reps(s Shape, first *RunRecord) int {
	if o.singleRun(s) {
		return 1
	}
	if first != nil && o.OneRunAfter > 0 && first.Time > o.OneRunAfter {
		return 1
	}
	return o.Reps
}

func applies(op Op, s Shape) bool {
	return !(op.Evidence && !s.Evidence) && !(op.NoEvidence && s.Evidence)
}

// finished reports whether an operation needs no more runs.
func (o Options) finished(s Shape, runs []RunRecord) bool {
	if len(runs) == 0 {
		return false
	}
	for _, r := range runs {
		if r.Status != "ok" {
			return true
		}
	}
	return len(runs) >= o.reps(s, &runs[0])
}

func runShape(o Options, s Shape, done map[string][]RunRecord, failed map[string]string, add func(RunRecord) error) error {
	pending := false
	for _, op := range Ops {
		if applies(op, s) && !o.finished(s, done[opKey(s, op.Name)]) {
			pending = true
		}
	}
	if !pending {
		return nil
	}
	dir := filepath.Join(o.Dir, fmt.Sprintf("n%d-d%g-e%t", s.Nodes, s.Density, s.Evidence))
	defer os.RemoveAll(dir)
	var gen *Generated
	generate := func() error {
		if gen != nil {
			return nil
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		o.Logf("generate %s", s)
		g, err := Generate(dir, s)
		if err != nil {
			return fmt.Errorf("generate %s: %w", s, err)
		}
		if !s.Evidence {
			if err := GenerateEvents(dir, s); err != nil {
				return fmt.Errorf("events %s: %w", s, err)
			}
		}
		gen = &g
		return nil
	}

	skipShape := ""
	if o.singleRun(s) {
		for _, r := range done[opKey(s, OpRoundtrip)] {
			if hitLimit(r.Status) {
				skipShape = fmt.Sprintf("%s %s at %d nodes", OpRoundtrip, r.Status, s.Nodes)
			}
		}
	}
	for _, op := range Ops {
		if !applies(op, s) {
			continue
		}
		runs := done[opKey(s, op.Name)]
		if o.finished(s, runs) {
			continue
		}
		why := skipShape
		if why == "" {
			why = failed[cfgKey(s, op.Name)]
		}
		if why != "" {
			r := RunRecord{Shape: s, Op: op.Name, Rep: len(runs) + 1, Status: notRunPrefix + why, PeakRSS: -1}
			if gen != nil {
				r.Edges, r.GraphBytes = gen.Edges, gen.GraphBytes
			} else {
				r.Edges, r.GraphBytes = recordedSize(s, done)
			}
			o.Logf("  %s: %s", op.Name, r.Status)
			if err := add(r); err != nil {
				return err
			}
			continue
		}
		if err := generate(); err != nil {
			return err
		}
		for !o.finished(s, runs) {
			var first *RunRecord
			if len(runs) > 0 {
				first = &runs[0]
			}
			rep := len(runs) + 1
			if op.Before != nil {
				op.Before(dir)
			}
			bin := o.Bin
			if op.Self {
				bin = o.Self
			}
			o.Logf("  %s (run %d of %d)", op.Name, rep, o.reps(s, first))
			d, rss, status := measureFn(dir, bin, op.Args, op.Want, o.Timeout)
			r := RunRecord{Shape: s, Edges: gen.Edges, GraphBytes: gen.GraphBytes, Op: op.Name, Rep: rep, Status: status, Time: d, PeakRSS: rss}
			o.Logf("  %s: %s in %s", op.Name, status, fmtDuration(d))
			if err := add(r); err != nil {
				return err
			}
			runs = done[opKey(s, op.Name)]
			if hitLimit(status) {
				failed[cfgKey(s, op.Name)] = fmt.Sprintf("%s at %d nodes", status, s.Nodes)
				if op.Name == OpRoundtrip && o.singleRun(s) {
					skipShape = fmt.Sprintf("%s %s at %d nodes", OpRoundtrip, status, s.Nodes)
				}
			}
		}
	}
	return nil
}

// recordedSize is the edge count and graph.json size of s from the runs
// already recorded for it, for a "not run" row on a resume that does not
// generate the graph (#42). Zero when none recorded them.
func recordedSize(s Shape, done map[string][]RunRecord) (int, int64) {
	for _, op := range Ops {
		for _, r := range done[opKey(s, op.Name)] {
			if r.Edges > 0 || r.GraphBytes > 0 {
				return r.Edges, r.GraphBytes
			}
		}
	}
	return 0, 0
}

func opKey(s Shape, op string) string {
	return fmt.Sprintf("%d|%g|%t|%s", s.Nodes, s.Density, s.Evidence, op)
}

func cfgKey(s Shape, op string) string { return fmt.Sprintf("%s|%g|%t", op, s.Density, s.Evidence) }

// Result is one operation on one shape: its runs taken together.
type Result struct {
	Shape      Shape
	Op         string
	Edges      int
	GraphBytes int64
	// Status: "ok", or the first other status of its runs: "timeout",
	// "OOM", "error: ...", or "not run: ...".
	Status string
	// Times of the runs that ended ok.
	Times []time.Duration
	// PeakRSS is the largest peak resident set size over the runs, in
	// bytes; -1 when the platform does not report it.
	PeakRSS int64
}

// Median of the measured times.
func (r Result) Median() time.Duration {
	if len(r.Times) == 0 {
		return 0
	}
	t := append([]time.Duration(nil), r.Times...)
	sort.Slice(t, func(i, j int) bool { return t[i] < t[j] })
	return t[len(t)/2]
}

// Aggregate groups runs into one result per shape and operation, in the
// order they first appear.
func Aggregate(recs []RunRecord) []Result {
	var out []Result
	idx := map[string]int{}
	for _, r := range recs {
		k := opKey(r.Shape, r.Op)
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, Result{Shape: r.Shape, Op: r.Op, Status: "ok", PeakRSS: -1})
		}
		res := &out[i]
		if r.Edges > 0 || r.GraphBytes > 0 {
			res.Edges, res.GraphBytes = r.Edges, r.GraphBytes
		}
		if r.PeakRSS > res.PeakRSS {
			res.PeakRSS = r.PeakRSS
		}
		if r.Status == "ok" {
			res.Times = append(res.Times, r.Time)
		} else if res.Status == "ok" {
			res.Status = r.Status
		}
	}
	return out
}

// measure runs bin once and returns its wall time, peak RSS (-1 unknown) and
// status.
func measure(dir, bin string, args []string, want []int, timeout time.Duration) (time.Duration, int64, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Stdout = io.Discard
	var stderr tail
	cmd.Stderr = &stderr
	start := time.Now()
	err := cmd.Run()
	d := time.Since(start)
	rss := int64(-1)
	if cmd.ProcessState != nil {
		rss = peakRSS(cmd.ProcessState)
	}
	return d, rss, classify(ctx.Err(), err, cmd.ProcessState, want, stderr.String())
}

// classify turns a finished process into a status.
func classify(ctxErr, runErr error, ps *os.ProcessState, want []int, stderr string) string {
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return StatusTimeout
	case strings.Contains(stderr, "out of memory"):
		return StatusOOM
	case ps != nil && strings.Contains(ps.String(), "signal: killed"):
		return StatusOOM // the Linux OOM killer sends SIGKILL
	}
	if ps == nil {
		return "error: " + runErr.Error()
	}
	for _, c := range want {
		if ps.ExitCode() == c {
			return "ok"
		}
	}
	msg := strings.TrimSpace(stderr)
	if i := strings.LastIndex(msg, "\n"); i >= 0 {
		msg = msg[i+1:]
	}
	return fmt.Sprintf("error: exit %d: %s", ps.ExitCode(), msg)
}

// tail keeps the last 4 KiB written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 4096 {
		t.b = append([]byte(nil), t.b[len(t.b)-4096:]...)
	}
	return len(p), nil
}

func (t *tail) String() string { return string(bytes.ToValidUTF8(t.b, nil)) }

// Machine describes where the measurement ran.
func Machine() string {
	return fmt.Sprintf("%s/%s, %d logical CPUs, %s", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())
}
