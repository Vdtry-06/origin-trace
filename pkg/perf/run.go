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
	// Before runs before each repetition (cleanup).
	Before func(dir string)
}

// Ops are the measured operations, in report order.
var Ops = []Op{
	{Name: "read + write graph.json", Self: true, Args: []string{"-roundtrip", GraphFile}, Want: []int{0}},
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
	// Sizes, Densities, Evidence: the shapes, every combination.
	Sizes     []int
	Densities []float64
	Reps      int
	Timeout   time.Duration
	Seed      uint64
	Logf      func(format string, a ...any)
}

// Result is one operation on one shape.
type Result struct {
	Shape      Shape
	Op         string
	Edges      int
	GraphBytes int64
	// Status: "ok", "timeout", "out of memory", "error: ...", or "not run: ...".
	Status string
	Times  []time.Duration
	// PeakRSS is the largest peak resident set size over the repetitions,
	// in bytes; -1 when the platform does not report it.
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

// Run generates every shape and measures every operation on it. A shape
// whose operation timed out or ran out of memory is not attempted again at
// a larger size; that result says so.
func Run(o Options) ([]Result, error) {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	failed := map[string]string{} // op|density|evidence -> why larger sizes are not run
	var out []Result
	for _, n := range o.Sizes {
		for _, d := range o.Densities {
			for _, ev := range []bool{false, true} {
				s := Shape{Nodes: n, Density: d, Evidence: ev, Seed: o.Seed}
				res, err := runShape(o, s, failed)
				out = append(out, res...)
				if err != nil {
					return out, err
				}
			}
		}
	}
	return out, nil
}

func runShape(o Options, s Shape, failed map[string]string) ([]Result, error) {
	dir := filepath.Join(o.Dir, fmt.Sprintf("n%d-d%g-e%t", s.Nodes, s.Density, s.Evidence))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	o.Logf("generate %s", s)
	gen, err := Generate(dir, s)
	if err != nil {
		return nil, fmt.Errorf("generate %s: %w", s, err)
	}
	if !s.Evidence {
		if err := GenerateEvents(dir, s); err != nil {
			return nil, fmt.Errorf("events %s: %w", s, err)
		}
	}
	var out []Result
	for _, op := range Ops {
		if (op.Evidence && !s.Evidence) || (op.NoEvidence && s.Evidence) {
			continue
		}
		r := Result{Shape: s, Op: op.Name, Edges: gen.Edges, GraphBytes: gen.GraphBytes, PeakRSS: -1}
		key := fmt.Sprintf("%s|%g|%t", op.Name, s.Density, s.Evidence)
		if why, ok := failed[key]; ok {
			r.Status = "not run: " + why
			out = append(out, r)
			continue
		}
		r.Status = "ok"
		for rep := 0; rep < o.Reps; rep++ {
			if op.Before != nil {
				op.Before(dir)
			}
			bin, args := o.Bin, op.Args
			if op.Self {
				bin = o.Self
			}
			o.Logf("  %s (rep %d/%d)", op.Name, rep+1, o.Reps)
			d, rss, status := measure(dir, bin, args, op.Want, o.Timeout)
			if rss > r.PeakRSS {
				r.PeakRSS = rss
			}
			if status != "ok" {
				r.Status = status
				if status == "timeout" || status == "out of memory" {
					failed[key] = fmt.Sprintf("%s at %d nodes", status, s.Nodes)
				}
				break
			}
			r.Times = append(r.Times, d)
		}
		out = append(out, r)
	}
	return out, nil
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
		return "timeout"
	case strings.Contains(stderr, "out of memory"):
		return "out of memory"
	case ps != nil && strings.Contains(ps.String(), "signal: killed"):
		return "out of memory" // the Linux OOM killer sends SIGKILL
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
