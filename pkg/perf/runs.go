package perf

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"time"
)

// RunRecord is one process run, one row of the runs file.
type RunRecord struct {
	Shape      Shape
	Edges      int
	GraphBytes int64
	Op         string
	Rep        int // 1-based
	Status     string
	Time       time.Duration
	PeakRSS    int64 // bytes, -1 unknown
}

var runsHeader = []string{"nodes", "density", "evidence", "seed", "edges", "graph_bytes", "operation", "run", "status", "time_ms", "peak_rss_bytes"}

func (r RunRecord) row() []string {
	return []string{strconv.Itoa(r.Shape.Nodes), strconv.FormatFloat(r.Shape.Density, 'g', -1, 64), evidenceLabel(r.Shape),
		strconv.FormatUint(r.Shape.Seed, 10), strconv.Itoa(r.Edges), strconv.FormatInt(r.GraphBytes, 10), r.Op,
		strconv.Itoa(r.Rep), r.Status, strconv.FormatFloat(float64(r.Time)/float64(time.Millisecond), 'f', 3, 64),
		strconv.FormatInt(r.PeakRSS, 10)}
}

func parseRow(f []string) (RunRecord, error) {
	var r RunRecord
	var errs []error
	// count reads a non-negative int with strconv.Atoi, which fails on a
	// value outside int's range (32 bits on 386 or arm) instead of wrapping.
	count := func(name, s string) int {
		n, err := strconv.Atoi(s)
		if err == nil && n < 0 {
			err = fmt.Errorf("%s %d is negative", name, n)
		}
		errs = append(errs, err)
		return n
	}
	num := func(s string) int64 {
		n, err := strconv.ParseInt(s, 10, 64)
		errs = append(errs, err)
		return n
	}
	r.Shape.Nodes = count("nodes", f[0])
	d, err := strconv.ParseFloat(f[1], 64)
	errs = append(errs, err)
	r.Shape.Density = d
	switch f[2] {
	case "signed":
		r.Shape.Evidence = true
	case "none":
	default:
		errs = append(errs, fmt.Errorf("evidence %q", f[2]))
	}
	seed, err := strconv.ParseUint(f[3], 10, 64)
	errs = append(errs, err)
	r.Shape.Seed = seed
	r.Edges = count("edges", f[4])
	r.GraphBytes = num(f[5])
	r.Op = f[6]
	r.Rep = count("run", f[7])
	r.Status = f[8]
	ms, err := strconv.ParseFloat(f[9], 64)
	errs = append(errs, err)
	r.Time = time.Duration(ms * float64(time.Millisecond))
	r.PeakRSS = num(f[10])
	return r, errors.Join(errs...)
}

// ReadRuns reads a runs file. A missing file holds no runs. A last line
// without its newline (a run cut off while being written) is dropped, and
// the file truncated after the last complete line.
func ReadRuns(path string) ([]RunRecord, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if n := bytes.LastIndexByte(b, '\n') + 1; n < len(b) {
		if err := os.Truncate(path, int64(n)); err != nil {
			return nil, err
		}
		b = b[:n]
	}
	if len(b) == 0 {
		return nil, nil
	}
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !slices.Equal(rows[0], runsHeader) {
		return nil, fmt.Errorf("%s: not a runs file of this origin-perf (header %v)", path, rows[0])
	}
	var out []RunRecord
	for i, f := range rows[1:] {
		r, err := parseRow(f)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, i+2, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// runsWriter appends rows and syncs after each.
type runsWriter struct{ f *os.File }

func openRuns(path string) (*runsWriter, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	w := &runsWriter{f}
	if st, err := f.Stat(); err != nil || st.Size() == 0 {
		if err := w.write(runsHeader); err != nil {
			f.Close()
			return nil, err
		}
	}
	return w, nil
}

func (w *runsWriter) write(row []string) error {
	var b bytes.Buffer
	cw := csv.NewWriter(&b)
	cw.Write(row)
	cw.Flush()
	if _, err := w.f.Write(b.Bytes()); err != nil {
		return err
	}
	return w.f.Sync()
}

// Append writes one run, synced to disk before it returns.
func (w *runsWriter) Append(r RunRecord) error { return w.write(r.row()) }

func (w *runsWriter) Close() error { return w.f.Close() }
