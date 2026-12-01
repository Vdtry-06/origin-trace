package bench

import (
	"bytes"
	"os"
	"path/filepath"
)

// WriteFiles runs the benchmark and writes dir/benchmark.md,
// dir/bench/results.csv and, when o.Timing is set, dir/bench/timing.csv.
// It returns the results so callers can summarise them.
func WriteFiles(dir string, o Options) ([]Result, error) {
	results, timings, err := Run(o)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "bench"), 0o755); err != nil {
		return nil, err
	}
	var csvBuf, md bytes.Buffer
	if err := WriteResultsCSV(&csvBuf, results); err != nil {
		return nil, err
	}
	if err := WriteMarkdown(&md, o, results, timings); err != nil {
		return nil, err
	}
	files := map[string][]byte{
		filepath.Join(dir, "bench", "results.csv"): csvBuf.Bytes(),
		filepath.Join(dir, "benchmark.md"):         md.Bytes(),
	}
	if o.Timing {
		var t bytes.Buffer
		if err := WriteTimingCSV(&t, timings); err != nil {
			return nil, err
		}
		files[filepath.Join(dir, "bench", "timing.csv")] = t.Bytes()
	}
	for _, name := range []string{
		filepath.Join(dir, "bench", "results.csv"),
		filepath.Join(dir, "benchmark.md"),
		filepath.Join(dir, "bench", "timing.csv"),
	} {
		b, ok := files[name]
		if !ok {
			continue
		}
		if err := os.WriteFile(name, b, 0o644); err != nil {
			return nil, err
		}
	}
	return results, nil
}
