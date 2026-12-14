package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

// BenchmarkGraphDigest is the cost of one graph digest an import report
// records (importreport.Digest), on the graph import openlineage writes for
// the 100,000-node events of performance.md (no evidence, seed 1), at
// densities 1.5 and 5. An import into an existing graph takes two: of the
// file it reads and of the file it writes. Setting up runs the import
// itself, which takes seconds and is not timed. MB/s is over the file's
// size.
func BenchmarkGraphDigest(b *testing.B) {
	for _, density := range []float64{1.5, 5} {
		b.Run(fmt.Sprintf("nodes=100000/density=%g", density), func(b *testing.B) {
			data := importedGraph(b, perf.Shape{Nodes: 100_000, Density: density, Seed: 1})
			b.SetBytes(int64(len(data)))
			b.ResetTimer()
			for b.Loop() {
				_ = importreport.Digest(data)
			}
			// After the loop: ResetTimer drops metrics reported before it.
			b.ReportMetric(float64(len(data))/(1<<20), "MiB")
		})
	}
}

// importedGraph returns the bytes of the graph that import openlineage
// writes for the events of shape s.
func importedGraph(b *testing.B, s perf.Shape) []byte {
	b.Helper()
	dir := b.TempDir()
	if err := perf.GenerateEvents(dir, s); err != nil {
		b.Fatal(err)
	}
	graph := filepath.Join(dir, "graph.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "openlineage", filepath.Join(dir, perf.EventsFile), "-into", graph}, &stdout, &stderr); code != 0 {
		b.Fatalf("import: exit %d: %s", code, stderr.String())
	}
	data, err := os.ReadFile(graph)
	if err != nil {
		b.Fatal(err)
	}
	return data
}
