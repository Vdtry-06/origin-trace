package impact

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

// allocated returns the bytes f allocates (runtime.MemStats.TotalAlloc):
// a count of work that does not depend on the machine's speed or load.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// deepIndex builds the index of a deep shape of size n and its event.
func deepIndex(t testing.TB, shape string, n int) (*lineage.Index, lineage.Event) {
	g, src, err := perf.DeepGraph(shape, n)
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: src}
}

// TestAnalyzeGrowsLinearly (#35): on the deep shapes, doubling the size at
// most about doubles what Analyze allocates (the ratio must stay below 3).
// Before #35 every finding held its whole path, and clearedCaveat walked
// the graph once per cleared finding: the ratio was about 4, which the
// reference code still shows here.
func TestAnalyzeGrowsLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates")
	}
	const n = 500
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		var cost [2]uint64
		var refCost [2]uint64
		for k, size := range []int{n, 2 * n} {
			ix, ev := deepIndex(t, shape, size)
			cost[k] = allocated(func() {
				if _, err := Analyze(ix, ev, Options{}); err != nil {
					t.Fatal(err)
				}
			})
			p := ix.Graph.Policies[0]
			refCost[k] = allocated(func() { refPropagate(ix, []string{ev.Target}, p, Options{Mode: ModeEvidence}) })
		}
		ratio := float64(cost[1]) / float64(cost[0])
		refRatio := float64(refCost[1]) / float64(refCost[0])
		t.Logf("%s: %d -> %d bytes (x%.2f); before #35 x%.2f", shape, cost[0], cost[1], ratio, refRatio)
		if ratio >= 3 {
			t.Errorf("%s: Analyze allocates x%.2f when the graph doubles, want < 3", shape, ratio)
		}
		if refRatio < 3 {
			t.Errorf("%s: the reference grows only x%.2f; this test would not catch the regression", shape, refRatio)
		}
	}
}

// BenchmarkAnalyzeDeep measures Analyze on the deep shapes of #35.
func BenchmarkAnalyzeDeep(b *testing.B) {
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		for _, n := range []int{1000, 4000} {
			ix, ev := deepIndex(b, shape, n)
			b.Run(fmt.Sprintf("%s-%d", shape, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := Analyze(ix, ev, Options{}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
