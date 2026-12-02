package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

// analysed builds the audit report of an event on g.
func analysed(t testing.TB, g *lineage.Graph, ev lineage.Event) *Report {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	imp, err := impact.Analyze(ix, ev, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: g, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{})})
}

// TestPathLinks (#35): a finding prints only the hops after its parent's
// path and links to the parent's section. Anchors are positions (p1-f2),
// never derived from IDs, so IDs with markup characters, or IDs that
// differ in one character, still give distinct, working links whose text
// is the parent's ID.
func TestPathLinks(t *testing.T) {
	ids := []string{"S", `a b<i>"&'#x](y)`, `a b<i>"&'#x](z)`, hostile, hostile + "2"}
	g := &lineage.Graph{Version: lineage.Version}
	for i, id := range ids {
		kind := lineage.KindModel
		if i == 0 {
			kind = lineage.KindDataset
		}
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: id, Kind: kind})
	}
	for i := 1; i < len(ids); i++ {
		g.Edges = append(g.Edges, lineage.Edge{From: ids[i-1], To: ids[i], Relation: "r",
			Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}})
	}
	r := analysed(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"})
	byArtifact := map[string]Finding{}
	for _, f := range r.Policies[0].Findings {
		byArtifact[f.Artifact] = f
	}
	for i := 1; i < len(ids); i++ {
		f := byArtifact[ids[i]]
		parent, shared := f.Parent()
		want := ""
		if i > 1 {
			want = ids[i-1]
		}
		if parent != want || shared != max(i-1, 0) {
			t.Errorf("%q: parent %q, %d hops shared; want %q, %d", ids[i], parent, shared, want, i-1)
		}
		if i > 1 && f.ParentAnchor() != byArtifact[want].Anchor() {
			t.Errorf("%q: links to %q, the parent's section is %q", ids[i], f.ParentAnchor(), byArtifact[want].Anchor())
		}
		if len(f.OwnHops()) != 1 || f.Len() != i || len(f.Path()) != i {
			t.Errorf("%q: %d own hops, Len %d, path %d", ids[i], len(f.OwnHops()), f.Len(), len(f.Path()))
		}
	}

	// Markdown: each link points at an anchor that exists, on the heading of
	// the artifact the link names.
	md := render(t, r, "md")
	headings := map[string]string{} // anchor -> heading line
	for _, m := range regexp.MustCompile(`(?m)^#### .*<a id="(p\d+-f\d+)"></a>$`).FindAllStringSubmatch(md, -1) {
		if _, dup := headings[m[1]]; dup {
			t.Errorf("anchor %s used twice", m[1])
		}
		headings[m[1]] = m[0]
	}
	links := regexp.MustCompile(`the path of \[((?:\\.|[^\]\\])*)\]\(#(p\d+-f\d+)\)\.`).FindAllStringSubmatch(md, -1)
	if len(links) != len(ids)-2 {
		t.Fatalf("%d links in Markdown, want %d:\n%s", len(links), len(ids)-2, md)
	}
	for _, l := range links {
		h, ok := headings[l[2]]
		if !ok || !strings.HasSuffix(strings.TrimSuffix(h, ` <a id="`+l[2]+`"></a>`), ": "+l[1]) {
			t.Errorf("link [%s](#%s) does not reach that artifact's heading (%q)", l[1], l[2], h)
		}
	}

	// HTML: each href names an element id of the page, and the link text is
	// the parent's ID as the page shows IDs.
	html := render(t, r, "html")
	for _, m := range regexp.MustCompile(`<a href="#(p\d+-f\d+)"><span class="id">(.*?)</span></a>`).FindAllStringSubmatch(html, -1) {
		div := regexp.MustCompile(`<div class="finding" id="` + m[1] + `">\n<p><span class="status [a-z_]+">[A-Z_]+</span> <span class="id">(.*?)</span></p>`).FindStringSubmatch(html)
		if div == nil || div[1] != m[2] {
			t.Errorf("href #%s (text %q) does not reach that artifact's section (%v)", m[1], m[2], div)
		}
	}
	if n := strings.Count(html, `<a href="#`); n != len(ids)-2 {
		t.Errorf("%d links in HTML, want %d", n, len(ids)-2)
	}
}

// TestJSONStreamed: the streamed JSON is what json.Encoder writes for the
// report, on the fixture and on the deep shapes.
func TestJSONStreamed(t *testing.T) {
	reports := []*Report{fixture(t, oneDiscrepancy(t)), hostileReport()}
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		g, src, _ := perf.DeepGraph(shape, 30)
		reports = append(reports, analysed(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: src}))
	}
	for i, r := range reports {
		var want bytes.Buffer
		enc := json.NewEncoder(&want)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
		if got := render(t, r, "json"); got != want.String() {
			t.Errorf("report %d: streamed JSON differs from json.Encoder", i)
		}
	}
}

// TestRenderGrowsLinearly (#35): on the deep shapes, doubling the size at
// most about doubles what building the report and writing its Markdown
// and HTML allocate (ratio below 3). Before #35 each finding printed its
// whole path, so the output and the work grew with the square of the depth.
func TestRenderGrowsLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates")
	}
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		var cost [2]uint64
		for k, n := range []int{300, 600} {
			g, src, _ := perf.DeepGraph(shape, n)
			ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: src}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			r := analysed(t, g, ev)
			if err := r.Markdown(io.Discard); err != nil {
				t.Fatal(err)
			}
			if err := r.HTML(io.Discard); err != nil {
				t.Fatal(err)
			}
			runtime.ReadMemStats(&after)
			cost[k] = after.TotalAlloc - before.TotalAlloc
		}
		ratio := float64(cost[1]) / float64(cost[0])
		t.Logf("%s: %d -> %d bytes (x%.2f)", shape, cost[0], cost[1], ratio)
		if ratio >= 3 {
			t.Errorf("%s: Markdown and HTML allocate x%.2f when the graph doubles, want < 3", shape, ratio)
		}
	}
}

// liveHeap is a writer that counts what is written and, every sampleEvery
// bytes, collects garbage and records the live heap above base: the memory
// the writer's caller holds while it writes.
type liveHeap struct {
	base, peak uint64
	n, next    int
}

const sampleEvery = 1 << 20

func newLiveHeap() *liveHeap {
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	return &liveHeap{base: m.HeapAlloc}
}

func (l *liveHeap) Write(p []byte) (int, error) {
	l.n += len(p)
	if l.n >= l.next {
		l.next = l.n + sampleEvery
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > l.base && m.HeapAlloc-l.base > l.peak {
			l.peak = m.HeapAlloc - l.base
		}
	}
	return len(p), nil
}

// TestJSONLiveHeapSmall (#35): audit -o json holds a small fraction of its
// output while it writes it; before #35 it held all of it.
//
// TotalAlloc cannot show this. The JSON keeps every path in full, byte for
// byte as before, so the output grows with the square of the depth, and so
// does what writing it allocates in total, before #35 and after. Doubling
// n (300 -> 600), measured during #35:
//
//	TotalAlloc     output   after #35          before #35
//	chain          x3.99    x4.16 (236 MB)     x4.04 (1044 MB)
//	cleared-chain  x3.98    x4.16 (250 MB)     x3.87 (858 MB)
//	series         x3.98    x4.00 (704 MB)     x3.98 (2840 MB)
//
// What #35 changes is the live heap. Its ratio is not a stable test either:
// before #35 the output sat in a bytes.Buffer, which grows by doubling, so
// on the chain it rose only x2.34. Peak live heap, sampled every MiB:
//
//	live heap      after #35                before #35
//	chain          0.54 -> 1.30 MB (x2.41)  46 -> 108 MB (x2.34)
//	cleared-chain  0.62 -> 1.30 MB (x2.11)  50 -> 193 MB (x3.90)
//	series         1.19 -> 2.15 MB (x1.81)  157 -> 631 MB (x4.01)
//
// So the test compares the live heap with the output: under 1/20 of it now,
// and at least half of it (in fact about all) the way the report was written
// before #35 (encoded whole into a buffer, then written). Sizes are small so that it runs
// quickly on every CI system, with -race, yet large enough that the fixed
// memory of the writer (its buffer, the skeleton) is well under 1/20: at
// n = 120 it is 6.7-8.8% of the output, at 240 2.4-4.6%, at 360 and 480
// 1.2-2.5%.
func TestJSONLiveHeapSmall(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates")
	}
	// The series has the most output per n (1.5 models per version).
	sizes := map[string][]int{perf.ShapeChain: {360, 480}, perf.ShapeClearedChain: {360, 480}, perf.ShapeSeries: {240}}
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		for k, n := range sizes[shape] {
			g, src, _ := perf.DeepGraph(shape, n)
			r := analysed(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: src})

			now := newLiveHeap()
			if err := r.JSON(now); err != nil {
				t.Fatal(err)
			}
			out := uint64(now.n)
			t.Logf("%s %d: output %d bytes, live heap %d (%.2f%%)", shape, n, out, now.peak, 100*float64(now.peak)/float64(out))
			if now.peak*20 >= out {
				t.Errorf("%s %d: audit -o json holds %d bytes while writing %d: want under 1/20", shape, n, now.peak, out)
			}
			if k > 0 {
				continue
			}
			// The way before #35, once per shape, to show the test tells them
			// apart: it holds about all of the output (at least half here).
			before := newLiveHeap()
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetIndent("", "  ")
			if err := enc.Encode(r); err != nil {
				t.Fatal(err)
			}
			before.Write(buf.Bytes())
			t.Logf("%s %d: before #35, live heap %d", shape, n, before.peak)
			if before.n != now.n {
				t.Fatalf("%s %d: %d bytes written, json.Encoder writes %d", shape, n, now.n, before.n)
			}
			if before.peak*2 < out {
				t.Errorf("%s %d: the pre-#35 way holds %d bytes for %d of output: the test no longer tells them apart", shape, n, before.peak, out)
			}
		}
	}
}
