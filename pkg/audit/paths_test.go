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
