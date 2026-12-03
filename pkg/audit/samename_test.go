package audit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestSameNameDifferentNamespaceInReport: a Postgres table the graph also
// holds under another port is a gap on the path when the event reaches it,
// with a limitation; status and exit code do not change. The target typed
// with an uppercase host is the one the report names, in lowercase (#54).
func TestSameNameDifferentNamespaceInReport(t *testing.T) {
	const (
		landing = "postgres://db:5432/shop.landing.orders"
		raw     = "postgres://db:5432/shop.raw.orders"
		raw5433 = "postgres://db:5433/shop.raw.orders"
	)
	exec := []lineage.Evidence{{Type: lineage.Execution}}
	build := func(arts ...lineage.Artifact) (*lineage.Graph, *lineage.Index) {
		g := &lineage.Graph{Version: lineage.Version, Artifacts: arts, Edges: []lineage.Edge{
			{From: landing, To: raw, Relation: "load", Evidence: exec},
			{From: raw, To: "M", Relation: "train", Evidence: exec},
		}}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		return g, ix
	}
	report := func(g *lineage.Graph, ix *lineage.Index, target string) (*Report, string) {
		ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}
		imp, err := impact.Analyze(ix, ev, impact.Options{})
		if err != nil {
			t.Fatal(err)
		}
		r := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
			Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: g, Impact: imp,
			Coverage: coverage.Compute(ix, coverage.Options{})})
		var md, html bytes.Buffer
		if err := r.Markdown(&md); err != nil {
			t.Fatal(err)
		}
		if err := r.HTML(&html); err != nil {
			t.Fatal(err)
		}
		return r, strings.ReplaceAll(md.String(), `\_`, "_") + html.String()
	}
	arts := []lineage.Artifact{{ID: landing, Kind: "dataset"}, {ID: raw, Kind: "dataset"}, {ID: raw5433, Kind: "dataset"}, {ID: "M", Kind: "model"}}

	g, ix := build(arts...)
	r, out := report(g, ix, "postgres://DB:5432/shop.landing.orders")
	if r.ExitCode() != ExitImpact || r.Summary.Affected != 2 || r.Event.Target != landing {
		t.Errorf("exit %d, affected %d, target %q", r.ExitCode(), r.Summary.Affected, r.Event.Target)
	}
	var onPath []string
	for _, gap := range r.Coverage.OnPaths {
		if gap.Metric == coverage.SameNameOtherNamespace {
			onPath = append(onPath, gap.Item)
		}
	}
	if strings.Join(onPath, ",") != raw {
		t.Errorf("gaps on the paths: %v", onPath)
	}
	for _, want := range []string{"datasets_same_name_different_namespace", "also holds under another namespace (another host or port)"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}

	// Without the 5433 table: no metric in md/html, no limitation.
	g, ix = build(arts[0], arts[1], arts[3])
	r, out = report(g, ix, landing)
	if strings.Contains(out, "datasets_same_name_different_namespace") || strings.Contains(out, "another host or port") {
		t.Error("an empty metric or its limitation is shown")
	}
	if r.ExitCode() != ExitImpact || r.Summary.Affected != 2 {
		t.Errorf("exit %d, affected %d", r.ExitCode(), r.Summary.Affected)
	}
}
