package audit

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestProvenanceConflictsInReport: conflicts get their own section and a
// limitation in Markdown and HTML, and change neither status nor exit code.
func TestProvenanceConflictsInReport(t *testing.T) {
	g, err := lineage.Load(filepath.Join("..", "coverage", "testdata", "conflicts.json"))
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "Y"}
	imp, err := impact.Analyze(ix, ev, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: g, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{})})
	if r.ExitCode() != ExitImpact || r.Summary.Affected != 1 {
		t.Errorf("exit %d, affected %d", r.ExitCode(), r.Summary.Affected)
	}
	var md, html bytes.Buffer
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.HTML(&html); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"md": md.String(), "html": html.String()} {
		out = strings.ReplaceAll(out, `\_`, "_") // Markdown escapes underscores
		for _, want := range []string{"Provenance conflicts", "not mentioned by the signed record", "Not mentioned is not denied", "provenance_conflicts"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
	}
	// The conflicting edge Y -> M is on the event's path.
	found := false
	for _, gap := range r.Coverage.OnPaths {
		if gap.Metric == coverage.ProvenanceConflicts && gap.Item == "Y -[airflow/train]-> M" {
			found = true
		}
	}
	if !found {
		t.Errorf("conflict not among the gaps on the paths: %+v", r.Coverage.OnPaths)
	}

	// Without conflicts, neither the section nor the metric row appears.
	fx := fixture(t, nil)
	md.Reset()
	if err := fx.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	if s := strings.ReplaceAll(md.String(), `\_`, "_"); strings.Contains(s, "rovenance conflict") || strings.Contains(s, "provenance_conflicts") {
		t.Error("conflict text shown without conflicts")
	}
}
