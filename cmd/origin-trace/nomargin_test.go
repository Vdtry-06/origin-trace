package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A cleared result that rests on a measurement with no margin is marked in
// impact's text and JSON and in the audit report's Markdown, HTML and JSON;
// the exit code does not change (#116).
func TestNoMarginInReports(t *testing.T) {
	for _, margin := range []float64{0, 0.05} {
		lo := 0.2
		g := lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "D", Kind: lineage.KindDataset}, {ID: "M", Kind: lineage.KindModel}},
			Edges: []lineage.Edge{{From: "D", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{
				{Type: lineage.Influence, Verification: lineage.Unverified, Method: "m", Score: &lo}}}},
			Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5, ClearMargin: margin}}}
		path := filepath.Join(t.TempDir(), "graph.json")
		b, _ := json.Marshal(&g)
		write(t, path, b)
		want := margin == 0
		check := func(what, out, mark string) {
			t.Helper()
			if strings.Contains(out, mark) != want {
				t.Errorf("margin %g, %s: mark %q present %t\n%s", margin, what, mark, !want, out)
			}
			if strings.Contains(out, "No margin:") || strings.Contains(out, "margin:** cleared with no margin") || strings.Contains(out, "margin: cleared with no margin") {
				t.Errorf("margin %g, %s: label repeated\n%s", margin, what, out)
			}
		}
		ev := "dataset_right_revoked:D"
		check("impact text", runOK(t, 0, "impact", "-g", path, "-e", ev), "note: "+impact.NoMarginText)
		check("impact json", runOK(t, 0, "impact", "-g", path, "-e", ev, "-format", "json"), `"no_clear_margin": true`)
		check("audit md", runOK(t, 0, "audit", "-g", path, "-e", ev, "-format", "md"), "**Cleared with no margin:** the policy sets no clear\\_margin")
		check("audit html", runOK(t, 0, "audit", "-g", path, "-e", ev, "-format", "html"), "Cleared with no margin: the policy sets no clear_margin")
		check("audit json", runOK(t, 0, "audit", "-g", path, "-e", ev, "-format", "json"), `"no_clear_margin": true`)
	}
}
