package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestAuditJSONMatchesSchema: the audit JSON of every example, for an event
// on each policy source, dataset and dataset series, with and without a
// trust root, validates against
// docs/schemas/audit-report-v1.json.
func TestAuditJSONMatchesSchema(t *testing.T) {
	schema, err := os.ReadFile("../../docs/schemas/audit-report-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	graphs, err := filepath.Glob("../../examples/*/graph.json")
	if err != nil || len(graphs) < 8 {
		t.Fatalf("%d example graphs (%v)", len(graphs), err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1796083200")
	runs := 0
	for _, graph := range graphs {
		g, err := lineage.Load(graph)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Dir(graph)
		trusts := []string{""}
		for _, tr := range []string{filepath.Join(dir, "trust.json"), "../../examples/slsa-build/trust.json"} {
			if _, err := os.Stat(tr); err == nil {
				trusts = append(trusts, tr)
				break
			}
		}
		// Events on every policy source, dataset and dataset series.
		targets := map[string]bool{}
		for _, p := range g.Policies {
			targets[p.Source] = true
		}
		for _, a := range g.Artifacts {
			if a.Kind == lineage.KindDataset {
				targets[a.ID] = true
			}
			for _, m := range a.Series {
				targets[m.Series] = true
			}
		}
		for target := range targets {
			for _, tr := range trusts {
				args := []string{"audit", "-g", graph, "-e", "dataset_right_revoked:" + target, "-format", "json"}
				if tr != "" {
					args = append(args, "-trust", tr, "-reverify", "-base", "../../examples")
				}
				code, out, stderr := runOut(t, args...)
				if code != 0 && code != 3 && code != 4 {
					t.Errorf("%v: exit %d\n%s", args, code, stderr)
					continue
				}
				if err := schemacheck.Validate(schema, []byte(out)); err != nil {
					t.Errorf("%v: %v", args, err)
				}
				runs++
			}
		}
	}
	if runs < 40 {
		t.Errorf("only %d reports checked", runs)
	}
}

// TestJSONOutputsNameTheirSchema: impact, coverage and verify JSON start
// with their schema name.
func TestJSONOutputsNameTheirSchema(t *testing.T) {
	dir := t.TempDir()
	verifyOut := filepath.Join(dir, "verify.json")
	runOut(t, "verify", "-g", "../../examples/slsa-build/graph.json", "-trust", "../../examples/slsa-build/trust.json", "-o", verifyOut)
	vb, err := os.ReadFile(verifyOut)
	if err != nil {
		t.Fatal(err)
	}
	_, impactJSON, _ := runOut(t, "impact", "-g", flagsGraph, "-e", "dataset_right_revoked:D", "-format", "json")
	_, coverageJSON, _ := runOut(t, "coverage", "-g", flagsGraph, "-format", "json")
	for want, out := range map[string]string{
		"origin-trace/impact/v1":        impactJSON,
		"origin-trace/coverage/v1":      coverageJSON,
		"origin-trace/verify-report/v1": string(vb),
	} {
		var m struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal([]byte(out), &m); err != nil || m.Schema != want {
			t.Errorf("schema %q (%v), want %s", m.Schema, err, want)
		}
	}
}
