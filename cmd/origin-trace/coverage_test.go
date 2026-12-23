package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const gaps = "../../pkg/coverage/testdata/gaps.json"

func TestCoverageCommand(t *testing.T) {
	out := runOK(t, 0, "coverage", "-g", gaps)
	for _, want := range []string{
		"coverage: 9 artifacts (5 models, 2 datasets; not evaluated as model or dataset: application 1, report 1), 6 edges",
		"valid means: stored, not re-verified",
		"models_without_inputs\n  base\n",
		"models_without_signed_provenance\n  claimed\n  forged\n",
	} {
		if !strings.Contains(strings.ReplaceAll(out, ":\n", "\n"), want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasSuffix(line, " ") {
			t.Errorf("trailing space: %q", line)
		}
	}

	var rep struct {
		Metrics []struct {
			Name  string   `json:"name"`
			N     int      `json:"n"`
			Items []string `json:"items"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal([]byte(runOK(t, 0, "coverage", "-g", gaps, "-o", "json")), &rep); err != nil || len(rep.Metrics) != 15 || rep.Metrics[6].Name != "artifacts_joined_by_name" || rep.Metrics[7].Name != "provenance_conflicts" || rep.Metrics[8].Name != "provenance_unchecked_name_joins" ||
		rep.Metrics[9].Name != "name_joins_without_version" || rep.Metrics[9].N != 0 ||
		rep.Metrics[10].Name != "datasets_same_name_different_namespace" || rep.Metrics[10].N != 0 ||
		rep.Metrics[11].Name != "tables_with_and_without_version" || rep.Metrics[11].N != 0 ||
		rep.Metrics[12].Name != "digest_algorithm_unmatched" || rep.Metrics[12].N != 0 ||
		rep.Metrics[13].Name != "artifacts_from_graph_v0" || rep.Metrics[13].N != 0 ||
		rep.Metrics[14].Name != "runs_with_two_versions" || rep.Metrics[14].N != 0 {
		t.Fatalf("json: %v %+v", err, rep)
	}
	if m := rep.Metrics[4]; m.Name != "models_without_inputs" || m.N != 1 || m.Items[0] != "base" {
		t.Errorf("metric %+v", m)
	}

	// -reverify on a signed example: everything is backed.
	out = runOK(t, 0, "coverage", "-g", "../../examples/slsa-build/graph.json", "-trust", "../../examples/slsa-build/trust.json", "-reverify")
	if !strings.Contains(out, "valid means: re-verified from source records") ||
		!strings.Contains(out, "edges_without_valid_signed_evidence  0/5") {
		t.Errorf("slsa-build:\n%s", out)
	}

	runOK(t, 2, "coverage", "-g", gaps, "-reverify")
	runOK(t, 2, "coverage", "-g", gaps, "-format", "yaml")
	runOK(t, 2, "coverage")
	runOK(t, 1, "coverage", "-g", filepath.Join(t.TempDir(), "missing.json"))
}

func TestImpactCaveatAndOrphanNote(t *testing.T) {
	out := runOK(t, 3, "impact", "-g", example, "-e", "dataset_right_revoked:D")
	if !strings.Contains(out, "note:  2 models have no recorded inputs and cannot be evaluated: M0, M3") {
		t.Errorf("orphan note missing:\n%s", out)
	}
	if strings.Contains(out, "cleared within") {
		t.Errorf("the example has no evidence gaps on cleared paths:\n%s", out)
	}

	dir := t.TempDir()
	graph := filepath.Join(dir, "g.json")
	write(t, graph, []byte(`{"version":"origin-trace/v0",
		"artifacts":[{"id":"S","kind":"dataset","digest":"sha256:01"},{"id":"X","kind":"dataset"},{"id":"M","kind":"model","digest":"sha256:02"}],
		"edges":[{"from":"S","to":"M","relation":"r","evidence":[{"type":"influence","score":0,"method":"ablation"}]},
		         {"from":"S","to":"X","relation":"r","evidence":[{"type":"declared"}]},
		         {"from":"X","to":"M","relation":"r","evidence":[{"type":"influence","score":0,"method":"ablation"}]}],
		"policies":[{"id":"p","source":"S","trigger":"influence","threshold":0.1,"clear_margin":0.02}]}`))
	out = runOK(t, 3, "impact", "-g", graph, "-e", "dataset_right_revoked:S")
	if !strings.Contains(out, "CLEARED       M") ||
		!strings.Contains(out, "note: cleared within an incompletely evidenced graph: 1 declared-only edge (S -[r]-> X), 1 artifact without digest (X)") {
		t.Errorf("caveat missing:\n%s", out)
	}
	if js := runOK(t, 3, "impact", "-g", graph, "-e", "dataset_right_revoked:S", "-o", "json"); !strings.Contains(js, `"caveat": "cleared within`) {
		t.Errorf("json caveat missing:\n%s", js)
	}
}

// TestCoverageProvenanceConflicts: the text report shows provenance_conflicts
// only when there is one, with each conflict's sources; JSON always has it.
func TestCoverageProvenanceConflicts(t *testing.T) {
	const conflicts = "../../pkg/coverage/testdata/conflicts.json"
	out := runOK(t, 0, "coverage", "-g", conflicts)
	for _, want := range []string{
		"provenance_conflicts                 2/5",
		"Y -[airflow/train]-> M: recorded by [execution unsigned ref run-1 (openlineage)]; not mentioned by the signed record train.intoto.jsonl",
		"not mentioned is not denied",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
	if out := runOK(t, 0, "coverage", "-g", gaps); strings.Contains(out, "provenance_conflicts") {
		t.Errorf("provenance_conflicts shown with none:\n%s", out)
	}
	if out := runOK(t, 0, "coverage", "-g", gaps, "-o", "json"); !strings.Contains(out, `"provenance_conflicts": []`) {
		t.Errorf("JSON lacks provenance_conflicts:\n%s", out)
	}
	// impact and its exit code ignore conflicts.
	runOK(t, 3, "impact", "-g", conflicts, "-e", "dataset_right_revoked:Y")
}
