package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// copyExample copies files of examples/<name> into a temp dir.
func copyExample(t *testing.T, name string, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", name, f))
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, f), b)
	}
	return dir
}

func editGraph(t *testing.T, path string, edit func(g map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]any
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	edit(g)
	b, _ = json.MarshalIndent(g, "", "  ")
	write(t, path, b)
}

// firstEvidence returns the first evidence of type typ in the graph JSON.
func firstEvidence(g map[string]any, typ string) map[string]any {
	for _, e := range g["edges"].([]any) {
		for _, ev := range e.(map[string]any)["evidence"].([]any) {
			if m := ev.(map[string]any); m["type"] == typ {
				return m
			}
		}
	}
	return nil
}

func TestVerifyExamples(t *testing.T) {
	out := runOK(t, 0, "verify", "-g", "../../examples/slsa-build/graph.json", "-trust", "../../examples/slsa-build/trust.json")
	if !strings.Contains(out, "verified 10 evidence: ok=10") {
		t.Fatalf("slsa-build: %s", out)
	}
	out = runOK(t, 0, "verify", "-g", "../../examples/influence/graph.json", "-trust", "../../examples/influence/trust.json")
	if !strings.Contains(out, "ok=2") || strings.Contains(out, "DISCREPANCY") {
		t.Fatalf("influence: %s", out)
	}
	// openlineage reads ../slsa-build: outside its own directory by default.
	runOK(t, 4, "verify", "-g", "../../examples/openlineage/graph.json", "-trust", "../../examples/slsa-build/trust.json")
	out = runOK(t, 0, "verify", "-g", "../../examples/openlineage/graph.json", "-trust", "../../examples/slsa-build/trust.json", "-base", "../../examples")
	if !strings.Contains(out, "ok=10") {
		t.Fatalf("openlineage with -base: %s", out)
	}
}

func TestVerifyDetectsEdits(t *testing.T) {
	dir := copyExample(t, "slsa-build", "graph.json", "preprocess.intoto.jsonl", "train.intoto.jsonl", "trust.json")
	graph, trust := filepath.Join(dir, "graph.json"), filepath.Join(dir, "trust.json")
	runOK(t, 0, "verify", "-g", graph, "-trust", trust)

	editGraph(t, graph, func(g map[string]any) { firstEvidence(g, "execution")["builder"] = "https://ci.example.com/evil" })
	report := filepath.Join(dir, "report.json")
	out := runOK(t, 4, "verify", "-g", graph, "-trust", trust, "-o", report)
	if !strings.Contains(out, "CONTENT_MISMATCH") || !strings.Contains(out, "1 discrepancies") {
		t.Fatalf("stdout %s", out)
	}
	var rep struct {
		Discrepancies int `json:"discrepancies"`
		Findings      []struct {
			Result string `json:"result"`
		} `json:"findings"`
	}
	b, _ := os.ReadFile(report)
	if err := json.Unmarshal(b, &rep); err != nil || rep.Discrepancies != 1 || len(rep.Findings) != 10 {
		t.Fatalf("report %s (%v)", b, err)
	}

	os.Remove(filepath.Join(dir, "train.intoto.jsonl"))
	if out := runOK(t, 4, "verify", "-g", graph, "-trust", trust); !strings.Contains(out, "SOURCE_MISSING") {
		t.Fatalf("stdout %s", out)
	}
}

func TestVerifyUsage(t *testing.T) {
	runOK(t, 2, "verify", "-g", "../../examples/slsa-build/graph.json")
	runOK(t, 2, "verify", "-trust", "../../examples/slsa-build/trust.json")
	runOK(t, 1, "verify", "-g", "missing.json", "-trust", "../../examples/slsa-build/trust.json")
	runOK(t, 2, "impact", "-g", "../../examples/influence/graph.json", "-e", "dataset_right_revoked:D", "-reverify")
}

// impact -reverify: a hand-edited score stops counting.
func TestImpactReverify(t *testing.T) {
	dir := copyExample(t, "influence", "graph.json", "influence-report.intoto.jsonl", "trust.json")
	graph, trust := filepath.Join(dir, "graph.json"), filepath.Join(dir, "trust.json")
	editGraph(t, graph, func(g map[string]any) {
		for _, e := range g["edges"].([]any) {
			em := e.(map[string]any)
			if em["to"] == "M7" {
				for _, ev := range em["evidence"].([]any) {
					if m := ev.(map[string]any); m["type"] == "influence" {
						m["score"] = 0.9 // claimed 0.0008 in the signed report
					}
				}
			}
		}
	})
	event := []string{"impact", "-g", graph, "-e", "dataset_right_revoked:D", "-policy", "consent-D"}
	if out := runOK(t, 3, event...); !strings.Contains(out, "AFFECTED      M7") {
		t.Fatalf("stored graph should trust the edited score:\n%s", out)
	}
	var out, errb strings.Builder
	if code := run(append(event, "-trust", trust, "-reverify"), &out, &errb); code != 3 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "NEEDS_REVIEW  M7") || !strings.Contains(out.String(), "evidence with invalid signature ignored") ||
		!strings.Contains(errb.String(), "CONTENT_MISMATCH") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", out.String(), errb.String())
	}
}
