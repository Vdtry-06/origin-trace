package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const olData = "../../pkg/ingest/openlineage/testdata/"

func TestImportOpenLineage(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")

	out := runOK(t, 0, "import", "openlineage", olData+"chain.jsonl", olData+"failed.jsonl", "-into", graph)
	if !strings.Contains(out, "4 runs") || !strings.Contains(out, "complete=2 failed=2 skipped=0") || !strings.Contains(out, "5 artifacts, 4 edges") {
		t.Fatalf("stdout %s", out)
	}
	first, _ := os.ReadFile(graph)
	// The failed and aborted runs give s3://lake/x -> s3://lake/y, with
	// their outcome (since v0.20.0).
	if !strings.Contains(string(first), `"verification": "unsigned"`) || strings.Contains(string(first), `"influence"`) ||
		!strings.Contains(string(first), `"outcome": "failed"`) || !strings.Contains(string(first), `"outcome": "aborted"`) {
		t.Fatalf("graph:\n%s", first)
	}

	// Re-import: same graph.
	runOK(t, 0, "import", "openlineage", "-into", graph, olData+"chain.jsonl", olData+"failed.jsonl")
	second, _ := os.ReadFile(graph)
	if string(first) != string(second) {
		t.Fatal("re-import changed the graph")
	}

	out = runOK(t, 3, "impact", "-g", graph, "-e", "dataset_right_revoked:s3://lake/raw/a.csv")
	if strings.Count(out, "AFFECTED") != 2 {
		t.Fatalf("impact:\n%s", out)
	}
	// Through the failed and aborted runs only: needs review, exit 3.
	out = runOK(t, 3, "impact", "-g", graph, "-e", "dataset_right_revoked:s3://lake/x")
	if !strings.Contains(out, "affected=0 needs_review=1") || !strings.Contains(out, "recorded only by runs that did not complete (outcome failed), so needs_review at most") {
		t.Fatalf("impact through runs that did not complete:\n%s", out)
	}
}

func TestImportOpenLineageCycleWritesNothing(t *testing.T) {
	graph := filepath.Join(t.TempDir(), "graph.json")
	var out, errb strings.Builder
	if code := run([]string{"import", "openlineage", olData + "cycle.jsonl", "-into", graph}, &out, &errb); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errb.String(), "run-forward") || !strings.Contains(errb.String(), "nothing written") {
		t.Fatalf("stderr %s", errb.String())
	}
	if _, err := os.Stat(graph); !os.IsNotExist(err) {
		t.Fatal("graph written despite cycle")
	}
}

func TestImportOpenLineageUsage(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	runOK(t, 2, "import", "openlineage", olData+"chain.jsonl", "-into", graph, "-trust", "trust.json") // no -trust here
	runOK(t, 1, "import", "openlineage", olData+"not-event.json", "-into", graph)
	runOK(t, 1, "import", "openlineage", filepath.Join(dir, "missing.jsonl"), "-into", graph)
}
