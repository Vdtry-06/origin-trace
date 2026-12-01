package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const inflData = "../../pkg/ingest/influence/testdata/"

func copyGraph(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(inflData + "graph.json")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "graph.json")
	write(t, p, b)
	return p
}

func TestImportInfluence(t *testing.T) {
	dir := t.TempDir()
	graph := copyGraph(t, dir)

	out := runOK(t, 0, "import", "influence", inflData+"report.json", "-into", graph)
	if !strings.Contains(out, "3 results from 1 reports") || !strings.Contains(out, "verification: unsigned=1") {
		t.Fatalf("stdout %s", out)
	}
	first, _ := os.ReadFile(graph)
	if strings.Count(string(first), `"type": "influence"`) != 3 {
		t.Fatalf("graph:\n%s", first)
	}
	runOK(t, 0, "import", "influence", "-into", graph, inflData+"report.json")
	second, _ := os.ReadFile(graph)
	if string(first) != string(second) {
		t.Fatal("re-import changed the graph")
	}
}

func TestImportInfluenceErrors(t *testing.T) {
	dir := t.TempDir()
	graph := copyGraph(t, dir)
	before, _ := os.ReadFile(graph)

	var out, errb strings.Builder
	if code := run([]string{"import", "influence", inflData + "no-edge.json", "-into", graph}, &out, &errb); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errb.String(), "does not create one") || !strings.Contains(errb.String(), "nothing written") {
		t.Fatalf("stderr %s", errb.String())
	}
	after, _ := os.ReadFile(graph)
	if string(before) != string(after) {
		t.Fatal("graph changed despite the error")
	}
	runOK(t, 1, "import", "influence", inflData+"bad-score.json", "-into", graph)
	runOK(t, 1, "import", "influence", inflData+"report.json", "-into", graph, "-trust", filepath.Join(dir, "missing.json"))
	runOK(t, 2, "import", "influence", "-into", graph)
}
