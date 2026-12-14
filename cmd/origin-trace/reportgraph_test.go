package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
)

// runEvent is one COMPLETE OpenLineage run reading s3://a/x and writing
// s3://a/y<id>.
func runEvent(id string) string {
	return `{"eventType":"COMPLETE","eventTime":"2026-11-28T01:00:00Z","producer":"p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"` + id + `"},"job":{"namespace":"n","name":"j"},"inputs":[{"namespace":"s3://a","name":"x"}],"outputs":[{"namespace":"s3://a","name":"y` + id + `"}]}` + "\n"
}

// readReport reads the import report at path.
func readReport(t *testing.T, path string) *importreport.Report {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := importreport.Read(f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// digestOf is the digest of the file at path, as a report gives it.
func digestOf(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return importreport.Digest(b)
}

// TestImportReportGraphDigests: an import report holds the digest of the
// graph file's bytes before the import ("none" when it created the graph)
// and after it (the file written, -o when given); a failed import has no
// after, and one that could not read the graph no before.
func TestImportReportGraphDigests(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	ev1, ev2 := filepath.Join(dir, "e1.jsonl"), filepath.Join(dir, "e2.jsonl")
	write(t, ev1, []byte(runEvent("r1")))
	write(t, ev2, []byte(runEvent("r2")))
	rep := func(name string) string { return filepath.Join(dir, name) }

	runOK(t, 0, "import", "openlineage", ev1, "-into", graph, "-report", rep("1.json"))
	g1 := digestOf(t, graph)
	if r := readReport(t, rep("1.json")); r.Schema != importreport.Schema || *r.Graph != (importreport.Graph{Before: importreport.NoGraph, After: g1}) {
		t.Errorf("first import: %s %+v, want before none, after %s", r.Schema, r.Graph, g1)
	}

	runOK(t, 0, "import", "openlineage", ev2, "-into", graph, "-report", rep("2.json"))
	g2 := digestOf(t, graph)
	if r := readReport(t, rep("2.json")); *r.Graph != (importreport.Graph{Before: g1, After: g2}) || g1 == g2 {
		t.Errorf("second import: %+v, want %s -> %s", r.Graph, g1, g2)
	}

	// The same records again change nothing: before and after are equal.
	runOK(t, 0, "import", "openlineage", ev2, "-into", graph, "-report", rep("3.json"))
	if r := readReport(t, rep("3.json")); *r.Graph != (importreport.Graph{Before: g2, After: g2}) {
		t.Errorf("import changing nothing: %+v, want %s both", r.Graph, g2)
	}

	// -o: before is -into, after the file written.
	out := filepath.Join(dir, "out.json")
	runOK(t, 0, "import", "openlineage", ev1, "-into", graph, "-o", out, "-report", rep("4.json"))
	if r := readReport(t, rep("4.json")); *r.Graph != (importreport.Graph{Before: g2, After: digestOf(t, out)}) {
		t.Errorf("-o: %+v", r.Graph)
	}
	if digestOf(t, graph) != g2 {
		t.Error("-o changed -into")
	}

	// A failed import wrote nothing: no after.
	missing := filepath.Join(dir, "missing.jsonl")
	runOK(t, 1, "import", "openlineage", missing, "-into", graph, "-report", rep("5.json"))
	if r := readReport(t, rep("5.json")); *r.Graph != (importreport.Graph{Before: g2}) {
		t.Errorf("failed import: %+v, want before %s only", r.Graph, g2)
	}

	// A graph that cannot be read: neither.
	bad := filepath.Join(dir, "bad.json")
	write(t, bad, []byte("{"))
	runOK(t, 1, "import", "openlineage", ev1, "-into", bad, "-report", rep("6.json"))
	if r := readReport(t, rep("6.json")); *r.Graph != (importreport.Graph{}) {
		t.Errorf("unreadable graph: %+v, want no digests", r.Graph)
	}

	// The digest is of the bytes as read: a graph with a BOM has another.
	bom := filepath.Join(dir, "bom.json")
	b, err := os.ReadFile(graph)
	if err != nil {
		t.Fatal(err)
	}
	write(t, bom, append([]byte("\xef\xbb\xbf"), b...))
	runOK(t, 0, "import", "openlineage", ev2, "-into", bom, "-o", out, "-report", rep("7.json"))
	if r := readReport(t, rep("7.json")); r.Graph.Before != importreport.Digest(append([]byte("\xef\xbb\xbf"), b...)) || r.Graph.Before == g2 {
		t.Errorf("BOM: before %s", r.Graph.Before)
	}
	if !bytes.Equal(b, mustRead(t, out)) {
		t.Error("the BOM changed what import wrote")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
