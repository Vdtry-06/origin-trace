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

// TestMigrateReport: migrate -report writes a report of format migrate
// with the digests of the v0 graph and of the file written, so an import
// into the new graph carries the chain on; a graph already in the current
// format is not written (no after); errors are recorded; -report may not
// name the graph or -o.
func TestMigrateReport(t *testing.T) {
	dir := t.TempDir()
	v0 := filepath.Join(dir, "v0.json")
	write(t, v0, mustRead(t, v021Graph))
	v1 := filepath.Join(dir, "v1.json")
	rep := func(name string) string { return filepath.Join(dir, name) }

	runOK(t, 0, "migrate", v0, "-o", v1, "-report", rep("m.json"))
	m := readReport(t, rep("m.json"))
	if m.Format != importreport.FormatMigrate || m.Outcome != importreport.OK ||
		*m.Graph != (importreport.Graph{Before: digestOf(t, v0), After: digestOf(t, v1)}) ||
		m.Artifacts.Before == 0 || m.Artifacts.Before != m.Artifacts.After || m.Artifacts.Created != 0 {
		t.Errorf("migrate report %+v %+v", m, m.Graph)
	}

	ev := filepath.Join(dir, "e.jsonl")
	write(t, ev, []byte(runEvent("r9")))
	runOK(t, 0, "import", "openlineage", ev, "-into", v1, "-report", rep("i.json"))
	if i := readReport(t, rep("i.json")); i.Graph.Before != m.Graph.After {
		t.Errorf("import after migrate starts at %s, want %s", i.Graph.Before, m.Graph.After)
	}

	// Already in the current format: nothing written, no after.
	runOK(t, 0, "migrate", v1, "-o", rep("again.json"), "-report", rep("n.json"))
	if n := readReport(t, rep("n.json")); n.Outcome != importreport.OK || *n.Graph != (importreport.Graph{Before: digestOf(t, v1)}) {
		t.Errorf("nothing to migrate: %+v", n.Graph)
	}

	// -o exists: a write error, no after.
	runOK(t, 1, "migrate", v0, "-o", v1, "-report", rep("e.json"))
	if e := readReport(t, rep("e.json")); e.ErrorKind != importreport.ErrWrite || e.Graph.After != "" || e.Graph.Before != digestOf(t, v0) {
		t.Errorf("-o exists: %+v %+v", e, e.Graph)
	}
	// The graph cannot be read.
	runOK(t, 1, "migrate", rep("missing.json"), "-o", rep("x.json"), "-report", rep("r.json"))
	if r := readReport(t, rep("r.json")); r.ErrorKind != importreport.ErrRead || *r.Graph != (importreport.Graph{}) {
		t.Errorf("missing graph: %+v %+v", r, r.Graph)
	}

	for _, bad := range []string{v0, rep("y.json")} {
		runOK(t, 2, "migrate", v0, "-o", rep("y.json"), "-report", bad)
	}
}
