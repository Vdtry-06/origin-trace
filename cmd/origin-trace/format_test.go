package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const olEvents = "../../examples/openlineage/events.jsonl"

// TestGraphFormatVersion: a graph of another format is never read or
// rewritten; a graph without a version is read as origin-trace/v0, and an
// import into a new graph writes the version.
func TestGraphFormatVersion(t *testing.T) {
	dir := t.TempDir()
	newer := filepath.Join(dir, "newer.json")
	body := `{"version":"origin-trace/v2","artifacts":[{"id":"A","kind":"dataset"}],"edges":[]}` + "\n"
	write(t, newer, []byte(body))

	for _, args := range [][]string{
		{"validate", newer},
		{"impact", "-g", newer, "-e", "dataset_right_revoked:A"},
		{"coverage", "-g", newer},
		{"import", "intoto", slsa, "-into", newer},
		{"import", "openlineage", olEvents, "-into", newer},
		{"import", "intoto", slsa, "-into", newer, "-o", filepath.Join(dir, "out.json")},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 {
			t.Errorf("%v: exit %d, want 1", args, code)
		}
		if !strings.Contains(out.String()+errb.String(), `format "origin-trace/v2" is not read`) {
			t.Errorf("%v: no clear message:\n%s%s", args, out.String(), errb.String())
		}
	}
	if b, _ := os.ReadFile(newer); string(b) != body {
		t.Error("a graph of another format was rewritten")
	}
	if _, err := os.Stat(filepath.Join(dir, "out.json")); err == nil {
		t.Error("-o was written from a graph of another format")
	}

	old := filepath.Join(dir, "old.json")
	write(t, old, []byte(`{"artifacts":[{"id":"A","kind":"dataset"}],"edges":[]}`))
	out := runOK(t, 0, "validate", old)
	if !strings.Contains(out, "no version; read as origin-trace/v0") {
		t.Errorf("missing-version warning: %s", out)
	}
	// Import does not rewrite it in place (origin-trace migrate converts
	// it); into a new graph, import writes the version.
	runOK(t, 1, "import", "intoto", slsa, "-into", old)
	fresh := filepath.Join(dir, "fresh.json")
	runOK(t, 0, "import", "intoto", slsa, "-into", fresh)
	if b, _ := os.ReadFile(fresh); !bytes.Contains(b, []byte(`"version": "origin-trace/v1"`)) {
		t.Errorf("import did not write the version:\n%s", b)
	}
}
