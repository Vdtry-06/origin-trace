package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNewerFileSaysUpgrade: a graph or trust root with a field this release
// does not know is refused (exit 1) by every command that reads it, and the
// message names the field and says to upgrade. import writes nothing.
func TestNewerFileSaysUpgrade(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	newer := `{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"dataset","digests":{"sha256":"ab"}}],"edges":[]}` + "\n"
	if err := os.WriteFile(graph, []byte(newer), 0o644); err != nil {
		t.Fatal(err)
	}
	okGraph := filepath.Join(dir, "ok.json")
	if err := os.WriteFile(okGraph, []byte(`{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"dataset"}],"edges":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	trust := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trust, []byte(`{"keys":[],"quorum":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	events := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(events, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args  []string
		field string
	}{
		{[]string{"validate", graph}, `"digests"`},
		{[]string{"impact", "-g", graph, "-e", "dataset_right_revoked:a"}, `"digests"`},
		{[]string{"coverage", "-g", graph}, `"digests"`},
		{[]string{"audit", "-g", graph, "-e", "dataset_right_revoked:a"}, `"digests"`},
		{[]string{"import", "openlineage", events, "-into", graph}, `"digests"`},
		{[]string{"verify", "-g", okGraph, "-trust", trust}, `"quorum"`},
	} {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		msg := errb.String()
		if code != 1 || !strings.Contains(msg, "field "+c.field+" is not known to this release") || !strings.Contains(msg, "upgrade origin-trace") {
			t.Errorf("%s: exit %d\n%s", c.args[0], code, msg)
		}
	}
	if b, _ := os.ReadFile(graph); string(b) != newer {
		t.Error("import rewrote a graph it cannot read")
	}
}
