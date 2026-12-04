package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPilotChecklist runs the commands docs/pilot.md marks with
// pilot-check, in order, in a copy of examples/warehouse-join without its
// graph, as the page says: every one must succeed (audit with exit 3, the
// event affects the model), and the counts must make sense.
func TestPilotChecklist(t *testing.T) {
	doc, err := os.ReadFile("../../docs/pilot.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(doc), "<!-- pilot-check:begin -->")
	block, _, ok2 := strings.Cut(block, "<!-- pilot-check:end -->")
	if !ok || !ok2 {
		t.Fatal("docs/pilot.md has no pilot-check block")
	}
	var lines []string
	for _, l := range strings.Split(block, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "origin-trace ") {
			lines = append(lines, l)
		}
	}
	if len(lines) < 5 {
		t.Fatalf("pilot-check block has %d commands", len(lines))
	}

	dir := t.TempDir()
	for _, f := range []string{"events.jsonl", "train.intoto.jsonl", "trust.json"} {
		b, err := os.ReadFile(filepath.Join("../../examples/warehouse-join", f))
		if err != nil {
			t.Fatal(err)
		}
		writeLeak(t, filepath.Join(dir, f), b)
	}
	t.Chdir(dir)

	for _, l := range lines {
		cmd, redirect, _ := strings.Cut(l, " > ")
		args := strings.Fields(strings.TrimPrefix(cmd, "origin-trace "))
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		want := 0
		if args[0] == "audit" {
			want = 3
		}
		if code != want {
			t.Fatalf("%s: exit %d, want %d\n%s", l, code, want, stderr.String())
		}
		if redirect != "" {
			writeLeak(t, strings.TrimSpace(redirect), stdout.Bytes())
		}
	}

	// The graph is the example's, and the counts add up.
	got, err := os.ReadFile("graph.json")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile(filepath.Join(startDir, "../../examples/warehouse-join/graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, example) {
		t.Error("the checklist's graph differs from examples/warehouse-join/graph.json")
	}
	var s struct {
		Artifacts struct {
			Total int `json:"total"`
		} `json:"artifacts"`
		Import *struct {
			Reports     int            `json:"reports"`
			RecordsRead int            `json:"records_read"`
			Warnings    map[string]int `json:"warnings"`
		} `json:"import"`
	}
	b, err := os.ReadFile("stats.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.Artifacts.Total != 7 || s.Import == nil || s.Import.Reports != 2 || s.Import.RecordsRead != 5 ||
		s.Import.Warnings["intoto_dependency_recorded_as_table"] != 1 {
		t.Errorf("stats: %s", b)
	}
}

// startDir is the test's directory, before t.Chdir.
var startDir, _ = os.Getwd()
