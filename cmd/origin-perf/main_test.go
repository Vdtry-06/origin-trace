package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"-bin", "x"}, // no -hardware
		{"-bin", "x", "-hardware", "h", "-sizes", "1"},
		{"-bin", "x", "-hardware", "h", "-densities", "0.5"},
		{"-bin", "x", "-hardware", "h", "-reps", "0"},
		{"-bin", "x", "-hardware", "h", "extra"},
		{"-nope"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}
}

func TestRoundtrip(t *testing.T) {
	dir := t.TempDir()
	if _, err := perf.Generate(dir, perf.Shape{Nodes: 20, Density: 1.5, Seed: 1}); err != nil {
		t.Fatal(err)
	}
	g := filepath.Join(dir, perf.GraphFile)
	var out, errb bytes.Buffer
	if code := run([]string{"-roundtrip", g}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(g + ".roundtrip"); err != nil {
		t.Error(err)
	}
	errb.Reset()
	if code := run([]string{"-roundtrip", filepath.Join(dir, "missing.json")}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "error:") {
		t.Errorf("missing graph: exit %d, %q", code, errb.String())
	}
}
