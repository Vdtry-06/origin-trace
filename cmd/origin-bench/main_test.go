package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"-graphs", "1", "-queries", "2", "-out", dir, "-timing=false"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, f := range []string{"benchmark.md", filepath.Join("bench", "results.csv")} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "bench", "timing.csv")); !os.IsNotExist(err) {
		t.Error("timing.csv written with -timing=false")
	}
	for _, args := range [][]string{{"-queries", "0"}, {"-queries", "99"}, {"-graphs", "0"}, {"extra"}, {"-nope"}} {
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
