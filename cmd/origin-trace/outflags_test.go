package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const flagsGraph = "../../examples/model-lineage/graph.json"

func runOut(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// TestFormatAndOutputFlags: -format names the format and -o the file, in
// impact, coverage and audit; the old -o <format> and audit's -out still
// work, with a warning, and give the same output.
func TestFormatAndOutputFlags(t *testing.T) {
	dir := t.TempDir()
	impactArgs := []string{"impact", "-g", flagsGraph, "-e", "dataset_right_revoked:D"}

	code, stdout, stderr := runOut(t, append(impactArgs, "-format", "json")...)
	if code != 3 || !strings.HasPrefix(stdout, "{") || stderr != "" {
		t.Fatalf("impact -format json: exit %d, stderr %q", code, stderr)
	}
	want := stdout

	code, stdout, stderr = runOut(t, append(impactArgs, "-o", "json")...)
	if code != 3 || stdout != want || !strings.Contains(stderr, "warning: impact -o json is deprecated; use -format json") {
		t.Errorf("impact -o json: exit %d, same output %v, stderr %q", code, stdout == want, stderr)
	}

	file := filepath.Join(dir, "impact.json")
	code, stdout, stderr = runOut(t, append(impactArgs, "-format", "json", "-o", file)...)
	if b, _ := os.ReadFile(file); code != 3 || stdout != "" || stderr != "" || string(b) != want {
		t.Errorf("impact -format json -o file: exit %d, stdout %q, stderr %q, file %q", code, stdout, stderr, b)
	}

	// With -format given, -o is a file even when it is named like a format.
	named := filepath.Join(dir, "json")
	if code, _, stderr = runOut(t, append(impactArgs, "-format", "text", "-o", named)...); code != 3 || stderr != "" {
		t.Errorf("-format text -o json: exit %d, stderr %q", code, stderr)
	}
	if b, _ := os.ReadFile(named); !strings.Contains(string(b), "policy") {
		t.Errorf("file json: %q", b)
	}

	code, stdout, stderr = runOut(t, "coverage", "-g", flagsGraph, "-o", "text")
	if code != 0 || !strings.HasPrefix(stdout, "coverage:") || !strings.Contains(stderr, "coverage -o text is deprecated") {
		t.Errorf("coverage -o text: exit %d, stderr %q", code, stderr)
	}
	covFile := filepath.Join(dir, "coverage.json")
	if code, stdout, _ = runOut(t, "coverage", "-g", flagsGraph, "-format", "json", "-o", covFile); code != 0 || stdout != "" {
		t.Errorf("coverage -format json -o: exit %d, stdout %q", code, stdout)
	}
	if b, _ := os.ReadFile(covFile); !bytes.HasPrefix(b, []byte("{")) {
		t.Errorf("coverage file: %q", b)
	}

	t.Setenv("SOURCE_DATE_EPOCH", "1796083200")
	auditArgs := []string{"audit", "-g", flagsGraph, "-e", "dataset_right_revoked:D"}
	newFile, oldFile := filepath.Join(dir, "new.md"), filepath.Join(dir, "old.md")
	if code, _, stderr = runOut(t, append(auditArgs, "-format", "md", "-o", newFile)...); code != 3 || stderr != "" {
		t.Fatalf("audit -format md -o: exit %d, stderr %q", code, stderr)
	}
	code, _, stderr = runOut(t, append(auditArgs, "-o", "md", "-out", oldFile)...)
	if code != 3 || !strings.Contains(stderr, "audit -o md is deprecated") || !strings.Contains(stderr, "audit -out is deprecated; use -o") {
		t.Errorf("audit -o md -out: exit %d, stderr %q", code, stderr)
	}
	a, _ := os.ReadFile(newFile)
	b, _ := os.ReadFile(oldFile)
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Error("the old and the new flags give different reports")
	}

	for _, c := range [][]string{
		append(auditArgs, "-o", filepath.Join(dir, "x.md"), "-out", filepath.Join(dir, "y.md")),
		append(auditArgs, "-format", "pdf"),
		append(impactArgs, "-format", "yaml"),
	} {
		if code, _, stderr := runOut(t, c...); code != 2 || stderr == "" {
			t.Errorf("%v: exit %d, want 2 with a message", c[len(c)-2:], code)
		}
	}
}
