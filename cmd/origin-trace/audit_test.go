package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	olGraph   = "../../examples/openlineage/graph.json"
	slsaTrust = "../../examples/slsa-build/trust.json"
	olEvent   = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
)

func TestAuditUsage(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	for _, args := range [][]string{
		{"audit"},
		{"audit", "-g", olGraph}, // no event
		{"audit", "-g", olGraph, "-e", "no-colon"},                // malformed event
		{"audit", "-e", olEvent},                                  // no graph
		{"audit", "-g", olGraph, "-e", olEvent, "-format", "pdf"}, // unknown format
		{"audit", "-g", olGraph, "-e", olEvent, "-reverify"},      // -reverify without -trust
		{"audit", "-g", olGraph, "-e", olEvent, "-base", ".."},
		{"audit", "-g", olGraph, "-e", olEvent, "extra"},
	} {
		runOK(t, 2, args...)
	}
}

func TestAuditErrors(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	runOK(t, 1, "audit", "-g", "missing.json", "-e", olEvent)
	runOK(t, 1, "audit", "-g", olGraph, "-e", olEvent, "-trust", "missing-trust.json")
	runOK(t, 1, "audit", "-g", olGraph, "-e", "no_such_event:x")
	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")
	runOK(t, 1, "audit", "-g", olGraph, "-e", olEvent)
}

func TestAuditExitCodes(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1764547200")
	// Impact, verify clean: 3.
	out := runOK(t, 3, "audit", "-g", olGraph, "-e", olEvent, "-trust", slsaTrust, "-base", "../../examples")
	if !strings.Contains(out, "found no discrepancy") || !strings.Contains(out, "2025-12-01T00:00:00Z") {
		t.Fatalf("report:\n%s", out)
	}
	// Nothing downstream of a leaf model: 0.
	runOK(t, 0, "audit", "-g", "../../examples/slsa-build/graph.json", "-e", "artifact_revoked:sha256:a3bc7702f692",
		"-trust", slsaTrust)

	// A discrepancy outranks impact: 4, and the report is still written.
	dir := copyExample(t, "slsa-build", "graph.json", "preprocess.intoto.jsonl", "train.intoto.jsonl", "trust.json")
	graph := filepath.Join(dir, "graph.json")
	editGraph(t, graph, func(g map[string]any) { firstEvidence(g, "execution")["builder"] = "https://ci.example.com/evil" })
	report := filepath.Join(dir, "audit.json")
	if out := runOK(t, 4, "audit", "-g", graph, "-e", "artifact_revoked:sha256:2329964a2db7", "-trust", filepath.Join(dir, "trust.json"),
		"-o", "json", "-out", report); out != "" {
		t.Fatalf("-out given, but stdout has %q", out)
	}
	var rep struct {
		Summary struct {
			Affected, Discrepancies int
		} `json:"summary"`
	}
	b, err := os.ReadFile(report)
	if err != nil || json.Unmarshal(b, &rep) != nil || rep.Summary.Discrepancies != 1 || rep.Summary.Affected == 0 {
		t.Fatalf("report %s (%v)", b, err)
	}
	// The atomic write leaves nothing else behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 5 {
		t.Errorf("unexpected files: %v", entries)
	}
}

func TestAuditWithoutTrust(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	out := runOK(t, 3, "audit", "-g", olGraph, "-e", olEvent)
	for _, want := range []string{"none: signatures not re-checked", "Verify did not run", "1970-01-01T00:00:00Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestAuditPathsAsGivenAndReproducible(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	args := []string{"audit", "-g", olGraph, "-e", olEvent, "-trust", slsaTrust, "-base", "../../examples", "-reverify", "-o", "html"}
	a := runOK(t, 3, args...)
	b := runOK(t, 3, args...)
	if a != b {
		t.Fatal("two runs with the same SOURCE_DATE_EPOCH differ")
	}
	if !strings.Contains(a, olGraph) || !strings.Contains(a, slsaTrust) {
		t.Error("paths are not shown as given")
	}
	wd, _ := os.Getwd()
	for _, abs := range []string{wd, filepath.ToSlash(wd), filepath.Dir(wd)} {
		if strings.Contains(a, abs) {
			t.Errorf("report contains the absolute path %q", abs)
		}
	}
	if !strings.Contains(a, `content="default-src 'none'; style-src 'unsafe-inline'"`) {
		t.Error("HTML without CSP")
	}
}

func TestAuditMarkdownToStdout(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	var out, errb bytes.Buffer
	if code := run([]string{"audit", "-g", olGraph, "-e", olEvent, "-trust", slsaTrust, "-base", "../../examples"}, &out, &errb); code != 3 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.HasPrefix(out.String(), "# Audit report: ") || errb.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", out.String()[:min(80, out.Len())], errb.String())
	}
}
