package main

import (
	"bytes"
	"strings"
	"testing"
)

const (
	versionsGraph = "../../examples/openlineage-versions/graph.json"
	ordersTable   = "dataset_right_revoked:iceberg://lake.example.com/sales.orders"
)

func TestVersionedEvents(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	out := runOK(t, 3, "impact", "-g", versionsGraph, "-e", ordersTable)
	if !strings.Contains(out, "the event applies to its 4 artifacts") {
		t.Errorf("no expansion note:\n%s", out)
	}
	// Nothing read snapshot 103, but the weekly report read the table
	// without saying which version: it needs review (Phase 14), and a
	// result with only needs_review exits 3.
	out = runOK(t, 3, "impact", "-g", versionsGraph, "-e", ordersTable+"@103")
	if !strings.Contains(out, "affected=0 needs_review=1 cleared=0") ||
		!strings.Contains(out, "NEEDS_REVIEW  s3://reports/weekly/2026-w48.parquet") ||
		!strings.Contains(out, "which version was used is not known") {
		t.Errorf("@103:\n%s", out)
	}
	out = runOK(t, 3, "impact", "-g", versionsGraph, "-e", ordersTable+"@101")
	if !strings.Contains(out, "affected=3 needs_review=1 cleared=0") {
		t.Errorf("@101:\n%s", out)
	}

	// A version that is not in the graph is an error, not an empty result.
	for _, cmd := range []string{"impact", "audit"} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{cmd, "-g", versionsGraph, "-e", ordersTable + "@999"}, &stdout, &stderr); code != 1 {
			t.Fatalf("%s: exit %d, want 1", cmd, code)
		}
		if !strings.Contains(stderr.String(), `has no version "999" in the graph`) || stdout.Len() != 0 {
			t.Errorf("%s: stdout %q stderr %q", cmd, stdout.String(), stderr.String())
		}
	}

	md := runOK(t, 3, "audit", "-g", versionsGraph, "-e", ordersTable)
	if !strings.Contains(md, "| Applies to | 4 artifacts of the dataset:") || !strings.Contains(md, "| Version |") {
		t.Errorf("audit lacks the versions:\n%s", md)
	}
}
