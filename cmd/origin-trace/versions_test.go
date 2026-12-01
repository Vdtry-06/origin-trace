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
	runOK(t, 0, "impact", "-g", versionsGraph, "-e", ordersTable+"@103")
	runOK(t, 3, "impact", "-g", versionsGraph, "-e", ordersTable+"@101")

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
