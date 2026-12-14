package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditImportReport: audit -import-report lists what an import left
// out, by reason; without it, "imports" says reports 0; a report that is
// not valid, or cannot be read, is an error (exit 1) that quotes nothing
// from it.
func TestAuditImportReport(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	events := filepath.Join(dir, "events.jsonl")
	ev := func(id, typ string) string {
		return `{"eventType":"` + typ + `","eventTime":"2026-11-28T01:00:00Z","producer":"p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"` + id + `"},"job":{"namespace":"n","name":"j"},"inputs":[{"namespace":"s3://a","name":"x"}],"outputs":[{"namespace":"s3://a","name":"y` + id + `"}]}` + "\n"
	}
	// A DatasetEvent is static lineage, left out (openlineage_dataset_event).
	static := `{"eventTime":"2026-11-28T01:00:00Z","producer":"p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/DatasetEvent","dataset":{"namespace":"s3://a","name":"z"}}` + "\n"
	write(t, events, []byte(ev("r1", "COMPLETE")+static))
	report := filepath.Join(dir, "report.json")
	runOK(t, 0, "import", "openlineage", events, "-into", graph, "-report", report)

	imports := func(out string) map[string]any {
		var r struct {
			Imports map[string]any `json:"imports"`
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		return r.Imports
	}
	e := "dataset_right_revoked:s3://a/x"
	if im := imports(runOK(t, 3, "audit", "-g", graph, "-e", e, "-format", "json")); im["reports"] != 0.0 {
		t.Errorf("without reports: %v", im)
	}
	out := runOK(t, 3, "audit", "-g", graph, "-e", e, "-format", "json", "-import-report", report, "-import-report", report)
	// The same report given twice is on the chain once: the second is stray.
	im := imports(out)
	chain := im["chain"].(map[string]any)
	if im["reports"] != 2.0 || im["records_read"] != 2.0 || im["skipped"].(map[string]any)["openlineage_dataset_event"] != 1.0 ||
		chain["status"] != "complete" || chain["on_chain"] != 1.0 || chain["stray"] != 1.0 {
		t.Errorf("imports %v", im)
	}
	md := runOK(t, 3, "audit", "-g", graph, "-e", e, "-import-report", report)
	for _, want := range []string{"1 import report given: 1 record or part of a record left out (`openlineage_dataset_event`: 1;", "| `openlineage_dataset_event` | 1 |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}

	secret := "zz9secretvalue77"
	bad := filepath.Join(dir, "bad.json")
	write(t, bad, []byte(`{"schema":"origin-trace/import-report/v2","`+secret+`":1}`))
	for _, r := range []string{bad, filepath.Join(dir, "missing-"+secret+".json")} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"audit", "-g", graph, "-e", e, "-import-report", report, "-import-report", r}, &stdout, &stderr); code != 1 {
			t.Errorf("%s: exit %d, want 1", r, code)
		}
		if !strings.Contains(stderr.String(), "import report 2") || strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Errorf("%s: stderr %s", r, stderr.String())
		}
	}
}
