package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// #126 through the CLI: one run's output with two originTrace_digest
// facets. import exits 0 with a warning, in one file and in two; both
// versions keep their edge; coverage counts the run; audit lists it in
// coverage and says so in its limitations.
func TestRunTwoVersionsCommands(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	a := e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX})
	other := e2eDataset{e2eDX.ns, e2eDX.name, e2eY}
	b := e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{other})
	graphs := map[string]string{}
	for name, files := range map[string][]string{"one file": {a + "\n" + b + "\n"}, "two files": {a + "\n", b + "\n"}} {
		c := newE2E(t)
		var warned bool
		for i, f := range files {
			var out, errb bytes.Buffer
			if code := run([]string{"import", "openlineage", c.file(fmt.Sprintf("events%d.jsonl", i), f), "-into", c.graph}, &out, &errb); code != 0 {
				t.Fatalf("%s: import exit %d: %s", name, code, errb.String())
			}
			warned = warned || strings.Contains(errb.String(), "run names 2 versions of s3://lake/x as output")
		}
		if !warned {
			t.Errorf("%s: no warning", name)
		}
		b, err := os.ReadFile(c.graph)
		if err != nil {
			t.Fatal(err)
		}
		graphs[name] = string(b)

		var cov struct {
			Metrics []struct {
				Name  string   `json:"name"`
				N     int      `json:"n"`
				Items []string `json:"items"`
			} `json:"metrics"`
			Runs []struct {
				Run, Dataset, Side string
				Versions           []string
			} `json:"runs_with_two_versions"`
		}
		if err := json.Unmarshal([]byte(runOK(t, 0, "coverage", "-g", c.graph, "-format", "json")), &cov); err != nil {
			t.Fatal(err)
		}
		last := cov.Metrics[len(cov.Metrics)-1]
		if last.Name != "runs_with_two_versions" || last.N != 1 || last.Items[0] != e2eRun(1) || len(cov.Runs) != 1 ||
			strings.Join(cov.Runs[0].Versions, " ") != "sha256:"+e2eX[:12]+" sha256:"+e2eY[:12] {
			t.Errorf("%s: coverage %+v", name, cov)
		}
		md := runOK(t, 3, "audit", "-g", c.graph, "-e", "dataset_right_revoked:sha256:"+e2eS[:12], "-format", "md")
		if !strings.Contains(md, "runs\\_with\\_two\\_versions") || !strings.Contains(md, "The graph holds 1 run(s) whose records name two or more versions of one dataset") {
			t.Errorf("%s: audit lacks the metric or the limitation:\n%s", name, md)
		}
	}
	if graphs["one file"] != graphs["two files"] {
		t.Errorf("graphs differ:\n%s\n%s", graphs["one file"], graphs["two files"])
	}
}
