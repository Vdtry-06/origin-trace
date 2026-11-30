package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const example = "../../examples/model-lineage/graph.json"

func TestCLI(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		contains string
	}{
		{[]string{}, 2, ""},
		{[]string{"version"}, 0, "dev"},
		{[]string{"validate", example}, 0, "ok: 8 artifacts"},
		{[]string{"impact", "-g", example, "-e", "dataset_right_revoked:D", "-policy", "consent-D"}, 3, "CLEARED"},
		{[]string{"impact", "-g", example, "-e", "key_revoked:nobody"}, 0, "no evidence in the graph is signed"},
		{[]string{"impact", "-g", example, "-e", "bogus"}, 2, ""},
		{[]string{"dot", example}, 0, "digraph lineage"},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		if code != c.code {
			t.Errorf("%v: exit %d, want %d (stderr: %s)", c.args, code, c.code, errb.String())
		}
		if c.contains != "" && !strings.Contains(out.String(), c.contains) {
			t.Errorf("%v: output missing %q:\n%s", c.args, c.contains, out.String())
		}
	}
}

func TestImpactJSON(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"impact", "-g", example, "-e", "dataset_right_revoked:D", "-o", "json"}, &out, &errb); code != 3 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var rep struct {
		Results []struct {
			Findings []struct {
				Artifact string `json:"artifact"`
				Status   string `json:"status"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 2 || rep.Results[0].Findings[0].Status != "affected" {
		t.Fatalf("unexpected report: %s", out.String())
	}
}
