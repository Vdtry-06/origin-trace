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
	example = "../../examples/model-lineage/graph.json"
	slsa    = "../../examples/slsa-build/provenance.intoto.jsonl"
)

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
		{[]string{"import"}, 2, ""},
		{[]string{"import", "spdx", "x"}, 2, ""},
		{[]string{"import", "intoto", slsa}, 2, ""}, // -into missing
		{[]string{"import", "intoto", "-into", "x.json"}, 2, ""},
		{[]string{"import", "intoto", "no-such-file.jsonl", "-into", "x.json"}, 1, ""},
		{[]string{"import", "intoto", "../../pkg/ingest/intoto/testdata/bad-base64.json", "-into", "x.json"}, 1, ""},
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

func TestImportIntoto(t *testing.T) {
	dir := t.TempDir()
	into := filepath.Join(dir, "graph.json")
	for i := 0; i < 2; i++ { // second run must not change the graph
		var out, errb bytes.Buffer
		if code := run([]string{"import", "intoto", slsa, "-into", into}, &out, &errb); code != 0 {
			t.Fatalf("run %d: exit %d: %s", i, code, errb.String())
		}
		if !strings.Contains(out.String(), "6 artifacts, 5 edges") {
			t.Fatalf("run %d: %s", i, out.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"validate", into}, &out, &errb); code != 0 {
		t.Fatalf("validate: %s%s", out.String(), errb.String())
	}

	// -o leaves -into untouched; flags may come before the files.
	other := filepath.Join(dir, "other.json")
	before, _ := os.ReadFile(into)
	if code := run([]string{"import", "intoto", "-into", into, "-o", other, slsa}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	after, _ := os.ReadFile(into)
	written, _ := os.ReadFile(other)
	if string(before) != string(after) || string(written) != string(before) {
		t.Fatal("-o should write the merged graph elsewhere and leave -into unchanged")
	}
}

func TestImportIntotoRefIsCleaned(t *testing.T) {
	dir := t.TempDir()
	plain, dotted := filepath.Join(dir, "plain.json"), filepath.Join(dir, "dotted.json")
	for _, c := range []struct{ file, into string }{{slsa, plain}, {"./" + slsa, dotted}} {
		var out, errb bytes.Buffer
		if code := run([]string{"import", "intoto", c.file, "-into", c.into}, &out, &errb); code != 0 {
			t.Fatalf("%s: exit %d: %s", c.file, code, errb.String())
		}
	}
	a, _ := os.ReadFile(plain)
	b, _ := os.ReadFile(dotted)
	if len(a) == 0 || string(a) != string(b) {
		t.Fatalf("./x and x gave different graphs:\n%s\n---\n%s", a, b)
	}
	if strings.Contains(string(a), `"ref": "./`) {
		t.Fatal("ref not cleaned")
	}
	// The atomic write leaves no temporary files behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("unexpected files in %s: %v", dir, entries)
	}
}
