package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifyByName: a dependency named by uri without a digest verifies
// (since v0.20.0 import records it); a graph that drops by_name from its
// evidence claims more than the record, and verify exits 4. The table join
// is checked the same way.
func TestVerifyByName(t *testing.T) {
	for _, dep := range []string{`{"uri":"s3://bucket/labels.csv"}`, `{"uri":"` + whTable + `"}`} {
		dir := t.TempDir()
		att, root := signedTrain(t, dir, dep)
		g := filepath.Join(dir, "graph.json")
		runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model")
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(b), `"by_name": true`) != 2 {
			t.Fatalf("%s: graph:\n%s", dep, b)
		}
		runOK(t, 0, "verify", "-g", g, "-trust", root)

		stripped := strings.ReplaceAll(string(b), `"by_name": true,`, "")
		if err := os.WriteFile(g, []byte(stripped), 0o644); err != nil {
			t.Fatal(err)
		}
		// As a graph imported before v0.20.0 looks: verify says why, and how
		// to fix it, so the difference is not read as tampering only.
		out := runOK(t, 4, "verify", "-g", g, "-trust", root)
		for _, want := range []string{
			"by_name missing: the record names",
			"Releases before v0.20.0 did not write by_name",
			"import the attestation again with v0.20.0 or later",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: verify lacks %q:\n%s", dep, want, out)
			}
		}
		// Importing the attestation again restores it, with -trust or
		// without (the valid evidence is kept and gets by_name).
		for _, args := range [][]string{{"-trust", root}, nil} {
			if err := os.WriteFile(g, []byte(stripped), 0o644); err != nil {
				t.Fatal(err)
			}
			runOK(t, 0, append([]string{"import", "intoto", att, "-into", g, "-subject-kind", "model"}, args...)...)
			runOK(t, 0, "verify", "-g", g, "-trust", root)
		}
	}
}

// TestVerifyByNameOnDigest: by_name on a record that binds the input by
// digest is a discrepancy too.
func TestVerifyByNameOnDigest(t *testing.T) {
	dir := t.TempDir()
	att, root := signedTrain(t, dir, `{"name":"data","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`)
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model")
	b, err := os.ReadFile(g)
	if err != nil {
		t.Fatal(err)
	}
	marked := strings.Replace(string(b), `"type": "execution",`, `"type": "execution", "by_name": true,`, 1)
	if err := os.WriteFile(g, []byte(marked), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := runOK(t, 4, "verify", "-g", g, "-trust", root); !strings.Contains(out, "by_name set, but the record names") {
		t.Errorf("verify:\n%s", out)
	}
}
