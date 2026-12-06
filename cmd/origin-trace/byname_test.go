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
		if out := runOK(t, 4, "verify", "-g", g, "-trust", root); !strings.Contains(out, "by_name false, record names") {
			t.Errorf("%s: verify:\n%s", dep, out)
		}
	}
}
