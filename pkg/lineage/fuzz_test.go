package lineage

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse: Parse never panics; a graph it accepts builds without
// panicking and survives a JSON round trip unchanged.
//
//	go test ./pkg/lineage -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	seeds, _ := filepath.Glob(filepath.Join("..", "..", "examples", "*", "graph.json"))
	more, _ := filepath.Glob(filepath.Join("..", "*", "testdata", "graph.json"))
	for _, p := range append(seeds, more...) {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"version":"origin-trace/v1","artifacts":[{"id":"t@1","kind":"dataset","version":"1","series":"t","aliases":["t@2"]}],"edges":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil {
			return
		}
		Build(g)
		once, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		g2, err := Parse(once)
		if err != nil {
			t.Fatalf("a parsed graph does not parse again: %v\n%s", err, once)
		}
		twice, _ := json.Marshal(g2)
		if !bytes.Equal(once, twice) {
			t.Fatalf("round trip changed the graph:\n%s\n%s", once, twice)
		}
	})
}
