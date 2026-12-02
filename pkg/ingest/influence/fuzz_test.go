package influence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// FuzzParse: influence reports, bare or signed, never make Parse, signature
// verification or attaching them to a graph panic.
//
//	go test ./pkg/ingest/influence -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.json"))
	for _, p := range files {
		if filepath.Base(p) == "graph.json" {
			continue
		}
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	graph, err := lineage.Load(filepath.Join("testdata", "graph.json"))
	if err != nil {
		f.Fatal(err)
	}
	root, err := trust.Load(filepath.Join("..", "..", "trust", "testdata", "trust.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		reports, _, err := Parse(bytes.NewReader(b))
		if err != nil {
			return
		}
		Verify(reports, root)
		ToGraph(reports, graph)
	})
}
