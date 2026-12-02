package intoto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// FuzzParse: in-toto Statements, DSSE envelopes and JSON Lines bundles never
// make Parse, signature verification or the graph merge panic.
//
//	go test ./pkg/ingest/intoto -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	root, err := trust.Load(filepath.Join("..", "..", "trust", "testdata", "trust.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		stmts, err := Parse(bytes.NewReader(b))
		if err != nil {
			return
		}
		Verify(stmts, root)
		for _, st := range stmts {
			ParseProvenance(st)
		}
		g, _ := ToGraphWith(stmts, nil, Options{SubjectKind: "model", DependencyKind: "dataset"})
		if g != nil {
			ToGraph(stmts, g) // merging again must not panic either
		}
	})
}
