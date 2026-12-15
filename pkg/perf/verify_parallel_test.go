package perf

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Verify checks evidence in parallel; its report must not depend on how
// many run at once. Some evidence is changed so the results differ.
func TestVerifyParallelSameReport(t *testing.T) {
	dir := t.TempDir()
	if _, err := Generate(dir, Shape{Nodes: 2000, Density: 1.5, Seed: 3, Evidence: true}); err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Load(filepath.Join(dir, GraphFile))
	if err != nil {
		t.Fatal(err)
	}
	root, err := trust.Load(filepath.Join(dir, TrustFile))
	if err != nil {
		t.Fatal(err)
	}
	for i := range g.Edges {
		for j := range g.Edges[i].Evidence {
			ev := &g.Edges[i].Evidence[j]
			switch (i*7 + j) % 11 {
			case 1:
				ev.Builder = "https://example.com/other"
			case 2:
				ev.Verification = lineage.Unverified
			case 3:
				ev.SourceDigest = "sha256:" + string(bytes.Repeat([]byte("0"), 64))
			case 4:
				ev.Source = "missing.jsonl"
			case 5:
				ev.Signer = "someone-else"
			}
		}
	}
	report := func(procs int) []byte {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
		rep, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: root})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Counts) < 4 {
			t.Fatalf("counts %+v: want several results", rep.Counts)
		}
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := report(1)
	for _, n := range []int{2, 8} {
		if !bytes.Equal(report(n), one) {
			t.Fatalf("report with GOMAXPROCS %d differs from GOMAXPROCS 1", n)
		}
	}
}
