package reverify

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestRecordsByDigest: an evidence with a source_digest is checked against
// the records with that digest only, in file order (so the first record
// without a mismatch still wins); one without a source_digest, from graphs
// before it, against every record; a digest no record has, against none.
func TestRecordsByDigest(t *testing.T) {
	p := &parsed{stmts: []intoto.Statement{{Digest: "a"}, {Digest: "b"}, {Digest: "a"}, {Digest: "c"}}, byDigest: map[string][]int{}}
	for i := range p.stmts {
		p.byDigest[p.stmts[i].Digest] = append(p.byDigest[p.stmts[i].Digest], i)
	}
	for _, tc := range []struct {
		digest string
		want   []int
	}{{"a", []int{0, 2}}, {"b", []int{1}}, {"x", nil}, {"", []int{0, 1, 2, 3}}} {
		if got := p.records(tc.digest); !slices.Equal(got, tc.want) {
			t.Errorf("records(%q) = %v, want %v", tc.digest, got, tc.want)
		}
	}
}

// TestLoadIndexesRecords: load indexes what it parses, so that check finds a
// record by digest in a file of several.
func TestLoadIndexesRecords(t *testing.T) {
	src, err := os.ReadFile("../../examples/slsa-build/train.intoto.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// The same statements twice, then once more: every digest at three
	// positions, in file order.
	data := append(append(append([]byte{}, src...), src...), src...)
	if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	v := &verifier{root: root, files: map[string]*parsed{}}
	p := v.load("a.jsonl", kind(lineage.Execution))
	if p.err != nil || len(p.stmts) == 0 || len(p.stmts)%3 != 0 {
		t.Fatalf("parsed %d statements, err %v", len(p.stmts), p.err)
	}
	n := len(p.stmts) / 3
	for i := 0; i < n; i++ {
		if got := p.records(p.stmts[i].Digest); !slices.Equal(got, []int{i, i + n, i + 2*n}) {
			t.Errorf("statement %d: positions %v", i, got)
		}
	}
}

func mustRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}
