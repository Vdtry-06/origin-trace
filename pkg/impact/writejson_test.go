package impact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestFindingWriterMatchesMarshal: findingWriter writes what
// json.MarshalIndent writes for every finding, whatever its fields and
// however the paths share their nodes, at the indent of the report and at
// another one.
func TestFindingWriterMatchesMarshal(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	texts := []string{"", "N1", "a -[r]-> b", "<&>", "quote \" and \\ back", "tab\tnew\nline", "\u2028\u2029", "é ü 日本", "bad \xff utf-8", "\x00\x1f"}
	pick := func() string { return texts[r.IntN(len(texts))] }
	var nodes []*pathNode
	var fs []*Finding
	for i := range 3000 {
		var parent *pathNode
		if len(nodes) > 0 && r.IntN(4) > 0 {
			parent = nodes[r.IntN(len(nodes))]
		}
		var last *pathNode
		if r.IntN(10) > 0 {
			last = newNode(Hop{Edge: pick(), Verdict: Status(r.IntN(int(Affected) + 1)), Note: pick()}, pick(), pick(), parent)
			nodes = append(nodes, last)
		}
		fs = append(fs, &Finding{Artifact: fmt.Sprint(pick(), i), Status: Status(r.IntN(int(Affected) + 1)), Caveat: pick(), NoMargin: r.IntN(3) == 0, last: last})
	}
	for _, indent := range []string{"        ", "  "} {
		fw := findingWriter{}
		for _, f := range fs {
			want, err := json.MarshalIndent(f, indent, "  ")
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := fw.write(&got, f, indent); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("indent %q, finding %s:\ngot  %s\nwant %s", indent, f.Artifact, got.Bytes(), want)
			}
		}
	}
	// One writer at two indents, alternating, with hops encoded at both.
	fw := findingWriter{}
	for k, f := range fs[:200] {
		indent := []string{"    ", "      "}[k%2]
		want, _ := json.MarshalIndent(f, indent, "  ")
		var got bytes.Buffer
		if err := fw.write(&got, f, indent); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatalf("mixed indents, finding %d differs", k)
		}
	}
}

// TestSortFindingsStable: sortFindings orders as a stable sort by status
// (most severe first) then artifact does, ties included.
func TestSortFindingsStable(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 200 {
		fs := make([]Finding, r.IntN(60))
		for i := range fs {
			fs[i] = Finding{Artifact: fmt.Sprint(r.IntN(8)), Status: Status(r.IntN(int(Affected) + 1)), Caveat: fmt.Sprint(i)}
		}
		want := slices.Clone(fs)
		slices.SortStableFunc(want, func(a, b Finding) int {
			if a.Status != b.Status {
				return int(b.Status) - int(a.Status)
			}
			if a.Artifact < b.Artifact {
				return -1
			}
			if a.Artifact > b.Artifact {
				return 1
			}
			return 0
		})
		sortFindings(fs)
		for i := range fs {
			if fs[i].Artifact != want[i].Artifact || fs[i].Status != want[i].Status || fs[i].Caveat != want[i].Caveat {
				t.Fatalf("position %d: got %+v, want %+v", i, fs[i], want[i])
			}
		}
	}
}
