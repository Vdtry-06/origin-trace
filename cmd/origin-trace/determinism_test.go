package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// importCase is one importer with two input files and the graph it starts from.
type importCase struct {
	name   string
	format string
	files  [2]string
	base   string // graph to start from; "" starts empty
	flags  []string
}

func importCases(t *testing.T) []importCase {
	dir := t.TempDir()
	// The OpenLineage example's events, split in two files and in reverse
	// line order, so a run's events arrive in another order.
	b, err := os.ReadFile(olEvents)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")), "\n")
	half := len(lines) / 2
	ol1, ol2 := filepath.Join(dir, "ol1.jsonl"), filepath.Join(dir, "ol2.jsonl")
	write(t, ol1, []byte(strings.Join(reversed(lines[:half]), "\n")+"\n"))
	write(t, ol2, []byte(strings.Join(reversed(lines[half:]), "\n")+"\n"))
	return []importCase{
		{"intoto", "intoto", [2]string{slsa, slsaTrn}, "", []string{"-trust", "../../examples/slsa-build/trust.json"}},
		{"openlineage", "openlineage", [2]string{ol1, ol2}, "", nil},
		{"influence", "influence", [2]string{inflData + "report.json", inflData + "tracin.json"}, inflData + "graph.json", nil},
	}
}

func reversed(xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[len(xs)-1-i] = x
	}
	return out
}

// importInto runs the imports into a fresh copy of c.base in dir, one file
// per command, in the given order, and returns the graph bytes.
func importInto(t *testing.T, dir string, c importCase, order ...string) []byte {
	t.Helper()
	g := filepath.Join(dir, "graph.json")
	if c.base != "" {
		b, err := os.ReadFile(c.base)
		if err != nil {
			t.Fatal(err)
		}
		write(t, g, b)
	}
	for _, f := range order {
		args := append([]string{"import", c.format, f, "-into", g}, c.flags...)
		runOK(t, 0, args...)
	}
	b, err := os.ReadFile(g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestImportTwiceIsByteIdentical: importing the same files again leaves
// graph.json unchanged, byte for byte, for every importer.
func TestImportTwiceIsByteIdentical(t *testing.T) {
	for _, c := range importCases(t) {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			once := importInto(t, dir, c, c.files[0], c.files[1])
			g := filepath.Join(dir, "graph.json")
			for _, f := range c.files {
				runOK(t, 0, append([]string{"import", c.format, f, "-into", g}, c.flags...)...)
			}
			twice, _ := os.ReadFile(g)
			if !bytes.Equal(once, twice) {
				t.Errorf("second import changed graph.json:\n%s\n---\n%s", once, twice)
			}
		})
	}
}

// TestImportOrderGivesSameGraph: importing the same files in another order
// gives the same graph once artifacts, edges and evidence are put in a
// canonical order. graph.json keeps the order in which records arrived, so
// the bytes may differ (docs/importing.md).
func TestImportOrderGivesSameGraph(t *testing.T) {
	for _, c := range importCases(t) {
		t.Run(c.name, func(t *testing.T) {
			ab := importInto(t, t.TempDir(), c, c.files[0], c.files[1])
			ba := importInto(t, t.TempDir(), c, c.files[1], c.files[0])
			// Both files in one command, too.
			dir := t.TempDir()
			one := filepath.Join(dir, "graph.json")
			if c.base != "" {
				b, _ := os.ReadFile(c.base)
				write(t, one, b)
			}
			runOK(t, 0, append([]string{"import", c.format, c.files[1], c.files[0], "-into", one}, c.flags...)...)
			both, _ := os.ReadFile(one)
			want := canonical(t, ab)
			if g, _ := lineage.Parse(ab); len(g.Edges) == 0 {
				t.Fatal("the import produced no edge; the comparison would prove nothing")
			}
			if got := canonical(t, ba); got != want {
				t.Errorf("order b, a differs from a, b:\n%s\n---\n%s", got, want)
			}
			if got := canonical(t, both); got != want {
				t.Errorf("one command (b a) differs from a, b:\n%s\n---\n%s", got, want)
			}
		})
	}
}

// canonical renders a graph with artifacts, edges, evidence, policies,
// aliases and name joins sorted.
func canonical(t *testing.T, b []byte) string {
	t.Helper()
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	key := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	sort.Slice(g.Artifacts, func(i, j int) bool { return g.Artifacts[i].ID < g.Artifacts[j].ID })
	for i := range g.Artifacts {
		a := &g.Artifacts[i]
		sort.Slice(a.Series, func(i, j int) bool { return key(a.Series[i]) < key(a.Series[j]) })
		sort.Slice(a.Names, func(i, j int) bool { return key(a.Names[i]) < key(a.Names[j]) })
	}
	for i := range g.Edges {
		evs := g.Edges[i].Evidence
		sort.Slice(evs, func(i, j int) bool { return key(evs[i]) < key(evs[j]) })
	}
	sort.Slice(g.Edges, func(i, j int) bool { return g.Edges[i].Key() < g.Edges[j].Key() })
	sort.Slice(g.Policies, func(i, j int) bool { return g.Policies[i].ID < g.Policies[j].ID })
	out, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestAuditIsReproducible: the same inputs and SOURCE_DATE_EPOCH give the
// same report, byte for byte, in every format.
func TestAuditIsReproducible(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1796083200")
	for _, f := range []string{"md", "html", "json"} {
		args := []string{"audit", "-g", olGraph, "-e", olEvent, "-trust", slsaTrust, "-base", "../../examples", "-reverify", "-o", f}
		a := runOK(t, 3, args...)
		b := runOK(t, 3, args...)
		if a != b || a == "" {
			t.Errorf("-o %s: two runs differ", f)
		}
	}
}
