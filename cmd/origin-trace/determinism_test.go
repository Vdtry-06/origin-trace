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

// TestInfluenceOrderConditions: under the conditions of docs/properties.md,
// property 3 (each measurement its own ref, both ends by full digest, a
// relation where two edges join them), every order of two OpenLineage runs
// and two influence reports either is refused or writes the same bytes.
func TestInfluenceOrderConditions(t *testing.T) {
	dir := t.TempDir()
	x, y := strings.Repeat("a", 64), strings.Repeat("b", 64)
	dataset := func(name, digest string) string {
		return `{"namespace":"ns","name":"` + name + `","facets":{"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://example.com/s.json","sha256":"` + digest + `"}}}`
	}
	event := func(file, job, run string) string {
		p := filepath.Join(dir, file)
		write(t, p, []byte(`{"eventType":"COMPLETE","eventTime":"2026-01-01T00:00:00Z","producer":"https://example.com",`+
			`"schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"`+run+`"},`+
			`"job":{"namespace":"j","name":"`+job+`"},"inputs":[`+dataset("x", x)+`],"outputs":[`+dataset("y", y)+`]}`))
		return p
	}
	report := func(file, ref, score string) string {
		p := filepath.Join(dir, file)
		write(t, p, []byte(`{"version":"origin-trace/influence-report/v0","method":"loo","measured_at":"2026-01-01T00:00:00Z",`+
			`"results":[{"from":"sha256:`+x+`","to":"sha256:`+y+`","relation":"j/one","ref":"`+ref+`","score":`+score+`}]}`))
		return p
	}
	steps := [][2]string{
		{"openlineage", event("one.json", "one", "00000000-0000-0000-0000-000000000001")},
		{"openlineage", event("two.json", "two", "00000000-0000-0000-0000-000000000002")},
		{"influence", report("low.json", "low", "0.01")},
		{"influence", report("high.json", "high", "0.9")},
	}
	var want []byte
	imported := 0
	var try func(order, rest []int)
	try = func(order, rest []int) {
		if len(rest) > 0 {
			for i, r := range rest {
				next := append(append([]int{}, rest[:i]...), rest[i+1:]...)
				try(append(append([]int{}, order...), r), next)
			}
			return
		}
		g := filepath.Join(t.TempDir(), "graph.json")
		// A report before the run whose edge it measures is refused.
		seenOne := false
		for _, k := range order {
			code := 0
			if steps[k][0] == "influence" && !seenOne {
				code = 1
			}
			runOK(t, code, "import", steps[k][0], steps[k][1], "-into", g)
			if code != 0 {
				return
			}
			seenOne = seenOne || k == 0
		}
		imported++
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = b
		}
		if !bytes.Equal(b, want) {
			t.Errorf("order %v writes another graph:\n%s\n---\n%s", order, b, want)
		}
	}
	try(nil, []int{0, 1, 2, 3})
	// The first run before both reports: 4!/3 orders.
	if imported != 8 {
		t.Errorf("%d orders imported, want 8", imported)
	}
	if n := bytes.Count(want, []byte(`"score"`)); n != 2 {
		t.Errorf("%d measurements in the graph, want 2:\n%s", n, want)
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

// TestInfluenceOrderWithJoin: two methods with one ref measure the edges of
// two runs, which name the input by different digests; an attestation says
// both digests are one content, so the edges become one. Every order that
// imports writes the same bytes, with both measurements.
func TestInfluenceOrderWithJoin(t *testing.T) {
	dir := t.TempDir()
	x256, x512, y := strings.Repeat("a", 64), strings.Repeat("c", 128), strings.Repeat("b", 64)
	file := func(name, s string) string {
		p := filepath.Join(dir, name)
		write(t, p, []byte(s))
		return p
	}
	dataset := func(name, alg, digest string) string {
		return `{"namespace":"ns","name":"` + name + `","facets":{"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://example.com/s.json","` + alg + `":"` + digest + `"}}}`
	}
	event := func(name, run, alg, digest string) string {
		return file(name, `{"eventType":"COMPLETE","eventTime":"2026-01-01T00:00:00Z","producer":"https://example.com",`+
			`"schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"`+run+`"},`+
			`"job":{"namespace":"j","name":"one"},"inputs":[`+dataset("x", alg, digest)+`],"outputs":[`+dataset("y", "sha256", y)+`]}`)
	}
	report := func(name, method, from, score string) string {
		return file(name, `{"version":"origin-trace/influence-report/v0","method":"`+method+`","measured_at":"2026-01-01T00:00:00Z",`+
			`"results":[{"from":"`+from+`","to":"sha256:`+y+`","relation":"j/one","ref":"m.json","score":`+score+`}]}`)
	}
	steps := [][2]string{
		{"openlineage", event("one.json", "00000000-0000-0000-0000-000000000001", "sha256", x256)},
		{"openlineage", event("two.json", "00000000-0000-0000-0000-000000000002", "sha512", x512)},
		{"influence", report("high.json", "one", "sha256:"+x256, "0.9")},
		{"influence", report("low.json", "two", "sha512:"+x512, "0.01")},
		{"intoto", file("join.json", `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"`+x256+`","sha512":"`+x512+`"}}],`+
			`"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"https://example.com/b","externalParameters":{},`+
			`"resolvedDependencies":[{"name":"raw","digest":{"sha256":"`+strings.Repeat("d", 64)+`"}}]},"runDetails":{"builder":{"id":"https://example.com/ci"}}}}`)},
	}
	var want []byte
	for _, order := range [][]int{{0, 1, 4, 2, 3}, {0, 1, 2, 3, 4}, {0, 1, 3, 2, 4}, {1, 3, 0, 2, 4}, {4, 1, 0, 3, 2}, {0, 2, 4, 1, 3}} {
		g := filepath.Join(t.TempDir(), "graph.json")
		for _, k := range order {
			runOK(t, 0, "import", steps[k][0], steps[k][1], "-into", g)
		}
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = b
		}
		if !bytes.Equal(b, want) {
			t.Errorf("order %v writes another graph:\n%s\n---\n%s", order, b, want)
		}
	}
	if n := bytes.Count(want, []byte(`"score"`)); n != 2 {
		t.Errorf("%d measurements in the graph, want 2:\n%s", n, want)
	}
}
