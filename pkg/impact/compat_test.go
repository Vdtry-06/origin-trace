package impact

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var update = flag.Bool("update", false, "rewrite golden files")

// compatGraphs lists the graphs of testdata/compat/MANIFEST: the example (and
// case study) graphs of every release tag, one per distinct blob.
func compatGraphs(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("testdata/compat/MANIFEST")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tag, path, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("bad MANIFEST line %q", line)
		}
		path, _, _ = strings.Cut(path, "\t")
		out = append(out, tag+"/"+path)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// compatEvents are the events checked on a graph: a rights withdrawal on
// every policy source and every artifact without inputs, and a key
// revocation for every signer.
func compatEvents(ix *lineage.Index) []lineage.Event {
	seen := map[lineage.Event]bool{}
	var evs []lineage.Event
	add := func(e lineage.Event) {
		if !seen[e] {
			seen[e] = true
			evs = append(evs, e)
		}
	}
	for _, p := range ix.Graph.Policies {
		add(lineage.Event{Type: lineage.DatasetRightRevoked, Target: p.Source})
	}
	for _, id := range ix.Order() {
		if len(ix.In(id)) == 0 && len(ix.Out(id)) > 0 {
			add(lineage.Event{Type: lineage.DatasetRightRevoked, Target: id})
		}
	}
	var signers []string
	for _, e := range ix.Graph.Edges {
		for _, ev := range e.Evidence {
			if ev.Signer != "" {
				signers = append(signers, ev.Signer)
			}
		}
	}
	sort.Strings(signers)
	for _, s := range signers {
		add(lineage.Event{Type: lineage.KeyRevoked, Target: s})
	}
	return evs
}

// statusLines renders every finding of every event as
// "<event> | <policy> | <artifact> | <status>", sorted.
func statusLines(t *testing.T, ix *lineage.Index) []string {
	t.Helper()
	var out []string
	for _, ev := range compatEvents(ix) {
		rep, err := Analyze(ix, ev, Options{})
		if err != nil {
			t.Fatalf("%s:%s: %v", ev.Type, ev.Target, err)
		}
		for _, r := range rep.Results {
			for _, f := range r.Findings {
				out = append(out, fmt.Sprintf("%s:%s | %s | %s | %s", ev.Type, ev.Target, r.Policy.ID, f.Artifact, f.Status))
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestCompatHistoricalGraphs: the graph of every earlier release's examples
// still validates, and impact gives the same status for every artifact as
// recorded in testdata/compat/golden.json (from this release; the PR that
// added it lists where releases differed, and why).
func TestCompatHistoricalGraphs(t *testing.T) {
	golden := map[string][]string{}
	for _, name := range compatGraphs(t) {
		g, err := lineage.Load(filepath.Join("testdata/compat", filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Errorf("%s no longer validates: %v", name, issues)
			continue
		}
		golden[name] = statusLines(t, ix)
	}
	const path = "testdata/compat/golden.json"
	if *update {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(golden); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]string
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(golden) {
		t.Errorf("golden has %d graphs, MANIFEST %d", len(want), len(golden))
	}
	for name, got := range golden {
		if strings.Join(got, "\n") != strings.Join(want[name], "\n") {
			t.Errorf("%s: impact differs from golden\ngot:\n%s\nwant:\n%s", name, strings.Join(got, "\n"), strings.Join(want[name], "\n"))
		}
	}
}
