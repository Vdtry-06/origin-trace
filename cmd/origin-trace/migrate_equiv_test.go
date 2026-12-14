package main

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestMigrateEquivalentToImportAgain is the acceptance criterion set for
// format v1 ("migrate ≡ import again"): for each scenario in
// testdata/migrate-v0.21.1, graph.json is what v0.21.1 wrote from the
// records in first/ (made once, by v0.21.1 built from its tag in a
// worktree). Migrating that graph and importing the records in second/
// must reach the same things, for an event on any name or ID either graph
// knows, as importing first/ and second/ into a new graph.
//
// Scenarios: a dataset in the file namespace; a namespace with a trailing
// slash; a name with a leading slash; a host in upper case; one version in
// two artifacts; content with a uri.
//
// Two graphs give their artifacts different IDs, so a reached artifact of
// one matches one of the other when they share a key: an ID, a name, a
// version (series@version) or a full digest.
func TestMigrateEquivalentToImportAgain(t *testing.T) {
	graphs, err := filepath.Glob("testdata/migrate-v0.21.1/*/graph.json")
	if err != nil || len(graphs) != 6 {
		t.Fatalf("scenarios %v %v", graphs, err)
	}
	for _, g := range graphs {
		dir := filepath.Dir(g)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			tmp := t.TempDir()
			old, err := os.ReadFile(filepath.Join(dir, "graph.json"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(old), `"version": "origin-trace/v0"`) {
				t.Fatalf("%s/graph.json is not format v0", dir)
			}
			v0, migrated, fresh := filepath.Join(tmp, "v0.json"), filepath.Join(tmp, "migrated.json"), filepath.Join(tmp, "fresh.json")
			write(t, v0, old)
			runOK(t, 0, "migrate", v0, "-o", migrated)
			importDir(t, filepath.Join(dir, "second"), migrated)
			importDir(t, filepath.Join(dir, "first"), fresh)
			importDir(t, filepath.Join(dir, "second"), fresh)

			a, b := index(t, migrated), index(t, fresh)
			targets := map[string]bool{}
			for _, ix := range []*lineage.Index{a, b} {
				for _, art := range ix.Graph.Artifacts {
					for _, k := range keysOf(art) {
						targets[k] = true
					}
					for _, m := range art.Series {
						targets[m.Series] = true
					}
				}
			}
			names := make([]string, 0, len(targets))
			for k := range targets {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, target := range names {
				ra, rb := reached(t, a, target), reached(t, b, target)
				if ra == nil && rb == nil {
					continue
				}
				if ra == nil || rb == nil {
					t.Errorf("-e %s: migrated knows it %v, imported again %v", target, ra != nil, rb != nil)
					continue
				}
				if miss := unmatched(a, ra, b, rb); miss != "" {
					t.Errorf("-e %s: reached after migrate only: %s", target, miss)
				}
				if miss := unmatched(b, rb, a, ra); miss != "" {
					t.Errorf("-e %s: reached after import again only: %s", target, miss)
				}
			}
		})
	}
}

// importDir imports the records of dir into graph: in-toto first, then
// OpenLineage events.
func importDir(t *testing.T, dir, graph string) {
	t.Helper()
	att, _ := filepath.Glob(filepath.Join(dir, "*.intoto.jsonl"))
	for _, f := range att {
		runOK(t, 0, "import", "intoto", f, "-into", graph, "-subject-kind", "artifact")
	}
	if ev := filepath.Join(dir, "events.jsonl"); fileExists(ev) {
		runOK(t, 0, "import", "openlineage", ev, "-into", graph)
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func index(t *testing.T, path string) *lineage.Index {
	t.Helper()
	g, err := lineage.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("%s: %v", path, issues)
	}
	return ix
}

// reached returns the artifacts an event on target reaches (affected or
// needs review), or nil when target names nothing.
func reached(t *testing.T, ix *lineage.Index, target string) []string {
	t.Helper()
	if len(ix.Resolve(target)) == 0 {
		return nil
	}
	r, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}, impact.Options{})
	if err != nil {
		t.Fatalf("impact -e %s: %v", target, err)
	}
	out := []string{}
	for _, pr := range r.Results {
		for _, f := range pr.Findings {
			if f.Status != impact.Cleared && !slices.Contains(out, f.Artifact) {
				out = append(out, f.Artifact)
			}
		}
	}
	return out
}

// keysOf is every way the artifact can be named: its ID, its names, the
// versions it is and its full digests.
func keysOf(a lineage.Artifact) []string {
	keys := []string{a.ID}
	for _, n := range a.Names {
		keys = append(keys, n.Name)
	}
	for _, m := range a.Series {
		if m.Version != "" {
			keys = append(keys, m.Ref())
		}
	}
	for alg, hex := range a.Digests {
		keys = append(keys, alg+":"+hex)
	}
	return keys
}

// unmatched lists the artifacts of ra (in graph x) that share no key with
// any artifact of rb (in graph y).
func unmatched(x *lineage.Index, ra []string, y *lineage.Index, rb []string) string {
	var miss []string
	for _, id := range ra {
		ax, _ := x.Artifact(id)
		found := false
		for _, other := range rb {
			ay, _ := y.Artifact(other)
			kx := keysOf(ax)
			if slices.ContainsFunc(keysOf(ay), func(k string) bool { return slices.Contains(kx, k) }) {
				found = true
				break
			}
		}
		if !found {
			miss = append(miss, id)
		}
	}
	return strings.Join(miss, " ")
}
