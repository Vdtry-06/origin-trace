package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func canonicalFixture() *Graph {
	score := 0.2
	return &Graph{
		Version: Version,
		Artifacts: []Artifact{
			{ID: "m", Kind: KindDataset, URI: "u", Series: []Membership{{Series: "s", Version: "1", Basis: "name", Source: "graph_v0"}, {Series: "s", Version: "9", Basis: "digest", Source: "graph_v0"}, {Series: "s", Version: "2", Basis: "digest", Source: "graph_v0"}}, Names: []Name{{Name: "y", Basis: "uri", Source: "openlineage", URI: "u"}, {Name: "x", Basis: "uri", Source: "intoto", URI: "u"}}},
			{ID: "b", Kind: KindDataset},
			{ID: "a", Kind: KindDataset},
		},
		Edges: []Edge{
			{From: "b", To: "m", Relation: "trained_on", Evidence: []Evidence{
				{Type: Influence, Ref: "r2", Score: &score, Method: "m2"},
				{Type: Execution, Ref: "r1"},
				{Type: Influence, Ref: "r2", Score: &score, Method: "m1"},
				{Type: Declared, Ref: "same"},
				{Type: Declared, Ref: "same", ClaimedAt: "2026-01-01T00:00:00Z"},
			}},
			{From: "a", To: "m", Relation: "trained_on"},
			{From: "a", To: "b", Relation: "z"},
			{From: "a", To: "b", Relation: "derived"},
		},
		Policies: []Policy{{ID: "p2", Source: "a", Trigger: TriggerUse}, {ID: "p1", Source: "b", Trigger: TriggerUse}},
	}
}

func TestCanonicalizeOrder(t *testing.T) {
	g := canonicalFixture()
	Canonicalize(g)
	var ids, edges, evs, pols []string
	for _, a := range g.Artifacts {
		ids = append(ids, a.ID)
	}
	for _, e := range g.Edges {
		edges = append(edges, e.Key())
	}
	for _, ev := range g.Edges[3].Evidence {
		evs = append(evs, string(ev.Type)+"/"+ev.Ref+"/"+ev.Method+"/"+ev.ClaimedAt)
	}
	for _, p := range g.Policies {
		pols = append(pols, p.ID)
	}
	want := map[string][]string{
		"artifacts": {"a", "b", "m"},
		"edges":     {"a -[derived]-> b", "a -[trained_on]-> m", "a -[z]-> b", "b -[trained_on]-> m"},
		"evidence":  {"declared/same//2026-01-01T00:00:00Z", "declared/same//", "execution/r1//", "influence/r2/m1/", "influence/r2/m2/"},
		"policies":  {"p1", "p2"},
		"series":    {"s@1", "s@2", "s@9"},
	}
	got := map[string][]string{"artifacts": ids, "edges": edges, "evidence": evs, "policies": pols, "series": refs(g.Artifacts[2].Series)}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s: %v, want %v", k, got[k], w)
		}
	}
	if n := g.Artifacts[2].Names; n[0].Name != "x" || n[1].Name != "y" {
		t.Errorf("names: %+v", n)
	}
}

// TestCanonicalizeAnyOrder: however the lists are shuffled, the written
// bytes are the same, and nothing is lost.
func TestCanonicalizeAnyOrder(t *testing.T) {
	want, err := Marshal(canonicalFixture())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(want, []byte("}\n")) || bytes.HasSuffix(want, []byte("\n\n")) {
		t.Errorf("want one final newline: %q", want[len(want)-3:])
	}
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 50; i++ {
		g := canonicalFixture()
		shuffle(r, g.Artifacts)
		shuffle(r, g.Edges)
		shuffle(r, g.Policies)
		for k := range g.Edges {
			shuffle(r, g.Edges[k].Evidence)
		}
		shuffle(r, g.Artifacts[0].Series)
		shuffle(r, g.Artifacts[0].Names)
		got, err := Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("shuffle %d gives other bytes:\n%s\nwant\n%s", i, got, want)
		}
	}
	// Marshal of a canonical graph is the graph itself, and it validates.
	var back Graph
	if err := json.Unmarshal(want, &back); err != nil {
		t.Fatal(err)
	}
	again, _ := Marshal(&back)
	if !bytes.Equal(again, want) {
		t.Error("Marshal is not idempotent")
	}
	if _, issues := Build(&back); HasErrors(issues) {
		t.Errorf("canonical graph does not validate: %v", issues)
	}
	if n := strings.Count(string(want), `"type"`); n != 5 {
		t.Errorf("%d evidence records written, want 5", n)
	}
}

func shuffle[T any](r *rand.Rand, s []T) {
	r.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
}

// countJSONCompares replaces compareJSON with a counting copy for the test.
func countJSONCompares(t *testing.T) *int {
	t.Helper()
	orig := compareJSON
	n := new(int)
	compareJSON = func(x, y any) int { *n++; return orig(x, y) }
	t.Cleanup(func() { compareJSON = orig })
	return n
}

// TestCanonicalizeEncodesOnlyTies: the JSON tie-break runs only for equal
// edge or evidence keys. A large shuffled graph without them is sorted
// without encoding anything (it once encoded both sides of every
// comparison, which made import three times slower at 100K nodes).
func TestCanonicalizeEncodesOnlyTies(t *testing.T) {
	n := countJSONCompares(t)
	r := rand.New(rand.NewPCG(3, 4))
	g := &Graph{Version: Version}
	for i := range 2000 {
		id := fmt.Sprintf("n%05d", i)
		g.Artifacts = append(g.Artifacts, Artifact{ID: id})
		g.Policies = append(g.Policies, Policy{ID: "p" + id, Source: id, Trigger: TriggerUse})
		if i > 0 {
			from := fmt.Sprintf("n%05d", r.IntN(i))
			g.Edges = append(g.Edges, Edge{From: from, To: id, Relation: "derived", Evidence: []Evidence{
				{Type: Execution, Ref: "r" + id}, {Type: Declared, Ref: "r" + id}, {Type: Integrity, Ref: "r" + id},
			}})
		}
	}
	shuffle(r, g.Artifacts)
	shuffle(r, g.Edges)
	shuffle(r, g.Policies)
	for k := range g.Edges {
		shuffle(r, g.Edges[k].Evidence)
	}
	Canonicalize(g)
	if *n != 0 {
		t.Errorf("%d JSON comparisons on a graph without equal keys, want 0", *n)
	}
	if !slices.IsSortedFunc(g.Artifacts, func(x, y Artifact) int { return strings.Compare(x.ID, y.ID) }) {
		t.Error("artifacts not sorted")
	}

	// The fixture's two declared/same records tie, and only they.
	*n = 0
	Canonicalize(canonicalFixture())
	if *n == 0 {
		t.Error("equal evidence keys were not ordered by their JSON encoding")
	}
}

// TestMarshalRefusesDuplicateIDs: two artifacts or two policies with one ID
// would be written in the order they were built in.
func TestMarshalRefusesDuplicateIDs(t *testing.T) {
	g := canonicalFixture()
	g.Artifacts = append(g.Artifacts, Artifact{ID: "b", Kind: "model"})
	if _, err := Marshal(g); err == nil || !strings.Contains(err.Error(), `two artifacts with id "b"`) {
		t.Errorf("duplicate artifact: %v", err)
	}
	g = canonicalFixture()
	g.Policies = append(g.Policies, Policy{ID: "p1", Source: "a", Trigger: TriggerUse})
	if _, err := Marshal(g); err == nil || !strings.Contains(err.Error(), `two policies with id "p1"`) {
		t.Errorf("duplicate policy: %v", err)
	}
}

// TestCanonicalizeSkipsSortedLists: a graph already in canonical order, as
// every graph read from a file written by this release is, is checked but
// not sorted again.
func TestCanonicalizeSkipsSortedLists(t *testing.T) {
	orig := sorted
	n := 0
	sorted = func() { n++ }
	t.Cleanup(func() { sorted = orig })

	g := canonicalFixture()
	Canonicalize(g)
	if n == 0 {
		t.Fatal("a shuffled fixture was not sorted")
	}
	n = 0
	Canonicalize(g)
	if n != 0 {
		t.Errorf("%d sorts of a graph already in canonical order, want 0", n)
	}
	b, err := Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	var back Graph
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	n = 0
	if _, err := Marshal(&back); err != nil || n != 0 {
		t.Errorf("rewriting a written graph: %d sorts (%v), want 0", n, err)
	}
}

// refs returns the series@version of each membership, in order.
func refs(ms []Membership) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Ref())
	}
	return out
}
