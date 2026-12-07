package lineage

import (
	"bytes"
	"encoding/json"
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
			{ID: "m", Kind: KindDataset, URI: "u", Series: "s", Version: "1", Aliases: []string{"s@9", "s@2"},
				NameJoins: []NameJoin{{Source: "openlineage", Dataset: "y", URI: "u"}, {Source: "in-toto", Dataset: "x", URI: "u"}}},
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
		"aliases":   {"s@2", "s@9"},
	}
	got := map[string][]string{"artifacts": ids, "edges": edges, "evidence": evs, "policies": pols, "aliases": g.Artifacts[2].Aliases}
	for k, w := range want {
		if !slices.Equal(got[k], w) {
			t.Errorf("%s: %v, want %v", k, got[k], w)
		}
	}
	if j := g.Artifacts[2].NameJoins; j[0].Source != "in-toto" || j[1].Source != "openlineage" {
		t.Errorf("name_joins: %+v", j)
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
		shuffle(r, g.Artifacts[0].Aliases)
		shuffle(r, g.Artifacts[0].NameJoins)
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
