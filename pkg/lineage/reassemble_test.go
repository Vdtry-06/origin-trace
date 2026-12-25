package lineage

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func content(id, c string) Artifact {
	return Artifact{ID: id, Kind: KindDataset, Digests: DigestSet(digestOf(c))}
}

func version(id, series, v string, digest string) Artifact {
	a := Artifact{ID: id, Kind: KindDataset, Series: []Membership{{Series: series, Version: v, Basis: BasisName, Source: SourceOpenLineage}}}
	if digest != "" {
		a.Digests = DigestSet(digest)
	}
	return a
}

func execEv(ref string, v Verification) Evidence {
	return Evidence{Type: Execution, Ref: ref, Verification: v}
}

func TestReassembleJoinsAndRenames(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		version("ns/t@2", "ns/t", "2", ""), // a version without content
		{ID: "src", Kind: KindDataset},     // a place
		content("sha256:aaaaaaaaaaaa", "a"),
		version("sha256:aaaaaaaaaaaa", "ns/t", "2", digestOf("a")), // version 2 is content a
		{ID: "out", Kind: KindModel},
	}, Edges: []Edge{
		{From: "src", To: "ns/t@2", Relation: "r", Evidence: []Evidence{execEv("run1", Unsigned)}},
		{From: "src", To: "sha256:aaaaaaaaaaaa", Relation: "r", Evidence: []Evidence{execEv("run2", Unsigned)}},
		{From: "ns/t@2", To: "out", Relation: "r", Evidence: []Evidence{execEv("run3", Unsigned)}},
	}}
	rename, issues := Reassemble(g, 0)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	if rename["ns/t@2"] != "sha256:aaaaaaaaaaaa" || rename["src"] != "src" {
		t.Errorf("rename %v", rename)
	}
	if len(g.Artifacts) != 3 || len(g.Edges) != 2 {
		t.Fatalf("artifacts %+v\nedges %+v", g.Artifacts, g.Edges)
	}
	e := g.Edges[0]
	if e.From != "src" || e.To != "sha256:aaaaaaaaaaaa" || len(e.Evidence) != 2 {
		t.Errorf("merged edge %+v", e)
	}
	if g.Edges[1].From != "sha256:aaaaaaaaaaaa" {
		t.Errorf("rewritten edge %+v", g.Edges[1])
	}
	if _, issues := Build(g); HasErrors(issues) {
		t.Fatal(issues)
	}
	// Idempotent.
	before, _ := json.Marshal(g)
	if _, issues := Reassemble(g, len(g.Artifacts)); HasErrors(issues) {
		t.Fatal(issues)
	}
	if after, _ := json.Marshal(g); string(before) != string(after) {
		t.Errorf("a second Reassemble changed the graph:\n%s\n%s", before, after)
	}
}

// TestReassembleKeepsChosenIDs: an ID that is not one the artifact's keys
// give (hand-written, or from format v0) is kept, and is also a key: a
// place named by it is that artifact. Two such IDs on one thing: the
// smallest, the other a name.
func TestReassembleKeepsChosenIDs(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		content("M1", "a"),
		content("sha256:aaaaaaaaaaaa", "a"),
		{ID: "M1", Kind: KindDataset, KindAssumed: true}, // a place named M1
		content("D", "b"),
		content("C", "b"),
	}}
	_, issues := Reassemble(g, 0)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	ids := map[string]Artifact{}
	for _, a := range g.Artifacts {
		ids[a.ID] = a
	}
	if len(g.Artifacts) != 2 || ids["M1"].Digest() != digestOf("a") || ids["C"].Digest() != digestOf("b") {
		t.Fatalf("%+v", g.Artifacts)
	}
	if !reflect.DeepEqual(ids["C"].Names, []Name{{Name: "D", Basis: BasisName, Source: SourceID}}) {
		t.Errorf("names %+v", ids["C"].Names)
	}
}

func TestReassembleErrors(t *testing.T) {
	for name, as := range map[string][]Artifact{
		"a version with two contents": {version("sha256:aaaaaaaaaaaa", "t", "1", digestOf("a")), version("sha256:bbbbbbbbbbbb", "t", "1", digestOf("b"))},
		"a place and a version":       {{ID: "ns/t@1", Kind: KindDataset}, version("ns/t@1", "ns/t", "1", "")},
		"two contents, one ID": {
			{ID: "sha256:aaaaaaaaaaaa", Kind: KindDataset, Digests: DigestSet("sha256:aaaaaaaaaaaa" + strings.Repeat("1", 52))},
			{ID: "sha256:aaaaaaaaaaaa", Kind: KindDataset, Digests: DigestSet("sha256:aaaaaaaaaaaa" + strings.Repeat("2", 52))},
		},
	} {
		g := &Graph{Version: Version, Artifacts: as}
		if _, issues := Reassemble(g, 0); !HasErrors(issues) {
			t.Errorf("%s: no error: %+v", name, g.Artifacts)
		}
	}
}

// TestReassembleEdges: an edge whose ends become one is dropped with a
// warning; evidence from one record on two edges that become one is kept
// once, and a valid one is not replaced by one that is not.
func TestReassembleEdges(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		version("t@1", "t", "1", digestOf("a")),
		version("t@2", "t", "2", digestOf("a")),
		{ID: "src", Kind: KindDataset},
	}, Edges: []Edge{
		{From: "t@1", To: "t@2", Relation: "r", Evidence: []Evidence{execEv("x", Unsigned)}},
		{From: "src", To: "t@1", Relation: "r", Evidence: []Evidence{execEv("y", SignatureValid)}},
		{From: "src", To: "t@2", Relation: "r", Evidence: []Evidence{execEv("y", Unverified), execEv("z", Unsigned)}},
	}}
	_, issues := Reassemble(g, 0)
	var self, kept bool
	for _, is := range issues {
		self = self || is.Code == CodeSelfEdge
		kept = kept || is.Code == CodeValidEvidenceKept
	}
	if !self || !kept || len(g.Edges) != 1 {
		t.Fatalf("issues %v\nedges %+v", issues, g.Edges)
	}
	if ev := g.Edges[0].Evidence; len(ev) != 2 || ev[0].Verification != SignatureValid || ev[1].Ref != "z" {
		t.Errorf("evidence %+v", ev)
	}
}

// TestPropertyReassembleOrderFree: fragments of a few contents, versions
// and places, in any order, give the same graph once canonical.
func TestPropertyReassembleOrderFree(t *testing.T) {
	for seed := uint64(1); seed <= 300; seed++ {
		r := rand.New(rand.NewPCG(seed, 11))
		var as []Artifact
		for i, n := 0, 1+r.IntN(7); i < n; i++ {
			c := string("ab"[r.IntN(2)])
			switch r.IntN(4) {
			case 0:
				a := content(DigestID(digestOf(c)), c)
				a.Name = "n" + string("xyz"[r.IntN(3)])
				a.Kind = []string{KindArtifact, KindModel, "code"}[r.IntN(3)]
				as = append(as, a)
			case 1:
				v := string("12"[r.IntN(2)])
				as = append(as, version("t@"+v, "t", v, ""))
			case 2:
				v := string("12"[r.IntN(2)])
				as = append(as, version(DigestID(digestOf(c)), "t", v, digestOf(c)))
			default:
				as = append(as, Artifact{ID: "t", Kind: KindDataset, KindAssumed: true, URI: "s3://b/t"})
			}
		}
		canon := func(as []Artifact) (string, bool) {
			g := &Graph{Version: Version, Artifacts: append([]Artifact(nil), as...)}
			_, issues := Reassemble(g, 0)
			if HasErrors(issues) {
				return "", false
			}
			b, err := Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			return string(b), true
		}
		want, wantOK := canon(as)
		for k := 0; k < 10; k++ {
			p := append([]Artifact(nil), as...)
			r.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
			got, ok := canon(p)
			if ok != wantOK || got != want {
				t.Fatalf("seed %d: order changes the graph:\n%s\nvs\n%s", seed, want, got)
			}
		}
	}
}

// TestReassembleIndexed: the edge index names every edge at its position,
// whether IDs changed or not, and edges that are one edge already are
// joined even when no ID changes.
func TestReassembleIndexed(t *testing.T) {
	check := func(t *testing.T, g *Graph, at map[EdgeKey]int) {
		t.Helper()
		if len(at) != len(g.Edges) {
			t.Fatalf("index %v for %d edges", at, len(g.Edges))
		}
		for i, e := range g.Edges {
			if j, ok := at[EdgeKey{e.From, e.To, e.Relation}]; !ok || j != i {
				t.Errorf("edge %d %s: index %d, %v", i, e.Key(), j, ok)
			}
		}
	}
	t.Run("no ID changes", func(t *testing.T) {
		g := &Graph{Version: Version, Artifacts: []Artifact{{ID: "a", Kind: KindDataset}, {ID: "b", Kind: KindModel}, content("sha256:cccccccccccc", "c")},
			Edges: []Edge{{From: "a", To: "b", Relation: "r"}, {From: "sha256:cccccccccccc", To: "b", Relation: "r"}}}
		before := slices.Clone(g.Edges)
		_, at, issues := ReassembleIndexed(g, 0)
		if HasErrors(issues) {
			t.Fatal(issues)
		}
		if !reflect.DeepEqual(g.Edges, before) {
			t.Errorf("edges changed: %+v", g.Edges)
		}
		check(t, g, at)
	})
	t.Run("IDs change", func(t *testing.T) {
		g := &Graph{Version: Version, Artifacts: []Artifact{
			version("ns/t@2", "ns/t", "2", ""), content("sha256:aaaaaaaaaaaa", "a"),
			version("sha256:aaaaaaaaaaaa", "ns/t", "2", digestOf("a")), {ID: "out", Kind: KindModel}},
			Edges: []Edge{{From: "ns/t@2", To: "out", Relation: "r"}, {From: "sha256:aaaaaaaaaaaa", To: "out", Relation: "r"}}}
		_, at, issues := ReassembleIndexed(g, 0)
		if HasErrors(issues) {
			t.Fatal(issues)
		}
		if len(g.Edges) != 1 {
			t.Fatalf("edges %+v", g.Edges)
		}
		check(t, g, at)
	})
	t.Run("one edge twice, no ID changes", func(t *testing.T) {
		g := &Graph{Version: Version, Artifacts: []Artifact{{ID: "a", Kind: KindDataset}, {ID: "b", Kind: KindModel}},
			Edges: []Edge{
				{From: "a", To: "b", Relation: "r", Evidence: []Evidence{execEv("run1", Unsigned)}},
				{From: "a", To: "b", Relation: "r", Evidence: []Evidence{execEv("run2", Unsigned)}}}}
		_, at, issues := ReassembleIndexed(g, 0)
		if HasErrors(issues) {
			t.Fatal(issues)
		}
		if len(g.Edges) != 1 || len(g.Edges[0].Evidence) != 2 {
			t.Fatalf("edges %+v", g.Edges)
		}
		check(t, g, at)
	})
}

// TestReassembleKeepsMethods: measurements by two methods are two records,
// also when their refs are the same and the edges they are on become one.
func TestReassembleKeepsMethods(t *testing.T) {
	measured := func(method string, score float64) Evidence {
		return Evidence{Type: Influence, Method: method, Ref: "m.json", Score: &score, Verification: SignatureValid}
	}
	g := &Graph{Version: Version, Artifacts: []Artifact{
		version("t@1", "t", "1", digestOf("a")),
		version("t@2", "t", "2", digestOf("a")),
		{ID: "M", Kind: KindModel},
	}, Edges: []Edge{
		{From: "t@1", To: "M", Relation: "r", Evidence: []Evidence{measured("one", 0.9)}},
		{From: "t@2", To: "M", Relation: "r", Evidence: []Evidence{measured("two", 0.01)}},
	}}
	if _, issues := Reassemble(g, 0); HasErrors(issues) || len(g.Edges) != 1 {
		t.Fatalf("issues %v\nedges %+v", issues, g.Edges)
	}
	if ev := g.Edges[0].Evidence; len(ev) != 2 {
		t.Errorf("evidence %+v, want both methods", ev)
	}
}

// TestReassembleKeepsStrongerCopy: of two copies of a measurement on edges
// that become one, that with an invalid signature goes, in either order.
func TestReassembleKeepsStrongerCopy(t *testing.T) {
	for _, vs := range [][2]Verification{{Unsigned, InvalidSignature}, {InvalidSignature, Unsigned}} {
		g := &Graph{Version: Version, Artifacts: []Artifact{
			version("t@1", "t", "1", digestOf("a")),
			version("t@2", "t", "2", digestOf("a")),
			{ID: "M", Kind: KindModel},
		}}
		for i, v := range vs {
			score := 0.5
			g.Edges = append(g.Edges, Edge{From: g.Artifacts[i].ID, To: "M", Relation: "r",
				Evidence: []Evidence{{Type: Influence, Method: "m", Ref: "r", Score: &score, Verification: v}}})
		}
		if _, issues := Reassemble(g, 0); HasErrors(issues) || len(g.Edges) != 1 {
			t.Fatalf("issues %v\nedges %+v", issues, g.Edges)
		}
		if ev := g.Edges[0].Evidence; len(ev) != 1 || ev[0].Verification != Unsigned {
			t.Errorf("%v: %+v", vs, ev)
		}
	}
}
