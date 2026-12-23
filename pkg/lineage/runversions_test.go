package lineage

import (
	"slices"
	"strings"
	"testing"
)

func twoTableGraph() *Graph {
	return &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "s3://lake/src", Kind: KindDataset},
		{ID: "sha256:aaaaaaaaaaaa", Kind: KindDataset, Digests: map[string]string{"sha256": strings.Repeat("a", 64)},
			Series: []Membership{{Series: "s3://lake/t", Basis: BasisDigest, Source: SourceOpenLineage}}},
	}, Edges: []Edge{
		{From: "s3://lake/src", To: "sha256:aaaaaaaaaaaa", Relation: "j", Evidence: []Evidence{{Type: Execution, Ref: "r1", Verification: Unsigned}}},
	}}
}

// Any import that makes an end a version of a second dataset (here an
// artifact the import adds, as import intoto does for a file it names at
// a location) fills in, on the OpenLineage records already there, the one
// dataset the end was a version of: before the join it had one name.
func TestReassembleFillsDatasets(t *testing.T) {
	g := twoTableGraph()
	fresh := len(g.Artifacts)
	g.Artifacts = append(g.Artifacts, Artifact{ID: "sha256:aaaaaaaaaaaa", Kind: KindArtifact, Digests: map[string]string{"sha256": strings.Repeat("a", 64)},
		Series: []Membership{{Series: "file:///data/u", Basis: BasisDigest, Source: SourceInToto}}})
	if _, issues := Reassemble(g, fresh); HasErrors(issues) {
		t.Fatal(issues)
	}
	if ev := g.Edges[0].Evidence[0]; !slices.Equal(ev.ToDatasets, []string{"s3://lake/t"}) || ev.FromDatasets != nil {
		t.Fatalf("evidence %+v", ev)
	}
	// A field with a value is never changed, by a later import either.
	g.Artifacts = append(g.Artifacts, Artifact{ID: "sha256:aaaaaaaaaaaa", Kind: KindArtifact, Digests: map[string]string{"sha256": strings.Repeat("a", 64)},
		Series: []Membership{{Series: "file:///data/w", Basis: BasisDigest, Source: SourceInToto}}})
	if _, issues := Reassemble(g, len(g.Artifacts)-1); HasErrors(issues) {
		t.Fatal(issues)
	}
	if ev := g.Edges[0].Evidence[0]; !slices.Equal(ev.ToDatasets, []string{"s3://lake/t"}) {
		t.Fatalf("evidence after a third dataset %+v", ev)
	}
	if _, issues := Build(g); HasErrors(issues) {
		t.Fatal(issues)
	}
}

// Without a join, nothing is written: the graph stays as it was.
func TestReassembleWritesNoDatasetsWithoutJoin(t *testing.T) {
	g := twoTableGraph()
	before, _ := Marshal(g)
	if _, issues := Reassemble(g, len(g.Artifacts)); HasErrors(issues) {
		t.Fatal(issues)
	}
	if after, _ := Marshal(g); string(after) != string(before) {
		t.Fatalf("graph changed:\n%s\n%s", before, after)
	}
}

func TestValidateDatasets(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Graph)
		want string
	}{
		{"not a version of it", func(g *Graph) { g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/w"} },
			`to_datasets names "s3://lake/w", which sha256:aaaaaaaaaaaa is not a version of`},
		{"from side", func(g *Graph) { g.Edges[0].Evidence[0].FromDatasets = []string{"s3://lake/t"} },
			`from_datasets names "s3://lake/t", which s3://lake/src is not a version of`},
		{"integrity evidence", func(g *Graph) {
			g.Edges[0].Evidence[0] = Evidence{Type: Integrity, ToDigest: "sha256:" + strings.Repeat("a", 64), ToDatasets: []string{"s3://lake/t"}}
		}, "to_datasets set on integrity evidence; only execution evidence has it"},
		{"evidence with a source", func(g *Graph) {
			g.Edges[0].Evidence[0].Source, g.Edges[0].Evidence[0].SourceDigest = "build.intoto.jsonl", "sha256:"+strings.Repeat("c", 64)
			g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/t"}
		}, "to_datasets set on evidence that is not an OpenLineage record"},
		{"signed evidence", func(g *Graph) {
			g.Edges[0].Evidence[0].Verification = SignatureValid
			g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/t"}
		}, "to_datasets set on evidence that is not an OpenLineage record"},
		{"not sorted", func(g *Graph) { g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/u", "s3://lake/t"} },
			`to_datasets ["s3://lake/u" "s3://lake/t"] is not sorted, or names a dataset twice`},
		{"twice", func(g *Graph) { g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/t", "s3://lake/t"} },
			`to_datasets ["s3://lake/t" "s3://lake/t"] is not sorted, or names a dataset twice`},
	} {
		g := twoTableGraph()
		g.Artifacts[1].Series = append(g.Artifacts[1].Series, Membership{Series: "s3://lake/u", Basis: BasisDigest, Source: SourceOpenLineage})
		c.edit(g)
		_, issues := Build(g)
		found := false
		for _, is := range issues {
			found = found || is.Severity == "error" && strings.Contains(is.Message, c.want)
		}
		if !found {
			t.Errorf("%s: %v", c.name, issues)
		}
	}
	g := twoTableGraph()
	g.Edges[0].Evidence[0].ToDatasets = []string{"s3://lake/t"}
	if _, issues := Build(g); HasErrors(issues) {
		t.Errorf("a dataset the end is a version of: %v", issues)
	}
}
