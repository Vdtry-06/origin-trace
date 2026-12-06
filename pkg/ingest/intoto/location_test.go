package intoto

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// olDataset is a graph as import openlineage leaves it for s3://b/k: an
// artifact without a digest, no name, with the uri.
func olDataset() *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://b/k", Kind: lineage.KindDataset, KindAssumed: true, URI: "s3://b/k"}}}
}

// TestDependencyRecordedByURI (1.2): an entry with a file or object uri
// and no digest gets an artifact and an edge by name.
func TestDependencyRecordedByURI(t *testing.T) {
	g, issues := ToGraphWith(trainStatement(t, `{"name":"labels","uri":"S3://b/k"}`), nil, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	var a *lineage.Artifact
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == "s3://b/k" {
			a = &g.Artifacts[i]
		}
	}
	if a == nil || a.Digest != "" || a.URI != "s3://b/k" || a.Name != "labels" || len(a.NameJoins) != 0 {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
	if !strings.Contains(messages(issues), `resolvedDependencies[0] "labels" has no digest; recorded as s3://b/k, by uri only`) {
		t.Errorf("issues %v", issues)
	}
	ix, vi := lineage.Build(g)
	if lineage.HasErrors(vi) {
		t.Fatal(vi)
	}
	for _, e := range g.Edges {
		if e.From == "s3://b/k" && !ix.InputByName(e) {
			t.Errorf("edge %s is not by name", e.Key())
		}
		if e.From != "s3://b/k" && ix.InputByName(e) {
			t.Errorf("edge %s, from a digest, is by name", e.Key())
		}
	}
}

// TestDependencyJoinsOpenLineageByURI: either import order gives one
// artifact with the same name join.
func TestDependencyJoinsOpenLineageByURI(t *testing.T) {
	g, issues := ToGraphWith(trainStatement(t, `{"uri":"s3://b/k"}`), olDataset(), Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	a := g.Artifacts[0]
	if len(g.Artifacts) != 3 || a.ID != "s3://b/k" || a.Digest != "" {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
	want := lineage.NameJoin{Source: "openlineage", Dataset: "s3://b/k", URI: "s3://b/k"}
	if len(a.NameJoins) != 1 || a.NameJoins[0] != want {
		t.Errorf("name joins %+v", a.NameJoins)
	}
	if !strings.Contains(messages(issues), "has no digest; joined to s3://b/k by uri s3://b/k only (a name, not a digest)") {
		t.Errorf("issues %v", issues)
	}
	// Importing again changes nothing.
	again, _ := ToGraphWith(trainStatement(t, `{"uri":"s3://b/k"}`), g, Options{JoinByURI: true})
	x, _ := json.Marshal(g)
	y, _ := json.Marshal(again)
	if string(x) != string(y) {
		t.Errorf("re-import changed the graph:\n%s\n%s", x, y)
	}
}

func TestDependencyByURIRefusals(t *testing.T) {
	two := olDataset()
	two.Artifacts = append(two.Artifacts, lineage.Artifact{ID: "other", Kind: lineage.KindDataset, URI: "s3://b/k"})
	digest := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://b/k", Kind: lineage.KindDataset, Digest: "sha256:" + strings.Repeat("c", 64), URI: "s3://b/x"}}}
	for name, c := range map[string]struct {
		g    *lineage.Graph
		opt  Options
		want string
	}{
		"several candidates": {two, Options{JoinByURI: true}, "uri s3://b/k matches 2 artifacts (s3://b/k, other); not joined by name"},
		"ID taken":           {digest, Options{JoinByURI: true}, "ID s3://b/k is already an artifact that is not this location"},
		"join off":           {nil, Options{}, `resolvedDependencies[0] "s3://b/k" skipped: no digest with an accepted algorithm`},
	} {
		g, issues := ToGraphWith(trainStatement(t, `{"uri":"s3://b/k"}`), c.g, c.opt)
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", name, issues)
		}
		for _, e := range g.Edges {
			if e.From != "sha256:bbbbbbbbbbbb" {
				t.Errorf("%s: edge %s added", name, e.Key())
			}
		}
		if !strings.Contains(messages(issues), c.want) {
			t.Errorf("%s: issues %v", name, issues)
		}
	}
}
