package intoto

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const exportURI = "s3://example-raw/photos-2026-10"

// olGraph is a graph with an OpenLineage dataset at exportURI: no digest.
func olGraph(extra ...lineage.Artifact) *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: append([]lineage.Artifact{{ID: "s3://example-raw/photos-2026-10", Kind: "dataset", URI: exportURI}}, extra...)}
}

func messages(issues []lineage.Issue) string {
	var s []string
	for _, i := range issues {
		s = append(s, i.String())
	}
	return strings.Join(s, "\n")
}

func TestDescriptorURIIsRecorded(t *testing.T) {
	g, issues := ToGraph(mustParse(t, "uri-join.json"), nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	found := map[string]string{}
	for _, a := range g.Artifacts {
		found[a.ID] = a.URI
	}
	if found["sha256:222222222222"] != exportURI || found["gitCommit:333333333333"] != "git+https://example.com/train@refs/heads/main" {
		t.Errorf("uris %v", found)
	}
}

func TestJoinByURIAdoptsTheDataset(t *testing.T) {
	stmts := mustParse(t, "uri-join.json")
	g, issues := ToGraphWith(stmts, olGraph(), Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	var a *lineage.Artifact
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == "s3://example-raw/photos-2026-10" {
			a = &g.Artifacts[i]
		}
	}
	// The dataset keeps its ID, takes the digest, and records the join.
	if a == nil || a.Digest() != "sha256:"+strings.Repeat("2", 64) ||
		len(a.NameJoins()) != 1 || a.NameJoins()[0] != (lineage.NameJoin{Source: "openlineage", Dataset: a.ID, URI: exportURI}) {
		t.Fatalf("artifact %+v", a)
	}
	for _, x := range g.Artifacts {
		if x.ID == "sha256:222222222222" {
			t.Error("a second artifact was created for the joined dataset")
		}
	}
	if !strings.Contains(messages(issues), "joined to s3://example-raw/photos-2026-10 by uri") {
		t.Errorf("no notice of the join: %v", issues)
	}
	if _, berr := lineage.Build(g); lineage.HasErrors(berr) {
		t.Fatal(berr)
	}

	// Idempotent: the digest now matches, so nothing changes.
	again, _ := ToGraphWith(stmts, g, Options{JoinByURI: true})
	if len(again.Artifacts) != len(g.Artifacts) || len(again.Artifacts[0].NameJoins()) != 1 {
		t.Fatalf("re-import changed the graph: %+v", again.Artifacts)
	}
}

func TestJoinByURIRefusals(t *testing.T) {
	stmts := mustParse(t, "uri-join.json")
	created := func(g *lineage.Graph) bool {
		for _, a := range g.Artifacts {
			if a.ID == "sha256:222222222222" {
				return true
			}
		}
		return false
	}

	// Off: a separate artifact, with its uri.
	if g, _ := ToGraphWith(stmts, olGraph(), Options{}); !created(g) {
		t.Error("joined although JoinByURI is off")
	}
	// Two candidates: no join, a warning.
	two := olGraph(lineage.Artifact{ID: "other", Kind: "dataset", URI: exportURI})
	g, issues := ToGraphWith(stmts, two, Options{JoinByURI: true})
	if !created(g) || !strings.Contains(messages(issues), "matches 2 artifacts") {
		t.Errorf("ambiguous: %v", issues)
	}
	// A versioned dataset is never joined by name.
	ver := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://example-raw/photos-2026-10@3", Kind: "dataset", URI: exportURI, Series: []lineage.Membership{{Series: "s3://example-raw/photos-2026-10", Version: "3", Basis: "name", Source: "graph_v0"}}}}}
	if g, _ := ToGraphWith(stmts, ver, Options{JoinByURI: true}); !created(g) {
		t.Error("joined a versioned dataset")
	}
	// An artifact that already has a digest is not taken over.
	hashed := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "x", Kind: "dataset", URI: exportURI, Digests: lineage.DigestSet("sha256:" + strings.Repeat("9", 64))}}}
	if g, _ := ToGraphWith(stmts, hashed, Options{JoinByURI: true}); !created(g) {
		t.Error("took over an artifact with another digest")
	}
}
