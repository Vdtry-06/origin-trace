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

// TestDescriptorURIIsRecorded: content named with a uri is a version
// (without a label) of the place at that uri, with or without JoinByURI.
func TestDescriptorURIIsRecorded(t *testing.T) {
	for _, join := range []bool{false, true} {
		g, issues := ToGraphWith(mustParse(t, "uri-join.json"), nil, Options{JoinByURI: join})
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		found := map[string]bool{}
		for _, a := range g.Artifacts {
			for _, m := range a.Series {
				found[a.ID+" "+m.Ref()] = m.Version == "" && m.Basis == lineage.BasisDigest && m.Source == lineage.SourceInToto
			}
			if a.URI != "" {
				t.Errorf("content %s has a uri of its own: %s", a.ID, a.URI)
			}
		}
		if !found["sha256:222222222222 "+exportURI] || !found["gitCommit:333333333333 git+https://example.com/train@refs/heads/main"] {
			t.Errorf("join %v: memberships %v", join, found)
		}
	}
}

// TestURINeverJoinsContent: a dependency with a digest at the uri of an
// artifact never joins it, whatever that artifact is (a dataset without a
// digest, one of several at the uri, a version, content with another
// digest): the content is an artifact of its own, a version of the uri,
// and the other artifact is unchanged. Before format v1, the one dataset
// without a digest at the uri took the digest (a join by name).
func TestURINeverJoinsContent(t *testing.T) {
	stmts := mustParse(t, "uri-join.json")
	for name, g := range map[string]*lineage.Graph{
		"dataset": olGraph(),
		"two":     olGraph(lineage.Artifact{ID: "other", Kind: "dataset", URI: exportURI}),
		"version": {Version: lineage.Version, Artifacts: []lineage.Artifact{
			{ID: "s3://example-raw/photos-2026-10@3", Kind: "dataset", Series: []lineage.Membership{{Series: "s3://example-raw/photos-2026-10", Version: "3", Basis: "name", Source: "graph_v0"}}}}},
		"hashed": {Version: lineage.Version, Artifacts: []lineage.Artifact{
			{ID: "x", Kind: "dataset", URI: exportURI, Digests: lineage.DigestSet("sha256:" + strings.Repeat("9", 64))}}},
	} {
		out, issues := ToGraphWith(stmts, g, Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", name, issues)
		}
		if _, berr := lineage.Build(out); lineage.HasErrors(berr) {
			t.Fatalf("%s: %v", name, berr)
		}
		c := find(out, "sha256:222222222222")
		if c == nil || !c.InSeries(exportURI) || len(c.NameJoins()) > 0 {
			t.Errorf("%s: content %+v", name, c)
		}
		for _, a := range g.Artifacts {
			if b := find(out, a.ID); b == nil || b.Digest() != a.Digest() || len(b.NameJoins()) > 0 {
				t.Errorf("%s: %s changed: %+v", name, a.ID, b)
			}
		}
		if strings.Contains(messages(issues), "joined to") {
			t.Errorf("%s: %v", name, issues)
		}
		again, _ := ToGraphWith(stmts, out, Options{JoinByURI: true})
		if len(again.Artifacts) != len(out.Artifacts) {
			t.Errorf("%s: re-import changed the graph: %+v", name, again.Artifacts)
		}
	}
}
