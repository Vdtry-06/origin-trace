package openlineage

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const contentDigest = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

// attested is a graph as import intoto leaves it: one artifact named by its
// digest, no uri.
func digestOnly() *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "sha256:eeeeeeeeeeee", Kind: lineage.KindArtifact, Digest: contentDigest}}}
}

func facetDigest(d Dataset) Dataset {
	facets := map[string]json.RawMessage{}
	for k, v := range d.Facets {
		facets[k] = v
	}
	d.Facets = facets
	d.Facets[DigestFacet] = json.RawMessage(fmt.Sprintf(`{"sha256":%q}`, strings.TrimPrefix(contentDigest, "sha256:")))
	return d
}

func aliasesOf(g *lineage.Graph, id string) string {
	return strings.Join(artifact(g, id).Aliases, " ")
}

// TestDigestJoinRecordsName (1.4): a dataset joined by its digest facet to
// an artifact with another ID leaves its own ID as an alias, so a later run
// that names it without the facet reaches the same artifact.
func TestDigestJoinRecordsName(t *testing.T) {
	for _, version := range []string{"", "5"} {
		d := ds("ns", "T", version)
		name := "ns/T"
		if version != "" {
			name += "@" + version
		}
		g, _, _ := mustGraph(t, []Event{complete("r1", []Dataset{facetDigest(d)}, []Dataset{ds("ns", "out1", "")})}, digestOnly())
		if got := aliasesOf(g, "sha256:eeeeeeeeeeee"); got != name {
			t.Fatalf("version %q: aliases %q, want %q", version, got, name)
		}
		g, issues, _ := mustGraph(t, []Event{complete("r2", []Dataset{ds("ns", "T", version)}, []Dataset{ds("ns", "out2", "")})}, g)
		if artifact(g, name) != nil {
			t.Errorf("version %q: %s split from the digest artifact: %v", version, name, issues)
		}
		ix, vi := lineage.Build(g)
		if lineage.HasErrors(vi) {
			t.Fatalf("version %q: the graph does not validate: %v", version, vi)
		}
		if got := ix.Resolve(name); len(got) != 1 || got[0] != "sha256:eeeeeeeeeeee" {
			t.Errorf("version %q: Resolve(%s) = %v", version, name, got)
		}
		// The graph survives a write and a read.
		b, _ := json.Marshal(g)
		var back lineage.Graph
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if _, vi := lineage.Build(&back); lineage.HasErrors(vi) {
			t.Errorf("version %q: re-read graph does not validate: %v", version, vi)
		}
	}
}

// TestDigestJoinNeverMergesASplitGraph: when an earlier import already
// holds the name as its own artifact, the import warns and merges nothing.
func TestDigestJoinNeverMergesASplitGraph(t *testing.T) {
	g, _, _ := mustGraph(t, []Event{complete("r0", []Dataset{ds("ns", "T", "")}, []Dataset{ds("ns", "out0", "")})}, digestOnly())
	g, issues, _ := mustGraph(t, []Event{complete("r1", []Dataset{facetDigest(ds("ns", "T", ""))}, []Dataset{ds("ns", "out1", "")})}, g)
	if artifact(g, "ns/T") == nil || aliasesOf(g, "sha256:eeeeeeeeeeee") != "" {
		t.Fatalf("merged: %+v", g.Artifacts)
	}
	if countCode(issues, lineage.CodeNameSplitFromDigest) != 1 ||
		!strings.Contains(messages(issues), "the graph already holds ns/T as a separate artifact") {
		t.Errorf("issues %v", issues)
	}
}

// TestDigestJoinNameIsASeries: the name is a table with versions in the
// graph; it is not recorded as an alias (it would shadow the series).
func TestDigestJoinNameIsASeries(t *testing.T) {
	g, _, _ := mustGraph(t, []Event{complete("r0", []Dataset{ds("ns", "T", "4")}, []Dataset{ds("ns", "out0", "")})}, digestOnly())
	g, issues, _ := mustGraph(t, []Event{complete("r1", []Dataset{facetDigest(ds("ns", "T", ""))}, []Dataset{ds("ns", "out1", "")})}, g)
	if aliasesOf(g, "sha256:eeeeeeeeeeee") != "" || countCode(issues, lineage.CodeNameSplitFromDigest) != 1 {
		t.Errorf("aliases %q, issues %v", aliasesOf(g, "sha256:eeeeeeeeeeee"), issues)
	}
}
