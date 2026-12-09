package openlineage

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var sameDigest = strings.Repeat("ab", 32)

// withDigest adds an originTrace_digest facet to d.
func withDigest(d Dataset, hex string) Dataset {
	f := map[string]json.RawMessage{}
	for k, v := range d.Facets {
		f[k] = v
	}
	f[DigestFacet] = json.RawMessage(`{"_producer":"x","_schemaURL":"x","sha256":"` + hex + `"}`)
	d.Facets = f
	return d
}

// The reported case: versions 1 and 2 of iceberg://lake/t have the same
// digest; job1 reads t@1 -> modelA, job2 reads t@2 -> modelB.
func sameContentEvents() []Event {
	return []Event{
		complete("r1", []Dataset{withDigest(ds("iceberg://lake", "t", "1"), sameDigest)}, []Dataset{ds("s3://models", "modelA", "")}),
		complete("r2", []Dataset{withDigest(ds("iceberg://lake", "t", "2"), sameDigest)}, []Dataset{ds("s3://models", "modelB", "")}),
	}
}

// contentID is the ID of the content sameDigest.
var contentID = "sha256:" + sameDigest[:12]

// TestSameContentVersionsAreOneArtifact: versions with the same content
// are one artifact, the content, which is every one of them.
func TestSameContentVersionsAreOneArtifact(t *testing.T) {
	g, issues, _ := mustGraph(t, sameContentEvents(), nil)
	a := artifact(g, contentID)
	if a == nil || !slices.Equal(refs(a), []string{"iceberg://lake/t@1", "iceberg://lake/t@2"}) {
		t.Fatalf("artifact %+v", a)
	}
	if artifact(g, "iceberg://lake/t@1") != nil || artifact(g, "iceberg://lake/t@2") != nil {
		t.Error("same content, but an artifact per version was created")
	}
	if edge(g, contentID, "s3://models/modelA") == nil || edge(g, contentID, "s3://models/modelB") == nil {
		t.Fatalf("edges %+v", g.Edges)
	}
	if strings.Contains(messages(issues), "kept") {
		t.Errorf("warned: %v", issues)
	}
	ix, berr := lineage.Build(g)
	if lineage.HasErrors(berr) {
		t.Fatal(berr)
	}
	for _, v := range []string{"iceberg://lake/t@1", "iceberg://lake/t@2"} {
		if got := strings.Join(ix.Resolve(v), " "); got != contentID {
			t.Errorf("Resolve(%s) = %q", v, got)
		}
	}

	// Idempotent.
	again, _, _ := mustGraph(t, sameContentEvents(), g)
	x, _ := json.Marshal(g)
	y, _ := json.Marshal(again)
	if string(x) != string(y) {
		t.Errorf("re-import changed the graph:\n%s\n%s", x, y)
	}

	// t@2 named later without its digest still means the same artifact.
	later, _, _ := mustGraph(t, []Event{complete("r3", []Dataset{ds("iceberg://lake", "t", "2")}, []Dataset{ds("s3://models", "modelC", "")})}, g)
	if artifact(later, "iceberg://lake/t@2") != nil || edge(later, contentID, "s3://models/modelC") == nil {
		t.Fatalf("t@2 without digest: %+v %+v", later.Artifacts, later.Edges)
	}
}

// TestSameContentOtherSeries: the same content as a version of two tables
// is one artifact, a version of both; nothing to warn about.
func TestSameContentOtherSeries(t *testing.T) {
	events := []Event{
		complete("r1", []Dataset{withDigest(ds("iceberg://lake", "t", "1"), sameDigest)}, []Dataset{ds("s3://models", "modelA", "")}),
		complete("r2", []Dataset{withDigest(ds("iceberg://lake", "u", "9"), sameDigest)}, []Dataset{ds("s3://models", "modelB", "")}),
	}
	g, issues, _ := mustGraph(t, events, nil)
	if a := artifact(g, contentID); a == nil || !slices.Equal(refs(a), []string{"iceberg://lake/t@1", "iceberg://lake/u@9"}) {
		t.Fatalf("artifact %+v", a)
	}
	if strings.Contains(messages(issues), "kept") {
		t.Errorf("issues %v", issues)
	}
}

// TestVersionWithTwoContents: a version given two contents is an error,
// in either order.
func TestVersionWithTwoContents(t *testing.T) {
	r1 := complete("r1", []Dataset{withDigest(ds("iceberg://lake", "t", "1"), sameDigest)}, []Dataset{ds("s3://models", "modelA", "")})
	r2 := complete("r2", []Dataset{withDigest(ds("iceberg://lake", "t", "2"), strings.Repeat("cd", 32))}, []Dataset{ds("s3://models", "modelB", "")})
	r3 := complete("r3", []Dataset{withDigest(ds("iceberg://lake", "t", "2"), sameDigest)}, []Dataset{ds("s3://models", "modelC", "")})
	for _, order := range [][]Event{{r1, r2, r3}, {r2, r1, r3}, {r1, r3, r2}, {r3, r1, r2}} {
		g, _, _ := mustGraph(t, order[:2], nil)
		_, issues, _ := ToGraph(order[2:], g)
		if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), "two sha256 digests") {
			t.Errorf("issues %v", issues)
		}
	}
}
