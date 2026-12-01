package openlineage

import (
	"encoding/json"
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

func TestSameContentVersionsBecomeAliases(t *testing.T) {
	g, issues, _ := mustGraph(t, sameContentEvents(), nil)
	a := artifact(g, "iceberg://lake/t@1")
	if a == nil || a.Version != "1" || a.Series != "iceberg://lake/t" || strings.Join(a.Aliases, " ") != "iceberg://lake/t@2" {
		t.Fatalf("artifact %+v", a)
	}
	if artifact(g, "iceberg://lake/t@2") != nil {
		t.Error("same content, but a second artifact was created")
	}
	if edge(g, "iceberg://lake/t@1", "s3://models/modelA") == nil || edge(g, "iceberg://lake/t@1", "s3://models/modelB") == nil {
		t.Fatalf("edges %+v", g.Edges)
	}
	if strings.Contains(messages(issues), "kept") {
		t.Errorf("a version of the same series is no longer a warning: %v", issues)
	}
	ix, berr := lineage.Build(g)
	if lineage.HasErrors(berr) {
		t.Fatal(berr)
	}
	if got := strings.Join(ix.Resolve("iceberg://lake/t@2"), " "); got != "iceberg://lake/t@1" {
		t.Errorf("Resolve(t@2) = %q", got)
	}

	// Idempotent: importing again adds no second alias.
	again, _, _ := mustGraph(t, sameContentEvents(), g)
	x, _ := json.Marshal(g)
	y, _ := json.Marshal(again)
	if string(x) != string(y) {
		t.Errorf("re-import changed the graph:\n%s\n%s", x, y)
	}

	// t@2 named later without its digest still means the same artifact.
	later, _, _ := mustGraph(t, []Event{complete("r3", []Dataset{ds("iceberg://lake", "t", "2")}, []Dataset{ds("s3://models", "modelC", "")})}, g)
	if artifact(later, "iceberg://lake/t@2") != nil || edge(later, "iceberg://lake/t@1", "s3://models/modelC") == nil {
		t.Fatalf("t@2 without digest: %+v %+v", later.Artifacts, later.Edges)
	}
}

func TestSameContentOtherSeriesStillWarns(t *testing.T) {
	events := []Event{
		complete("r1", []Dataset{withDigest(ds("iceberg://lake", "t", "1"), sameDigest)}, []Dataset{ds("s3://models", "modelA", "")}),
		complete("r2", []Dataset{withDigest(ds("iceberg://lake", "u", "9"), sameDigest)}, []Dataset{ds("s3://models", "modelB", "")}),
	}
	g, issues, _ := mustGraph(t, events, nil)
	if a := artifact(g, "iceberg://lake/t@1"); a == nil || len(a.Aliases) != 0 {
		t.Fatalf("another table must not become an alias: %+v", a)
	}
	if !strings.Contains(messages(issues), `matches iceberg://lake/t@1 by digest, which is already version "1" of "iceberg://lake/t"; kept`) {
		t.Errorf("issues %v", issues)
	}
}

func TestAliasCannotNameAnotherArtifact(t *testing.T) {
	// t@2 first arrives with other content, then claims t@1's content.
	first := []Event{
		complete("r1", []Dataset{withDigest(ds("iceberg://lake", "t", "1"), sameDigest)}, []Dataset{ds("s3://models", "modelA", "")}),
		complete("r2", []Dataset{withDigest(ds("iceberg://lake", "t", "2"), strings.Repeat("cd", 32))}, []Dataset{ds("s3://models", "modelB", "")}),
	}
	g, _, _ := mustGraph(t, first, nil)
	_, issues, _ := ToGraph([]Event{complete("r3", []Dataset{withDigest(ds("iceberg://lake", "t", "2"), sameDigest)}, []Dataset{ds("s3://models", "modelC", "")})}, g)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), "is already a separate artifact") {
		t.Fatalf("issues %v", issues)
	}
}
