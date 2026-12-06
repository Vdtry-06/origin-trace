package openlineage

import (
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestDatasetJoinsDependencyRecordedByURI (1.2): an artifact import intoto
// recorded for a dependency named by uri without a digest (it has a name,
// no digest) gets the same name join from an OpenLineage dataset with its
// ID and uri as the other import order gives it.
func TestDatasetJoinsDependencyRecordedByURI(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://b/k", Kind: lineage.KindArtifact, Name: "labels", URI: "s3://b/k"}}}
	on := Options{JoinByURI: true}
	g, issues, _ := ToGraphWith([]Event{complete("r", []Dataset{ds("s3://b", "k", "")}, []Dataset{ds("s3://out", "x", "")})}, g, on)
	a := artifact(g, "s3://b/k")
	want := lineage.NameJoin{Source: "openlineage", Dataset: "s3://b/k", URI: "s3://b/k"}
	if len(g.Artifacts) != 2 || len(a.NameJoins) != 1 || a.NameJoins[0] != want {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
	if countCode(issues, lineage.CodeJoinedByURI) != 1 {
		t.Errorf("issues %v", issues)
	}
	// Again: no second entry, no second warning.
	g, issues, _ = ToGraphWith([]Event{complete("r", []Dataset{ds("s3://b", "k", "")}, []Dataset{ds("s3://out", "x", "")})}, g, on)
	if len(artifact(g, "s3://b/k").NameJoins) != 1 || countCode(issues, lineage.CodeJoinedByURI) != 0 {
		t.Errorf("re-import: %+v %v", artifact(g, "s3://b/k").NameJoins, issues)
	}
}
