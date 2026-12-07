package openlineage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A model file reported by an event with the digest facet (#56).
const modelHex = "4c05a3b5c87e0000000000000000000000000000000000000000000000000000"

func modelEvent() []Event {
	return []Event{complete("r1", []Dataset{ds("postgres://db:5432", "app.public.features", "")},
		[]Dataset{withDigest(ds("file", "/work/model.bin", ""), modelHex)})}
}

func importKind(t *testing.T, g *lineage.Graph) *lineage.Graph {
	t.Helper()
	out, issues, _ := ToGraphWith(modelEvent(), g, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return out
}

// TestDatasetKindIsAssumed: every dataset import openlineage creates is a
// dataset by assumption, since OpenLineage has no notion of a model.
func TestDatasetKindIsAssumed(t *testing.T) {
	g := importKind(t, nil)
	if len(g.Artifacts) != 2 {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
	for _, a := range g.Artifacts {
		if a.Kind != lineage.KindDataset || !a.KindAssumed {
			t.Errorf("artifact %+v", a)
		}
	}
}

// TestDigestMatchKinds: matched by digest, an artifact of kind "artifact"
// (import intoto without -subject-kind) becomes an assumed dataset, as if
// OpenLineage had been imported first; a declared kind is kept.
func TestDigestMatchKinds(t *testing.T) {
	for _, c := range []struct {
		kind, want      string
		assumed, wantAs bool
	}{
		{lineage.KindArtifact, lineage.KindDataset, false, true},
		{lineage.KindModel, lineage.KindModel, false, false},
		{lineage.KindDataset, lineage.KindDataset, false, false},
	} {
		g := importKind(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
			{ID: "sha256:4c05a3b5c87e", Kind: c.kind, KindAssumed: c.assumed, Digests: lineage.DigestSet("sha256:" + modelHex)}}})
		a := artifact(g, "sha256:4c05a3b5c87e")
		if a == nil || a.Kind != c.want || a.KindAssumed != c.wantAs {
			t.Errorf("kind %q: %+v", c.kind, a)
		}
	}
}

// TestURIJoinKinds: joined by URI, an artifact of kind "artifact" becomes
// an assumed dataset too.
func TestURIJoinKinds(t *testing.T) {
	g, issues, _ := ToGraphWith(exportEvents(), attested(), Options{JoinByURI: true})
	if lineage.HasErrors(issues) || !strings.Contains(messages(issues), "joined to sha256:840bef319f51 by uri") {
		t.Fatal(issues)
	}
	if a := artifact(g, "sha256:840bef319f51"); a.Kind != lineage.KindDataset || !a.KindAssumed {
		t.Errorf("artifact %+v", a)
	}
	model := lineage.Artifact{ID: "sha256:840bef319f51", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4"), URI: "s3://example-raw/photos-2026-10"}
	g, _, _ = ToGraphWith(exportEvents(), &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{model}}, Options{JoinByURI: true})
	if a := artifact(g, "sha256:840bef319f51"); a.Kind != lineage.KindModel || a.KindAssumed {
		t.Errorf("declared model changed: %+v", a)
	}
}
