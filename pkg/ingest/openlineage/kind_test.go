package openlineage

import (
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

// TestPlaceKinds: a dataset at the uri of attested content is a place of
// assumed kind dataset; the content's kind is not changed.
func TestPlaceKinds(t *testing.T) {
	for _, kind := range []string{lineage.KindArtifact, lineage.KindModel} {
		g := attested()
		g.Artifacts[0].Kind = kind
		g, issues, _ := ToGraphWith(exportEvents(), g, Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		if a := artifact(g, "sha256:840bef319f51"); a.Kind != kind || a.KindAssumed {
			t.Errorf("content %+v", a)
		}
		if p := artifact(g, "s3://example-raw/photos-2026-10"); p.Kind != lineage.KindDataset || !p.KindAssumed {
			t.Errorf("place %+v", p)
		}
	}
}
