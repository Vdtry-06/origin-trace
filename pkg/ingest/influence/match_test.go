package influence

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestResultMatchesV1Names: a result names an end by any digest of the
// artifact, by a version that is not its ID, or by an ID it had before
// artifacts were joined; one that two artifacts had is an error, and so is a
// name that a record gave.
func TestResultMatchesV1Names(t *testing.T) {
	sha256D := "sha256:" + strings.Repeat("d", 64)
	sha512D := "sha512:" + strings.Repeat("e", 128)
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "sha256:dddddddddddd", Kind: lineage.KindDataset, Digests: lineage.DigestSet(sha256D, sha512D),
			Series: []lineage.Membership{{Series: "ns/t", Version: "5", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}},
			Names:  []lineage.Name{{Name: "D-old", Basis: lineage.BasisName, Source: lineage.SourceID}}},
		{ID: "M", Kind: lineage.KindModel},
		{ID: "N", Kind: lineage.KindModel, Names: []lineage.Name{{Name: "twice", Basis: lineage.BasisName, Source: lineage.SourceID}}},
		{ID: "O", Kind: lineage.KindModel, Names: []lineage.Name{{Name: "twice", Basis: lineage.BasisName, Source: lineage.SourceID}}},
	}, Edges: []lineage.Edge{
		{From: "sha256:dddddddddddd", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
		{From: "N", To: "M", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
	}}
	for _, from := range []string{"sha256:dddddddddddd", sha256D, sha512D, "ns/t@5", "D-old"} {
		out, issues := ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: from, To: "M", Score: ptr(0.5)}}}}, g)
		if lineage.HasErrors(issues) {
			t.Errorf("from %s: %v", from, issues)
			continue
		}
		if ev := influenceOn(out, "sha256:dddddddddddd", "M", "trained_on"); len(ev) != 1 {
			t.Errorf("from %s: evidence %+v", from, ev)
		}
	}
	_, issues := ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: "twice", To: "M", Score: ptr(0.5)}}}}, g)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), `"twice" names several artifacts (N, O)`) {
		t.Errorf("issues %v", issues)
	}
	// A descriptor's name does not name it for a measurement: another record
	// can give the same name to something else.
	g.Artifacts[1].Names = []lineage.Name{{Name: "model.bin", Basis: lineage.BasisDigest, Source: lineage.SourceInToto}}
	if _, issues = ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: "ns/t@5", To: "model.bin", Score: ptr(0.5)}}}}, g); !strings.Contains(messages(issues), `"model.bin" is only a name that a record gave M`) {
		t.Errorf("issues %v", issues)
	}
	_, issues = ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: "ns/t@5", To: "nothing", Score: ptr(0.5)}}}}, g)
	if !strings.Contains(messages(issues), `"nothing" matches no artifact ID or digest`) {
		t.Errorf("issues %v", issues)
	}
}
