package influence

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestResultMatchesV1Names: a result names an end by any digest of the
// artifact, by a version that is not its ID, or by any name it keeps (an
// ID it had before artifacts were joined, a record's name); a name that
// two artifacts keep is an error.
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
	// Any name a record gave the artifact names it, a descriptor's name too.
	g.Artifacts[1].Names = []lineage.Name{{Name: "model.bin", Basis: lineage.BasisDigest, Source: lineage.SourceInToto}}
	if _, issues = ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: "ns/t@5", To: "model.bin", Score: ptr(0.5)}}}}, g); lineage.HasErrors(issues) {
		t.Errorf("issues %v", issues)
	}
	_, issues = ToGraph([]Report{{Method: "m", Source: "r.json", Results: []Result{{From: "ns/t@5", To: "nothing", Score: ptr(0.5)}}}}, g)
	if !strings.Contains(messages(issues), `"nothing" matches no artifact ID or digest`) {
		t.Errorf("issues %v", issues)
	}
}

// TestFullDigestIsNotAName: a full digest names content, so it never finds
// an artifact that only has it as a name or an ID, and such a name does not
// make it ambiguous.
func TestFullDigestIsNotAName(t *testing.T) {
	d := "sha256:" + strings.Repeat("d", 64)
	declared := []lineage.Evidence{{Type: lineage.Declared}}
	graph := func(as ...lineage.Artifact) *lineage.Graph {
		g := &lineage.Graph{Version: lineage.Version, Artifacts: append([]lineage.Artifact{{ID: "A", Kind: lineage.KindDataset}}, as...)}
		for _, a := range as {
			g.Edges = append(g.Edges, lineage.Edge{From: "A", To: a.ID, Relation: "r", Evidence: declared})
		}
		return g
	}
	named := lineage.Artifact{ID: "Z", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:" + strings.Repeat("e", 64)),
		Names: []lineage.Name{{Name: d, Basis: lineage.BasisDigest, Source: lineage.SourceInToto}}}
	content := lineage.Artifact{ID: "Y", Kind: lineage.KindModel, Digests: lineage.DigestSet(d)}
	reps := []Report{{Method: "m", Source: "r.json", Results: []Result{{From: "A", To: d, Score: ptr(0)}}}}

	for what, g := range map[string]*lineage.Graph{
		"name": graph(named),
		"ID":   graph(lineage.Artifact{ID: d, Kind: lineage.KindModel}),
	} {
		if _, issues := ToGraph(reps, g); !strings.Contains(messages(issues), "matches no artifact") {
			t.Errorf("digest that is only the %s of an artifact: issues %v", what, issues)
		}
	}
	out, issues := ToGraph(reps, graph(named, content))
	if lineage.HasErrors(issues) {
		t.Fatalf("issues %v", issues)
	}
	if y, z := influenceOn(out, "A", "Y", ""), influenceOn(out, "A", "Z", ""); len(y) != 1 || len(z) != 0 {
		t.Errorf("on the content: %+v; on the artifact with the name: %+v", y, z)
	}
}
