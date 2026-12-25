package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestGapUnconfirmed: an edge that only an unconfirmed measurement keeps
// from clearing has a gap of its own, which is listed and not ranked; with a
// measurement above the threshold the edge is affected all the same.
func TestGapUnconfirmed(t *testing.T) {
	measured := func(ref string, score float64, v lineage.Verification, unconfirmed bool) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Method: "m", Ref: ref, Score: &score, Verification: v, Unconfirmed: unconfirmed}
	}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset"}, {ID: "M", Kind: "model"}},
		Edges: []lineage.Edge{{From: "D", To: "M", Relation: "r", Evidence: []lineage.Evidence{
			measured("a", 0.01, lineage.SignatureValid, false), measured("b", 0.02, lineage.InvalidSignature, true)}}},
		Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.2,
			AcceptEvidence: []lineage.EvidenceType{lineage.Influence}, InfluenceMethods: []string{"m"}}},
	}
	event := lineage.Event{Type: "dataset_right_revoked", Target: "D"}
	gc := gapsOf(t, g, event, 3)
	if gc == nil {
		t.Fatal("no gap report")
	}
	r := gc.a.report(3)
	if len(r.Ranked) != 0 || len(r.NotRanked) != 1 || r.NotRanked[0].Kind != GapUnconfirmed ||
		r.NotRanked[0].At.Edge != g.Edges[0].Key() || r.NotRanked[0].Reason != naUnconfirmed {
		t.Errorf("ranked %+v, not ranked %+v", r.Ranked, r.NotRanked)
	}

	status := func() (Status, string) {
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		return recordedVerdict(ix, 0, g.Policies[0], Options{Mode: ModeEvidence})
	}
	if s, note := status(); s != NeedsReview || !strings.Contains(note, unconfirmedNote) {
		t.Errorf("%v: %s", s, note)
	}
	g.Edges[0].Evidence = append(g.Edges[0].Evidence, measured("c", 0.5, lineage.Unsigned, false))
	if s, note := status(); s != Affected {
		t.Errorf("with a high measurement: %v: %s", s, note)
	}
	g.Edges[0].Evidence[2].Type, g.Edges[0].Evidence[2].Unconfirmed = lineage.Execution, true
	if _, issues := lineage.Build(g); !lineage.HasErrors(issues) {
		t.Error("unconfirmed on execution evidence is accepted")
	}
}
