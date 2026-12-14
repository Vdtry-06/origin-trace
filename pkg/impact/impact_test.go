package impact

import (
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func mustIndex(t *testing.T, path string) *lineage.Index {
	t.Helper()
	g, err := lineage.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("invalid graph: %v", issues)
	}
	return ix
}

func statuses(r PolicyResult) map[string]Status {
	m := map[string]Status{}
	for _, f := range r.Findings {
		m[f.Artifact] = f.Status
	}
	return m
}

func check(t *testing.T, got map[string]Status, want map[string]Status) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %d findings %v, want %d %v", len(got), got, len(want), want)
	}
	for id, s := range want {
		if got[id] != s {
			t.Errorf("%s: got %s, want %s", id, got[id], s)
		}
	}
}

const example = "../../examples/model-lineage/graph.json"

func TestDatasetRightRevoked_UseVsInfluence(t *testing.T) {
	ix := mustIndex(t, example)
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}

	use, err := Analyze(ix, ev, Options{PolicyID: "lic-D"})
	if err != nil {
		t.Fatal(err)
	}
	check(t, statuses(use.Results[0]), map[string]Status{
		"M1": Affected, "M2": Affected, "M4": Affected,
		"M6": Affected,    // execution evidence: D was used, so a use-licence applies
		"M7": NeedsReview, // declared-only edge is not accepted
	})

	inf, err := Analyze(ix, ev, Options{PolicyID: "consent-D"})
	if err != nil {
		t.Fatal(err)
	}
	check(t, statuses(inf.Results[0]), map[string]Status{
		"M1": Affected,
		"M2": NeedsReview, // merge edge has no influence measurement
		"M4": NeedsReview, // inherits the weakest hop on its path
		"M6": Cleared,     // read, but measured influence 0 < 0.05
		"M7": NeedsReview,
	})
}

func TestAncestryBaselineMarksEverything(t *testing.T) {
	ix := mustIndex(t, example)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"},
		Options{Mode: ModeAncestry, PolicyID: "consent-D"})
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Results[0]
	if r.Count(Affected) != 5 || r.Count(NeedsReview) != 0 || r.Count(Cleared) != 0 {
		t.Fatalf("ancestry baseline should mark all 5 descendants affected, got %v", statuses(r))
	}
}

func TestArtifactRevokedIgnoresAttachedPolicies(t *testing.T) {
	ix := mustIndex(t, example)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.ArtifactRevoked, Target: "M2"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	check(t, statuses(rep.Results[0]), map[string]Status{"M4": Affected})
}

func TestKeyRevokedOnlyFlagsDirectlySignedEdges(t *testing.T) {
	ix := mustIndex(t, example)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.KeyRevoked, Target: "alice-2026"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := statuses(rep.Results[0])
	check(t, got, map[string]Status{"M2": NeedsReview})
	if rep.Results[0].Findings[0].Len() != 2 {
		t.Errorf("M2 should list both merge edges signed by alice-2026")
	}
}

func TestMultiplePathsTakeStrongest(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}, {ID: "B"}, {ID: "C"}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Influence, Score: score(0.9)}}},
			{From: "S", To: "B", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Influence, Score: score(0.0)}}},
			{From: "A", To: "C", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
			{From: "B", To: "C", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Influence, Score: score(0.5)}}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.1}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// C: via A = min(affected, review) = review; via B = min(cleared, affected) = cleared → review.
	check(t, statuses(rep.Results[0]), map[string]Status{"A": Affected, "B": Cleared, "C": NeedsReview})
}

func TestTamperedIntegrityEvidenceIsIgnored(t *testing.T) {
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S", Digests: lineage.DigestSet("sha256:aa")}, {ID: "X", Digests: lineage.DigestSet("sha256:bb")}},
		Edges: []lineage.Edge{{From: "S", To: "X", Relation: "r", Evidence: []lineage.Evidence{
			{Type: lineage.Integrity, FromDigest: "sha256:aa", ToDigest: "sha256:OLD"},
		}}},
	}
	ix, issues := lineage.Build(g)
	if !lineage.HasErrors(issues) {
		t.Fatal("digest mismatch must be reported by validation")
	}
	v, _ := verdict(ix, g.Edges[0], lineage.Policy{Trigger: lineage.TriggerUse}, Options{Mode: ModeEvidence})
	if v != NeedsReview {
		t.Fatalf("mismatched integrity evidence must not count, got %s", v)
	}
}

func TestUnknownInputs(t *testing.T) {
	ix := mustIndex(t, example)
	if _, err := Analyze(ix, lineage.Event{Type: "nope", Target: "D"}, Options{}); err == nil {
		t.Error("unknown event type should fail")
	}
	if _, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "ZZ"}, Options{}); err == nil {
		t.Error("unknown artifact should fail")
	}
	if _, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, Options{PolicyID: "x"}); err == nil {
		t.Error("unknown policy should fail")
	}
}

func TestStatusTextRoundTrip(t *testing.T) {
	for _, s := range []Status{Cleared, NeedsReview, Affected} {
		b, _ := s.MarshalText()
		var back Status
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("%v: got %v, %v", s, back, err)
		}
	}
	var s Status
	if err := s.UnmarshalText([]byte("gone")); err == nil {
		t.Error("unknown status accepted")
	}
}
