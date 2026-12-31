package impact

import (
	"slices"
	"strings"
	"testing"

	mrand "math/rand/v2"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// marginGraph: A -> B -> C, both edges measured below the threshold 0.5.
// ab and bc give each measurement's stderr (nil: none).
func marginGraph(margin float64, ab, bc *float64) *lineage.Graph {
	lo := 0.2
	m := func(se *float64) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Influence, Verification: lineage.SignatureValid, Method: "m", Score: &lo, StdErr: se}}
	}
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "A", Kind: lineage.KindDataset}, {ID: "B", Kind: lineage.KindModel}, {ID: "C", Kind: lineage.KindModel}},
		Edges:     []lineage.Edge{{From: "A", To: "B", Relation: "trained_on", Evidence: m(ab)}, {From: "B", To: "C", Relation: "fine_tuned_from", Evidence: m(bc)}},
		Policies:  []lineage.Policy{{ID: "p", Source: "A", Trigger: lineage.TriggerInfluence, Threshold: 0.5, ClearMargin: margin}}}
}

func noMarginOf(t *testing.T, g *lineage.Graph) (map[string]bool, []string) {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "A"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range rep.Results[0].Findings {
		if f.Status != Cleared {
			t.Fatalf("%s is %s", f.Artifact, f.Status)
		}
		out[f.Artifact] = f.NoMargin
	}
	return out, rep.Notes
}

func TestNoMargin(t *testing.T) {
	se := 0.01
	cases := []struct {
		name   string
		g      *lineage.Graph
		b, c   bool
		inNote string
	}{
		{"no margin anywhere", marginGraph(0, nil, nil), true, true, "2 cleared results rest on influence measurements with no margin"},
		{"clear_margin", marginGraph(0.05, nil, nil), false, false, ""},
		{"stderr on both", marginGraph(0, &se, &se), false, false, ""},
		// B is cleared with no margin; C stays cleared through B -> C, which
		// has a margin, even were A -> B needs_review: only B rests on it.
		{"stderr below only", marginGraph(0, nil, &se), true, false, "1 cleared result rests"},
		// B is cleared with a margin, so C, reached only through B, is
		// cleared whatever B -> C says: it does not rest on B -> C.
		{"stderr above only", marginGraph(0, &se, nil), false, false, ""},
	}
	for _, c := range cases {
		got, notes := noMarginOf(t, c.g)
		if got["B"] != c.b || got["C"] != c.c {
			t.Errorf("%s: no margin %v", c.name, got)
		}
		has := slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "with no margin") })
		if has != (c.inNote != "") || (has && !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, c.inNote) })) {
			t.Errorf("%s: notes %q", c.name, notes)
		}
	}
	// Two measurements on one edge (D -> M of #116 as A -> B): the one with a stderr gives the larger
	// score + margin (0.30 + 0.18), but 0.45, with no stderr, also clears
	// with no margin.
	lo, hi, se9 := 0.30, 0.45, 0.09
	two := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "A", Kind: lineage.KindDataset}, {ID: "B", Kind: lineage.KindModel}},
		Edges: []lineage.Edge{{From: "A", To: "B", Relation: "trained_on", Evidence: []lineage.Evidence{
			{Type: lineage.Influence, Method: "m", Score: &lo, StdErr: &se9},
			{Type: lineage.Influence, Method: "m", Score: &hi}}}},
		Policies: []lineage.Policy{{ID: "p", Source: "A", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}}
	if got, _ := noMarginOf(t, two); !got["B"] {
		t.Errorf("two measurements, one with no stderr: no margin %v", got)
	}
	// stderr 0 is no margin either.
	zero := 0.0
	if got, _ := noMarginOf(t, marginGraph(0, &zero, &zero)); !got["B"] || !got["C"] {
		t.Errorf("stderr 0: no margin %v", got)
	}
	// The JSON field is there only when set.
	g := marginGraph(0, nil, nil)
	ix, _ := lineage.Build(g)
	rep, _ := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "A"}, Options{})
	var b strings.Builder
	rep.WriteJSON(&b)
	if strings.Count(b.String(), `"no_clear_margin": true`) != 2 {
		t.Errorf("json:\n%s", b.String())
	}
	g = marginGraph(0.05, nil, nil)
	ix, _ = lineage.Build(g)
	rep, _ = Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "A"}, Options{})
	b.Reset()
	rep.WriteJSON(&b)
	if strings.Contains(b.String(), "no_clear_margin") {
		t.Errorf("json with margin:\n%s", b.String())
	}
}

// TestPropertyNoMargin: the mark never changes a status, is only on
// cleared findings, never under a policy with clear_margin, and is exact:
// a marked finding is not cleared when the edges cleared with no margin
// are needs_review, and an unmarked one still is.
func TestPropertyNoMargin(t *testing.T) {
	marked := 0
	forEachCase(t, func(t *testing.T, r *mrand.Rand, c *propCase) string {
		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		rep, err := Analyze(ix, c.event, Options{Mode: ModeEvidence})
		if err != nil {
			t.Fatal(err)
		}
		plain := propStatuses(t, c.g, c.event, ModeEvidence)
		p := rep.Results[0].Policy
		strict := propagateStatuses(ix, policySources(ix, p, c.event.Target, ix.Resolve(c.event.Target)), p, Options{Mode: ModeEvidence, unmargined: true, target: c.event.Target})
		for _, f := range rep.Results[0].Findings {
			if f.Status != plain[f.Artifact] {
				return "status changed"
			}
			if f.NoMargin {
				marked++
				if f.Status != Cleared || p.ClearMargin > 0 || strict[f.Artifact] == Cleared {
					return "marked " + f.Artifact + " wrongly"
				}
			} else if f.Status == Cleared && p.ClearMargin == 0 && strict[f.Artifact] != Cleared {
				return "not marked: " + f.Artifact
			}
		}
		return ""
	})
	if marked == 0 {
		t.Error("no finding marked")
	}
}
