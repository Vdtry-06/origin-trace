package audit

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestAdversarialMissingEdgeSignals: what the tool shows when a real edge is
// missing from the graph.
//
// An edge that is missing entirely, with nothing else out of place, cannot be
// detected: the graph is the only lineage the tool sees. The last case shows
// exactly that (a clearance with no caveat). What can be checked is that every
// trace a missing edge does leave is reported: a model left without inputs
// (impact note, coverage), a path that rests on declared-only edges or on
// artifacts without a digest (caveat on cleared, coverage), and the audit
// limitation that cleared holds only within the recorded lineage.
func TestAdversarialMissingEdgeSignals(t *testing.T) {
	low := 0.001
	measured := func(from, to string) lineage.Edge {
		return lineage.Edge{From: from, To: to, Relation: "trained_on", Evidence: []lineage.Evidence{
			{Type: lineage.Execution, Verification: lineage.SignatureValid, Signer: "ci"},
			{Type: lineage.Influence, Score: &low, Method: "ablation", Verification: lineage.SignatureValid, Signer: "lab"},
		}}
	}
	policy := lineage.Policy{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.1, ClearMargin: 0.01}
	digest := func(i int) string { return "sha256:" + strings.Repeat(string(rune('a'+i)), 64) }

	cases := []struct {
		name string
		g    *lineage.Graph
		// signals that must be present
		orphanNote bool
		coverage   map[string]string // metric -> item
		caveat     string            // substring of M's caveat; "" = M has no caveat
		status     impact.Status
	}{
		{
			// Truth: D -> M. The edge is missing, so M has no recorded input.
			name: "model left without inputs",
			g: &lineage.Graph{Version: lineage.Version,
				Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(digest(0))}, {ID: "X", Kind: "dataset", Digests: lineage.DigestSet(digest(1))}, {ID: "M", Kind: "model", Digests: lineage.DigestSet(digest(2))}},
				Edges:     []lineage.Edge{measured("D", "X")},
				Policies:  []lineage.Policy{policy}},
			orphanNote: true,
			coverage:   map[string]string{coverage.ModelsWithoutInputs: "M"},
		},
		{
			// Truth: D -> M directly, and D -> X -> M. Only the second path
			// is recorded, and X -> M is backed by a declaration only.
			name: "path through a declared-only edge",
			g: &lineage.Graph{Version: lineage.Version,
				Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(digest(0))}, {ID: "X", Kind: "dataset", Digests: lineage.DigestSet(digest(1))}, {ID: "M", Kind: "model", Digests: lineage.DigestSet(digest(2))}},
				Edges: []lineage.Edge{measured("D", "X"),
					{From: "X", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{{Type: lineage.Declared}}}},
				Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.1, ClearMargin: 0.01,
					AcceptEvidence: []lineage.EvidenceType{lineage.Influence, lineage.Declared}}}},
			coverage: map[string]string{coverage.DeclaredOnlyEdges: "X -[trained_on]-> M"},
			caveat:   "1 declared-only edge (X -[trained_on]-> M)",
			status:   impact.Cleared,
		},
		{
			// Truth: D -> M directly. Recorded: D -> X -> M, X without a digest.
			name: "path through an artifact without digest",
			g: &lineage.Graph{Version: lineage.Version,
				Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(digest(0))}, {ID: "X", Kind: "dataset"}, {ID: "M", Kind: "model", Digests: lineage.DigestSet(digest(2))}},
				Edges:     []lineage.Edge{measured("D", "X"), measured("X", "M")},
				Policies:  []lineage.Policy{policy}},
			coverage: map[string]string{coverage.ArtifactsWithoutDigest: "X"},
			caveat:   "1 artifact without digest (X)",
			status:   impact.Cleared,
		},
		{
			// Truth: D -> M directly, and D -> X -> M. The direct edge is
			// missing and the rest is fully evidenced: not detectable.
			name: "missing edge, rest fully evidenced (undetectable)",
			g: &lineage.Graph{Version: lineage.Version,
				Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(digest(0))}, {ID: "X", Kind: "dataset", Digests: lineage.DigestSet(digest(1))}, {ID: "M", Kind: "model", Digests: lineage.DigestSet(digest(2))}},
				Edges:     []lineage.Edge{measured("D", "X"), measured("X", "M")},
				Policies:  []lineage.Policy{policy}},
			status: impact.Cleared,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ix, issues := lineage.Build(c.g)
			if lineage.HasErrors(issues) {
				t.Fatal(issues)
			}
			ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}
			imp, err := impact.Analyze(ix, ev, impact.Options{})
			if err != nil {
				t.Fatal(err)
			}
			cov := coverage.Compute(ix, coverage.Options{})
			rep := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
				Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: c.g, Impact: imp, Coverage: cov})

			hasOrphanNote := slices.ContainsFunc(imp.Notes, func(n string) bool { return strings.Contains(n, "no recorded inputs") })
			if hasOrphanNote != c.orphanNote {
				t.Errorf("orphan note %v, want %v: %v", hasOrphanNote, c.orphanNote, imp.Notes)
			}
			for metric, item := range c.coverage {
				found := false
				for _, m := range cov.Metrics {
					if m.Name == metric && slices.Contains(m.Items, item) {
						found = true
					}
				}
				if !found {
					t.Errorf("coverage %s does not list %q", metric, item)
				}
			}
			if !c.orphanNote {
				var m *impact.Finding
				for i, f := range imp.Results[0].Findings {
					if f.Artifact == "M" {
						m = &imp.Results[0].Findings[i]
					}
				}
				if m == nil {
					t.Fatal("M not reached")
				}
				if m.Status != c.status {
					t.Errorf("M is %s, want %s", m.Status, c.status)
				}
				if c.caveat == "" && m.Caveat != "" || !strings.Contains(m.Caveat, c.caveat) {
					t.Errorf("caveat %q, want %q", m.Caveat, c.caveat)
				}
			}
			if !slices.ContainsFunc(rep.Limitations, func(l string) bool {
				return strings.Contains(l, "`cleared` holds only within the lineage this graph records")
			}) {
				t.Error("audit does not state that cleared holds only within the recorded lineage")
			}
		})
	}
}
