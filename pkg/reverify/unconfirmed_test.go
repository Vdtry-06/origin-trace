package reverify

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// lowNextTo returns f's graph with an influence policy on D and a second
// measurement on D -> M1, verified and below the threshold.
func lowNextTo(t *testing.T, f *fixture, requireVerified bool) *lineage.Graph {
	t.Helper()
	low := strings.Replace(strings.Replace(influenceStmt(), `"score":0.3`, `"score":0.01,"ref":"low"`, 1), "2026-11-20", "2026-11-21", 1)
	f.write(t, "reports/low.intoto.jsonl", envelope(f.key, low, low))
	g := clone(t, f.graph)
	ei, vi := evidence(g, "D", "M1", lineage.Influence)
	p := (&verifier{root: mustRoot(t, f.dir), files: map[string]*parsed{}}).load("reports/low.intoto.jsonl", "influence")
	if p.err != nil {
		t.Fatal(p.err)
	}
	ev := g.Edges[ei].Evidence[vi]
	ev.Ref, ev.Source, ev.SourceDigest, ev.Score, ev.ClaimedAt = "low", "reports/low.intoto.jsonl", p.reports[0].Digest, ptr(0.01), "2026-11-21T09:00:00Z"
	g.Edges[ei].Evidence = append(g.Edges[ei].Evidence, ev)
	g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.2, ClearMargin: 0.05,
		AcceptEvidence: []lineage.EvidenceType{lineage.Influence}, RequireVerified: requireVerified}}
	return g
}

func statusOfM1(t *testing.T, f *fixture, g *lineage.Graph, reverified bool) (impact.Status, string) {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: "dataset_right_revoked", Target: "D"}, impact.Options{Trust: f.root, Reverified: reverified})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		for _, x := range r.Findings {
			if x.Artifact == "M1" {
				h := x.Path()
				return x.Status, h[len(h)-1].Note
			}
		}
	}
	t.Fatal("M1 not found")
	return 0, ""
}

// TestUnconfirmedMeasurement: a measurement that verify cannot confirm from
// its record keeps the edge from clearing, whatever the reason and with or
// without require_verified. Importing its report again lifts that.
func TestUnconfirmedMeasurement(t *testing.T) {
	for _, required := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			do   func(t *testing.T, f *fixture, g *lineage.Graph, ev *lineage.Evidence)
			want impact.Status
		}{
			{"unchanged", func(*testing.T, *fixture, *lineage.Graph, *lineage.Evidence) {}, impact.Affected},
			{"record replaced", func(t *testing.T, f *fixture, _ *lineage.Graph, _ *lineage.Evidence) {
				s := strings.Replace(influenceStmt(), "0.3", "0.02", 1)
				f.write(t, "reports/infl.intoto.jsonl", envelope(f.key, s, s))
			}, impact.NeedsReview},
			{"unreadable", func(t *testing.T, f *fixture, _ *lineage.Graph, _ *lineage.Evidence) {
				f.write(t, "reports/infl.intoto.jsonl", "{")
			}, impact.NeedsReview},
			{"signature no longer verifies", func(t *testing.T, f *fixture, _ *lineage.Graph, _ *lineage.Evidence) {
				f.write(t, "reports/infl.intoto.jsonl", envelope(f.key, influenceStmt(), influenceStmt()+" "))
			}, impact.NeedsReview},
			{"score in the graph changed", func(_ *testing.T, _ *fixture, _ *lineage.Graph, ev *lineage.Evidence) {
				ev.Score = ptr(0.001)
			}, impact.NeedsReview},
		} {
			name := tc.name
			if required {
				name += ", require_verified"
			}
			t.Run(name, func(t *testing.T) {
				f := newFixture(t, true)
				g := lowNextTo(t, f, required)
				ei, vi := evidence(g, "D", "M1", lineage.Influence)
				tc.do(t, f, g, &g.Edges[ei].Evidence[vi])
				out, err := Apply(g, f.verify(t, g))
				if err != nil {
					t.Fatal(err)
				}
				s, note := statusOfM1(t, f, out, true)
				if s != tc.want {
					t.Errorf("%v, want %v: %s", s, tc.want, note)
				}
				if marked := out.Edges[ei].Evidence[vi].Unconfirmed; marked != (tc.want == impact.NeedsReview) {
					t.Errorf("unconfirmed %t", marked)
				}
				if slices.ContainsFunc(out.Edges[ei].Evidence, func(ev lineage.Evidence) bool {
					return ev.Ref == "low" && (ev.Unconfirmed || ev.Verification != lineage.SignatureValid)
				}) {
					t.Errorf("the other measurement changed: %+v", out.Edges[ei].Evidence)
				}
			})
		}
	}
}

// TestUnconfirmedSourceMissing: without its source file a measurement is
// unverified. It counts as such, and under require_verified, where it does
// not count, it still keeps the edge from clearing. One that never verified
// is as it was, and an invalid one stays invalid.
func TestUnconfirmedSourceMissing(t *testing.T) {
	for _, tc := range []struct {
		required bool
		stored   lineage.Verification
		score    float64
		want     impact.Status
		status   lineage.Verification
	}{
		{false, lineage.SignatureValid, 0.3, impact.Affected, lineage.Unverified},
		{true, lineage.SignatureValid, 0.3, impact.NeedsReview, lineage.Unverified},
		{true, lineage.RevokedKey, 0.3, impact.NeedsReview, lineage.Unverified},
		{true, lineage.SignatureValid, 0.02, impact.Cleared, lineage.Unverified},
		{true, lineage.Unsigned, 0.3, impact.Cleared, lineage.Unverified},
		{false, lineage.InvalidSignature, 0.3, impact.Cleared, lineage.InvalidSignature},
	} {
		f := newFixture(t, true)
		g := lowNextTo(t, f, tc.required)
		ei, vi := evidence(g, "D", "M1", lineage.Influence)
		ev := &g.Edges[ei].Evidence[vi]
		ev.Verification, ev.Score, ev.Source = tc.stored, ptr(tc.score), "reports/gone.json"
		out, err := Apply(g, f.verify(t, g))
		if err != nil {
			t.Fatal(err)
		}
		if got := out.Edges[ei].Evidence[vi].Verification; got != tc.status {
			t.Errorf("%+v: verification %s", tc, got)
		}
		if s, note := statusOfM1(t, f, out, true); s != tc.want {
			t.Errorf("%+v: %v: %s", tc, s, note)
		}
	}
}

// TestUnconfirmedLiftedAgain: verify lifts the mark when the record is back.
func TestUnconfirmedLiftedAgain(t *testing.T) {
	f := newFixture(t, true)
	src := f.read(t, "reports/infl.intoto.jsonl")
	f.write(t, "reports/infl.intoto.jsonl", "{")
	g, err := Apply(f.graph, f.verify(t, f.graph))
	if err != nil {
		t.Fatal(err)
	}
	ei, vi := evidence(g, "D", "M1", lineage.Influence)
	if !g.Edges[ei].Evidence[vi].Unconfirmed {
		t.Fatal("not marked")
	}
	f.write(t, "reports/infl.intoto.jsonl", src)
	if g, err = Apply(g, f.verify(t, g)); err != nil {
		t.Fatal(err)
	}
	if ev := g.Edges[ei].Evidence[vi]; ev.Unconfirmed || ev.Verification != lineage.SignatureValid {
		t.Errorf("%+v", ev)
	}
}

// TestVerifyKeepsResultsApart: evidence is checked against its own result,
// not against another one of the same report.
func TestVerifyKeepsResultsApart(t *testing.T) {
	f := newFixture(t, true)
	one := `{"from":"` + dD + `","to":"` + dM1 + `","score":0.3}`
	two := strings.Replace(influenceStmt(), one, one+`,{"from":"`+dD+`","to":"`+dM1+`","score":0.01,"ref":"r"}`, 1)
	f.write(t, "reports/infl.intoto.jsonl", envelope(f.key, two, two))
	g := clone(t, f.graph)
	ei, vi := evidence(g, "D", "M1", lineage.Influence)
	ev := &g.Edges[ei].Evidence[vi]
	ev.SourceDigest = (&verifier{root: mustRoot(t, f.dir), files: map[string]*parsed{}}).load("reports/infl.intoto.jsonl", "influence").reports[0].Digest
	for _, tc := range []struct {
		ref   string
		score float64
		want  Result
	}{{ev.Ref, 0.3, OK}, {ev.Ref, 0.01, ContentMismatch}, {"r", 0.01, OK}, {"r", 0.3, ContentMismatch}} {
		ev.Ref, ev.Score = tc.ref, ptr(tc.score)
		if fd := finding(f.verify(t, g), ei, vi); fd.Result != tc.want {
			t.Errorf("ref %s, score %g: %s %s, want %s", tc.ref, tc.score, fd.Result, fd.Reason, tc.want)
		}
	}
}
