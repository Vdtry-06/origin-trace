package impact

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// twoVersionsGraph: run R reads X and names two versions of dataset S as
// its output, A and B (#126). extra is added to the edge X -> A.
func twoVersionsGraph(p lineage.Policy, extra ...lineage.Evidence) *lineage.Graph {
	// The versions have no digest: an artifact with two keys never clears
	// (TestSeveralKeysNeverClear), whatever this cap says.
	return twoVersionsGraphOf(false, p, extra...)
}

func twoVersionsGraphOf(digests bool, p lineage.Policy, extra ...lineage.Evidence) *lineage.Graph {
	ol := lineage.Evidence{Type: lineage.Execution, Ref: "R", Verification: lineage.Unsigned}
	version := func(id, v string) lineage.Artifact {
		a := lineage.Artifact{ID: id, Kind: lineage.KindDataset,
			Series: []lineage.Membership{{Series: "S", Version: v, Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}}}
		if digests {
			a.SetDigest(fmt.Sprintf("sha256:%064x", len(id)+int(v[0])))
		}
		return a
	}
	x := lineage.Artifact{ID: "X", Kind: lineage.KindDataset}
	x.SetDigest(fmt.Sprintf("sha256:%064x", 1))
	p.ID, p.Source = "p", "X"
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{x, version("A", "1"), version("B", "2")},
		Edges: []lineage.Edge{
			{From: "X", To: "A", Relation: "job", Evidence: append([]lineage.Evidence{ol}, extra...)},
			{From: "X", To: "B", Relation: "job", Evidence: []lineage.Evidence{ol}},
		},
		Policies: []lineage.Policy{p},
	}
}

func twoVersionsStatuses(t *testing.T, g *lineage.Graph) (map[string]Status, map[string]string) {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "X"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	st, notes := map[string]Status{}, map[string]string{}
	for _, f := range rep.Results[0].Findings {
		st[f.Artifact] = f.Status
		if path := f.Path(); len(path) > 0 {
			notes[f.Artifact] = path[len(path)-1].Note
		}
	}
	return st, notes
}

// Property 5: an edge whose run names two versions of one dataset on that
// side is needs_review at most, with a note naming the run and the
// versions. Without the second version, the same record makes it affected.
func TestTwoVersionsNeedsReviewAtMost(t *testing.T) {
	st, notes := twoVersionsStatuses(t, twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerUse}))
	if st["A"] != NeedsReview || st["B"] != NeedsReview {
		t.Fatalf("statuses %v", st)
	}
	want := "run R names 2 versions of S as output (A, B): it wrote one, or its records are wrong, so needs_review at most"
	if !strings.Contains(notes["A"], want) {
		t.Errorf("note %q, want it to contain %q", notes["A"], want)
	}
	g := twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerUse})
	g.Edges = g.Edges[:1]
	if st, _ := twoVersionsStatuses(t, g); st["A"] != Affected {
		t.Errorf("one version: %v", st)
	}
}

// The cap never blocks cleared: a measurement below the threshold holds
// whether or not the run wrote the version.
func TestTwoVersionsCapNeverBlocksCleared(t *testing.T) {
	s := 0.1
	m := lineage.Evidence{Type: lineage.Influence, Method: "ablation", Score: &s, Verification: lineage.SignatureValid}
	st, _ := twoVersionsStatuses(t, twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerInfluence, Threshold: 0.5}, m))
	if st["A"] != Cleared || st["B"] != NeedsReview {
		t.Errorf("statuses %v", st)
	}
}

// TestSeveralKeysNeverClear: a measurement does not say which of an
// artifact's keys (a digest and a version here) it was of, so it does not
// clear an edge into it. The gap says so, and is not ranked.
func TestSeveralKeysNeverClear(t *testing.T) {
	s := 0.1
	m := lineage.Evidence{Type: lineage.Influence, Method: "ablation", Score: &s, Verification: lineage.SignatureValid}
	g := twoVersionsGraphOf(true, lineage.Policy{Trigger: lineage.TriggerInfluence, Threshold: 0.5}, m)
	st, notes := twoVersionsStatuses(t, g)
	if st["A"] != NeedsReview || !strings.Contains(notes["A"], "A has more than one digest, version or earlier ID") {
		t.Errorf("status %v, note %q", st["A"], notes["A"])
	}
	c := gapsOf(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "X"}, 5)
	if !slices.ContainsFunc(c.r.NotRanked, func(n NotRankedGap) bool {
		return n.Kind == GapSeveralKeys && strings.Contains(n.Reason, "no measurement clears this edge")
	}) {
		t.Errorf("not ranked: %+v", c.r.NotRanked)
	}
}

// What lifts the cap: a counted execution or integrity record of a completed
// run that does not contradict itself. A signed attestation of the run and
// the event of another completed run lift it; a record of a run that did not
// complete, declared evidence, an invalid signature and another run that
// names two versions do not.
func TestTwoVersionsCapLifted(t *testing.T) {
	use := lineage.Policy{Trigger: lineage.TriggerUse}
	for _, c := range []struct {
		name string
		ev   lineage.Evidence
		want Status
	}{
		{"signed attestation", lineage.Evidence{Type: lineage.Execution, Ref: "att", Verification: lineage.SignatureValid}, Affected},
		{"integrity", lineage.Evidence{Type: lineage.Integrity, Ref: "att", Verification: lineage.SignatureValid, FromDigest: fmt.Sprintf("sha256:%064x", 1)}, Affected},
		{"another completed run", lineage.Evidence{Type: lineage.Execution, Ref: "R2", Verification: lineage.Unsigned}, Affected},
		{"a run that did not complete", lineage.Evidence{Type: lineage.Execution, Ref: "R2", Verification: lineage.Unsigned, Outcome: lineage.OutcomeFailed}, NeedsReview},
		{"declared", lineage.Evidence{Type: lineage.Declared, Verification: lineage.SignatureValid}, NeedsReview},
		{"invalid signature", lineage.Evidence{Type: lineage.Execution, Ref: "att", Verification: lineage.InvalidSignature}, NeedsReview},
	} {
		st, _ := twoVersionsStatuses(t, twoVersionsGraph(use, c.ev))
		if st["A"] != c.want || st["B"] != NeedsReview {
			t.Errorf("%s: statuses %v, want A %s", c.name, st, c.want)
		}
	}
	// R2 names A and B too: its record contradicts as well.
	g := twoVersionsGraph(use, lineage.Evidence{Type: lineage.Execution, Ref: "R2", Verification: lineage.Unsigned})
	g.Edges[1].Evidence = append(g.Edges[1].Evidence, lineage.Evidence{Type: lineage.Execution, Ref: "R2", Verification: lineage.Unsigned})
	if st, _ := twoVersionsStatuses(t, g); st["A"] != NeedsReview {
		t.Errorf("another run that names two versions lifted the cap: %v", st)
	}
	// The policy must count the lifting record: under require_verified an
	// unsigned run does not.
	if st, _ := twoVersionsStatuses(t, twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerUse, RequireVerified: true},
		lineage.Evidence{Type: lineage.Execution, Ref: "R2", Verification: lineage.Unsigned})); st["A"] == Affected {
		t.Errorf("a record the policy does not count lifted the cap: %v", st)
	}
}

// The input side: run R reads two versions of S. And to_datasets: when A
// is a version of S and of T, and R named A as T, R names one version of T
// and none of S twice, so nothing is capped; without the field A counts as
// named as each of its datasets (not recorded), so the cap applies.
func TestTwoVersionsSideAndDataset(t *testing.T) {
	use := lineage.Policy{Trigger: lineage.TriggerUse}
	g := twoVersionsGraph(use)
	// Input side: X derived from A and B by R.
	in := &lineage.Graph{Version: lineage.Version, Artifacts: g.Artifacts,
		Edges: []lineage.Edge{
			{From: "A", To: "X", Relation: "job", Evidence: g.Edges[0].Evidence},
			{From: "B", To: "X", Relation: "job", Evidence: g.Edges[1].Evidence},
		}}
	ix, issues := lineage.Build(in)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	p := use
	p.ID, p.Source = "p", "A"
	in.Policies = []lineage.Policy{p}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "A"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := findingList(rep.Results[0]); got != "X=needs_review" {
		t.Errorf("input side: %s", got)
	}

	for _, c := range []struct {
		name  string
		field []string
		want  Status
	}{
		{"named as T", []string{"T"}, Affected},
		{"named as S", []string{"S"}, NeedsReview},
		{"not recorded", nil, NeedsReview},
	} {
		g := twoVersionsGraph(use)
		g.Artifacts[1].Series = append(g.Artifacts[1].Series, lineage.Membership{Series: "T", Version: "9", Basis: lineage.BasisName, Source: lineage.SourceOpenLineage})
		g.Edges[0].Evidence[0].ToDatasets = c.field
		if st, _ := twoVersionsStatuses(t, g); st["A"] != c.want {
			t.Errorf("%s: A is %s, want %s", c.name, st["A"], c.want)
		}
	}
}

// Property 5 on random graphs: every edge with a kept OpenLineage record of
// a run that names two versions of one dataset at that end, and no counted
// execution or integrity record of a completed run that does not, is never
// affected. Checked against lineage.RunTwoVersions directly.
func TestPropertyTwoVersionsCap(t *testing.T) {
	capped := 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			return fmt.Sprint(issues)
		}
		p := c.g.Policies[0]
		series := lineage.SeriesByID(c.g.Artifacts)
		contradicts := func(e lineage.Edge, ev lineage.Evidence) bool {
			if !lineage.OpenLineageRecord(ev) || ev.Ref == "" {
				return false
			}
			for _, x := range lineage.RunTwoVersions(c.g) {
				if x.Run != ev.Ref {
					continue
				}
				id, field := e.To, ev.ToDatasets
				if x.Side == lineage.SideInput {
					id, field = e.From, ev.FromDatasets
				}
				// Without the field, each of the end's datasets (not
				// recorded, when there are several).
				named := field
				if len(named) == 0 {
					named = series[id]
				}
				if slices.Contains(x.Versions, id) && slices.Contains(named, x.Dataset) {
					return true
				}
			}
			return false
		}
		for _, e := range c.g.Edges {
			kept, _ := dropInvalid(e.Evidence)
			ek := e
			ek.Evidence = kept
			counted := countedEvidence(ix, ek, p, Options{})
			if !slices.ContainsFunc(kept, func(ev lineage.Evidence) bool { return contradicts(e, ev) }) ||
				slices.ContainsFunc(counted, func(ev lineage.Evidence) bool {
					return recordsRun(ev) && ev.Outcome == "" && !contradicts(e, ev)
				}) {
				continue
			}
			capped++
			if s, note := verdict(ix, e, p, Options{}); s == Affected {
				return fmt.Sprintf("%s is affected: %s", e.Key(), note)
			}
		}
		return ""
	})
	if capped == 0 && *propCases >= 400 {
		t.Errorf("no capped edge in %d cases", *propCases)
	}
	t.Logf("capped edges: %d", capped)
}

// Property 4 on graphs with runs that name two versions: removing one piece
// of evidence that is neither a measurement nor by_name, an OpenLineage
// record of such a run included, never adds a cleared artifact. Removing it
// can end the conflict, which lifts a cap elsewhere (the cap is not local),
// but the cap never blocks cleared, so lifting it gives affected at most.
func TestPropertyRemoveEvidenceTwoVersionsNeverAddsCleared(t *testing.T) {
	removedOL := 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		type pos struct{ e, v int }
		var cands []pos
		for i, e := range c.g.Edges {
			for j, ev := range e.Evidence {
				if ev.Type != lineage.Influence && !ev.ByName {
					cands = append(cands, pos{i, j})
				}
			}
		}
		if len(cands) == 0 {
			return ""
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		g := clone(t, c.g)
		p := cands[r.IntN(len(cands))]
		evs := g.Edges[p.e].Evidence
		removed := evs[p.v]
		if removed.Ref == "ol" {
			removedOL++
		}
		g.Edges[p.e].Evidence = append(evs[:p.v:p.v], evs[p.v+1:]...)
		after := propStatuses(t, g, c.event, ModeEvidence)
		if countCleared(after) > countCleared(before) {
			return fmt.Sprintf("removing %+v from %s: cleared %d -> %d", removed, g.Edges[p.e].Key(), countCleared(before), countCleared(after))
		}
		return ""
	})
	if removedOL == 0 && *propCases >= 400 {
		t.Errorf("no record of a run naming two versions removed in %d cases", *propCases)
	}
	t.Logf("records of a run naming two versions removed: %d", removedOL)
}

// conflicts: a fill that would make a run name a second version is
// predicted exactly. Run R reads table T by name and version V1 of T, and
// writes Q; run W2 writes V2, a version of T, from S. The version_unknown
// gap "R read V2" would, if confirmed, make R name V1 and V2 of T as its
// input: the two_versions cap keeps Q needs_review, so the gap settles
// nothing, as importing its fill shows.
func TestGapFillConflictsWithAVersion(t *testing.T) {
	art := func(id string, digest int, series ...lineage.Membership) lineage.Artifact {
		a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, Series: series}
		if digest > 0 {
			a.SetDigest(fmt.Sprintf("sha256:%064x", digest))
		}
		return a
	}
	of := func(v string) lineage.Membership {
		return lineage.Membership{Series: "T", Version: v, Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}
	}
	run := func(ref string, byName bool) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned, ByName: byName}}
	}
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{art("S", 1), art("T", 0), art("V1", 2, of("1")), art("V2", 3, of("2")), art("Q", 4)},
		Edges: []lineage.Edge{
			{From: "S", To: "V2", Relation: "job", Evidence: run("W2", false)},
			{From: "T", To: "Q", Relation: "job", Evidence: run("R", true)},
			{From: "V1", To: "Q", Relation: "job", Evidence: run("R", false)},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse}},
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}
	if st, _ := statusesOf(t, g, ev); st["Q"] != NeedsReview {
		t.Fatalf("before: %v", st)
	}
	gc := gapsOf(t, g, ev, 0)
	var vu *Gap
	for _, x := range gc.r.all {
		if x.Kind == GapVersionUnknown && x.table == "T" && x.version == "V2" {
			vu = x
		}
	}
	if vu == nil {
		t.Fatal("no version_unknown gap for R reading V2")
	}
	if vu.confirmed != 0 || len(vu.Findings) != 0 {
		t.Errorf("settles_if_confirmed %d %v, want 0", vu.confirmed, vu.Findings)
	}
	if st, _ := statusesOf(t, applyGaps(t, gc.a, g, []*Gap{vu}), ev); st["Q"] != NeedsReview {
		t.Errorf("filled graph: %v, want Q needs_review", st)
	}
}

// A version of two datasets the run names two versions of has one
// two_versions gap, whose action names both; its fill settles the version.
func TestTwoVersionsGapNamesEveryDataset(t *testing.T) {
	g := twoVersionsGraphOf(true, lineage.Policy{Trigger: lineage.TriggerUse})
	for i := range g.Artifacts {
		if a := &g.Artifacts[i]; a.ID != "X" {
			a.Series = append(a.Series, lineage.Membership{Series: "S2", Version: a.Series[0].Version, Basis: lineage.BasisName, Source: lineage.SourceOpenLineage})
		}
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "X"}
	gc := gapsOf(t, g, ev, 0)
	var gs []*Gap
	for _, x := range gc.r.all {
		if x.Kind == GapTwoVersions && x.named == "A" {
			gs = append(gs, x)
		}
	}
	if len(gs) != 1 {
		t.Fatalf("%d two_versions gaps of A, want 1", len(gs))
	}
	if want := "names more than one version of S and of S2 as its output"; !strings.Contains(gs[0].Action, want) {
		t.Errorf("action %q, want it to contain %q", gs[0].Action, want)
	}
	if st, _ := statusesOf(t, applyGaps(t, gc.a, g, gs), ev); st["A"] != Affected || st["B"] != NeedsReview {
		t.Errorf("filled graph: %v", st)
	}
}

// A version without a digest: its two_versions gap is not ranked, with the
// reason for its side, and a record of another run, of another job, on an
// edge of its own settles what the reason says.
func TestTwoVersionsNoDigestNotRanked(t *testing.T) {
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "X"}
	exec := func(ref string) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned}}
	}
	naOf := func(g *lineage.Graph, v string) string {
		for _, x := range gapsOf(t, g, ev, 0).r.all {
			if x.Kind == GapTwoVersions && x.named == v {
				return x.na
			}
		}
		return "no gap"
	}
	// Output: R names A and B of S as output; A has no digest. Run R2 of
	// job2 writes A: A settles.
	g := twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerUse})
	g.Artifacts[1].Digests = nil
	if na := naOf(g, "A"); na != "an attestation cannot name a version without a digest, and every event of the run names two versions; only a counted record of another completed run on this edge would lift it, or a record of another run that wrote it (another edge) would settle the version" {
		t.Errorf("output: reason %q", na)
	}
	g.Edges = append(g.Edges, lineage.Edge{From: "X", To: "A", Relation: "job2", Evidence: exec("R2")})
	if st, _ := statusesOf(t, g, ev); st["A"] != Affected || st["B"] != NeedsReview {
		t.Errorf("output, another run wrote A: %v", st)
	}
	// Input: R reads A and B of S and writes Q; A has no digest. Run R2 of
	// job2 reads A and writes the same output Q: Q settles.
	g = twoVersionsGraph(lineage.Policy{Trigger: lineage.TriggerUse})
	g.Artifacts[1].Digests = nil
	q := lineage.Artifact{ID: "Q", Kind: lineage.KindDataset}
	q.SetDigest(fmt.Sprintf("sha256:%064x", 99))
	g.Artifacts = append(g.Artifacts, q)
	g.Edges = []lineage.Edge{
		{From: "X", To: "A", Relation: "w", Evidence: exec("W1")},
		{From: "X", To: "B", Relation: "w", Evidence: exec("W2")},
		{From: "A", To: "Q", Relation: "job", Evidence: exec("R")},
		{From: "B", To: "Q", Relation: "job", Evidence: exec("R")},
	}
	if st, _ := statusesOf(t, g, ev); st["Q"] != NeedsReview {
		t.Fatalf("input, before: %v", st)
	}
	if na := naOf(g, "A"); na != "an attestation cannot name a version without a digest, and every event of the run names two versions; only a counted record of another completed run on this edge would lift it, or a record of another run that read it and wrote the same output (another edge) would settle that output" {
		t.Errorf("input: reason %q", na)
	}
	g.Edges = append(g.Edges, lineage.Edge{From: "A", To: "Q", Relation: "job2", Evidence: exec("R2")})
	if st, _ := statusesOf(t, g, ev); st["Q"] != Affected {
		t.Errorf("input, another run read A: %v", st)
	}
}
