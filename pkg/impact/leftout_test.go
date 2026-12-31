package impact

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// addUncertain adds to c random edges in either direction whose records all
// name the input without a digest or are of runs that did not complete, some
// measured, some with an invalid signature, and makes some artifacts versions
// of others; then it splits the edges as an import does.
func addUncertain(r *rand.Rand, c *propCase) {
	g := c.g
	n := len(g.Artifacts)
	for i := range g.Artifacts {
		// A version of an artifact that is not one itself: table scope.
		if k := r.IntN(n); r.IntN(4) == 0 && k != i && len(g.Artifacts[k].Series) == 0 &&
			!slices.ContainsFunc(g.Artifacts, func(a lineage.Artifact) bool { return a.InSeries(g.Artifacts[i].ID) }) {
			g.Artifacts[i].Series = []lineage.Membership{{Series: g.Artifacts[k].ID, Version: fmt.Sprint(i), Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}}
		}
	}
	for k := 1 + r.IntN(4); k > 0; k-- {
		from, to := r.IntN(n), r.IntN(n)
		if from == to {
			continue
		}
		e := lineage.Edge{From: g.Artifacts[from].ID, To: g.Artifacts[to].ID, Relation: fmt.Sprintf("uncertain%d", k)}
		for m := 1 + r.IntN(2); m > 0; m-- {
			ev := lineage.Evidence{Type: lineage.Execution, Ref: fmt.Sprintf("u%d", r.IntN(3)), Verification: lineage.Unsigned, Outcome: lineage.OutcomeFailed}
			if r.IntN(2) == 0 {
				ev = lineage.Evidence{Type: lineage.Execution, Ref: fmt.Sprintf("a%d", m), Source: "a.json", Verification: propVerifs[r.IntN(len(propVerifs))], ByName: true}
			}
			e.Evidence = append(e.Evidence, ev)
		}
		if r.IntN(2) == 0 {
			s := float64(r.IntN(11)) / 10
			e.Evidence = append(e.Evidence, lineage.Evidence{Type: lineage.Influence, Ref: "m", Method: propMethods[0], Score: &s})
		}
		g.Edges = append(g.Edges, e)
	}
	lineage.SplitUncertain(g)
}

// refStatuses is the definition: the best path over every recorded edge, each
// as strong as its weakest edge, with table scope, iterated until nothing
// changes.
func refStatuses(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) map[string]Status {
	status, isSrc, scope := map[string]Status{}, map[string]bool{}, map[string]bool{}
	sure := sureSources(ix, srcs, opt)
	for _, s := range srcs {
		status[s], isSrc[s] = Affected, true
	}
	for t := range tableRoots(ix, srcs, sure) {
		scope[t] = true
	}
	for changed := true; changed; {
		changed = false
		raise := func(id string, s Status) {
			if old, ok := status[id]; !isSrc[id] && (!ok || s > old) {
				status[id], changed = s, true
			}
		}
		for j, e := range ix.Graph.RecordedEdges() {
			if s, ok := status[e.From]; ok {
				v, _ := recordedVerdict(ix, j, p, opt)
				raise(e.To, min(s, v))
			}
			if scope[e.From] && !sure[e.To] {
				raise(e.To, NeedsReview)
				if !scope[e.To] {
					scope[e.To], changed = true, true
				}
			}
		}
		// A source that is not sure and that a step reaches brings in its
		// tables and versions too, as any artifact that needs review does.
		at := map[string]scopeRoot{}
		for id := range scope {
			at[id] = scopeRoot{kind: scopeEventOnVersion}
		}
		for id := range reachedRoots(ix, isSrc, sure, at, status) {
			if !scope[id] {
				scope[id], changed = true, true
			}
		}
	}
	return status
}

// refSources is the definition of the findings on sources, for an event on
// target: source src has more than one digest or version, and a recorded
// step leads to it from a source, from what the statuses reach, or
// from a table whose version is not known; or its own table is reached, also
// when that is a source and, by this definition, a finding (in sources). The
// step counts as affected in ancestry mode only, from what is affected.
func refSources(ix *lineage.Index, src string, srcs []string, status, sources map[string]Status, opt Options) (Status, bool) {
	a, _ := ix.Artifact(src)
	keys := len(a.Digests)
	for _, m := range a.Series {
		if m.Version != "" {
			keys++
		}
	}
	best, found := NeedsReview, false
	if keys < 2 {
		return best, false
	}
	isSrc := map[string]bool{}
	for _, s := range srcs {
		isSrc[s] = true
	}
	roots := map[string]scopeRoot{}
	sure := sureSources(ix, srcs, opt)
	for t := range tableRoots(ix, srcs, sure) {
		roots[t] = scopeRoot{}
	}
	for n := -1; n != len(roots); {
		n = len(roots)
		roots = reachedRoots(ix, isSrc, sure, roots, status)
	}
	for _, e := range ix.Graph.RecordedEdges() {
		if e.To != src {
			continue
		}
		_, scoped := roots[e.From]
		if s, ok := status[e.From]; ok && s >= NeedsReview || scoped {
			found = true
			if ok && s == Affected && opt.Mode == ModeAncestry {
				best = Affected
			}
		}
	}
	for _, m := range a.Series {
		if t, ok := ix.Artifact(m.Series); ok && len(t.Series) == 0 && !isSrc[m.Series] {
			if s, ok := status[m.Series]; ok && s >= NeedsReview {
				found = true
			}
		}
		if _, ok := sources[m.Series]; ok {
			found = true
		}
	}
	return best, found
}

// TestPropertyLeftOutStatuses: with edges left out for a cycle, the statuses
// are those of the definition, no artifact repeats on a path (but for a path
// that ends at the scope root it starts from), consecutive hops meet or
// start at a version or table, and the weakest hop gives the status.
func TestPropertyLeftOutStatuses(t *testing.T) {
	leftOut, onSource := 0, 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		addUncertain(r, c)
		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			return fmt.Sprintf("invalid graph: %v", issues)
		}
		if len(c.g.LeftOutEdges) > 0 {
			leftOut++
		}
		for _, mode := range []Mode{ModeEvidence, ModeAncestry} {
			opt := Options{Mode: mode}
			rep, err := Analyze(ix, c.event, opt)
			if err != nil {
				return err.Error()
			}
			res := rep.Results[0]
			srcs := ix.Resolve(c.event.Target)
			opt.target = c.event.Target
			want := refStatuses(ix, srcs, res.Policy, opt)
			// The sources: each a finding by its own definition, or none.
			sources := map[string]Status{}
			for n := -1; n != len(sources); {
				n = len(sources)
				for _, src := range srcs {
					if s, ok := refSources(ix, src, srcs, want, sources, opt); ok {
						sources[src] = s
					}
				}
			}
			onSource += len(sources)
			for _, src := range srcs {
				delete(want, src)
			}
			maps.Copy(want, sources)
			if len(res.Findings) != len(want) {
				return fmt.Sprintf("%s: %d findings from %v, want %d", mode, len(res.Findings), srcs, len(want))
			}
			for _, f := range res.Findings {
				if f.Status != want[f.Artifact] {
					return fmt.Sprintf("%s: %s is %s, want %s", mode, f.Artifact, f.Status, want[f.Artifact])
				}
				if len(c.g.LeftOutEdges) == 0 {
					continue
				}
				weakest, seen, at := Affected, map[string]bool{f.Source(): true}, f.Source()
				path := f.Path()
				for i, h := range path {
					weakest = min(weakest, h.Verdict)
					j, _ := h.EdgeIndex()
					e, left := c.g.RecordedEdge(j)
					if e.From != at || e.Key() != h.Edge {
						return fmt.Sprintf("%s: path of %s does not join: %v", mode, f.Artifact, path)
					}
					if at = e.To; slices.Contains(srcs, f.Artifact) && i == len(path)-1 && at != f.Artifact {
						at = f.Artifact // the path to its table, which reaches it
					}
					if seen[at] && !(i == len(path)-1 && at == f.Source()) {
						return fmt.Sprintf("%s: %s twice on the path of %s: %v", mode, at, f.Artifact, path)
					}
					seen[at] = true
					if left && (!strings.Contains(h.Note, leftOutNote) != (mode == ModeAncestry) || mode == ModeEvidence && h.Verdict > NeedsReview) {
						return fmt.Sprintf("%s: hop over a left out edge: %+v", mode, h)
					}
				}
				if at != f.Artifact || weakest != f.Status {
					return fmt.Sprintf("%s: path of %s (%s) ends at %s with weakest %s: %v", mode, f.Artifact, f.Status, at, weakest, path)
				}
			}
			for i, g := range RankGaps(ix, rep, opt, 5) {
				if g == nil || len(c.g.LeftOutEdges) == 0 {
					continue
				}
				if len(g.Ranked) > 0 || g.Suggestion != nil || g.NoLeverage > 0 {
					return fmt.Sprintf("result %d: gaps ranked on a graph with left out edges: %+v", i, g)
				}
			}
		}
		return ""
	})
	if leftOut < *propCases/4 {
		t.Errorf("only %d of %d graphs have left out edges", leftOut, *propCases)
	}
	if onSource < *propCases/40 {
		t.Errorf("only %d findings on a source in %d graphs", onSource, *propCases)
	}
}

// TestPropertyCyclicPassAgrees: on graphs without left out edges, the pass
// for graphs that have them gives the statuses of the topological one.
func TestPropertyCyclicPassAgrees(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		addUncertain(r, c)
		c.g.LeftOutEdges = nil
		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			return fmt.Sprintf("invalid graph: %v", issues)
		}
		srcs := ix.Resolve("N00")
		isSrc, init := map[string]bool{}, map[string]scopeRoot{}
		for _, s := range srcs {
			isSrc[s] = true
		}
		p, opt := c.g.Policies[0], Options{Mode: ModeEvidence, target: "N00"}
		sure := sureSources(ix, srcs, opt)
		for table, on := range tableRoots(ix, srcs, sure) {
			init[table] = scopeRoot{kind: scopeEventOnVersion, table: table, on: on}
		}
		_, roots, got, _ := propagateCyclic(ix, srcs, isSrc, sure, init, p, opt)
		_, wantRoots, want, _ := propagateFixed(ix, srcs, p, opt)
		if fmt.Sprint(got) != fmt.Sprint(want) || !sameRoots(roots, wantRoots) {
			return fmt.Sprintf("statuses %v, want %v; roots %v, want %v", got, want, roots, wantRoots)
		}
		return ""
	})
}

func leftOutGraph(byName lineage.Evidence, score float64) *lineage.Graph {
	sure := lineage.Evidence{Type: lineage.Execution, Ref: "s", Verification: lineage.Unsigned}
	low := 0.1
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "a", Kind: lineage.KindDataset}, {ID: "b", Kind: lineage.KindModel}, {ID: "c", Kind: lineage.KindModel}},
		Edges: []lineage.Edge{{From: "b", To: "a", Relation: "r", Evidence: []lineage.Evidence{sure}},
			{From: "b", To: "c", Relation: "r", Evidence: []lineage.Evidence{sure, {Type: lineage.Influence, Method: "tracin", Score: &low}}}},
		LeftOutEdges: []lineage.Edge{{From: "a", To: "b", Relation: "r", Evidence: []lineage.Evidence{byName, {Type: lineage.Influence, Method: "tracin", Score: &score}}}},
		Policies:     []lineage.Policy{{ID: "p", Source: "a", Trigger: lineage.TriggerInfluence, Threshold: 0.5, ClearMargin: 0.1}}}
}

// TestLeftOutEdgeNeverAffected: a left out edge gives needs_review at most,
// also when its by_name record has an invalid signature, which sets no cap
// of its own, and a measurement is above the threshold. A cleared artifact
// past the edge says so.
func TestLeftOutEdgeNeverAffected(t *testing.T) {
	g := leftOutGraph(lineage.Evidence{Type: lineage.Execution, Ref: "n", Verification: lineage.InvalidSignature, ByName: true}, 0.9)
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "a"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := rep.Results[0].Findings
	if len(fs) != 2 || fs[0].Artifact != "b" || fs[0].Status != NeedsReview || fs[1].Artifact != "c" || fs[1].Status != Cleared {
		t.Fatalf("findings %+v", fs)
	}
	if !strings.Contains(fs[1].Caveat, leftOutCaveat) {
		t.Errorf("caveat %q", fs[1].Caveat)
	}
	r := RankGaps(ix, rep, Options{}, 3)[0]
	if !r.LeftOut || len(r.Ranked) != 0 {
		t.Errorf("gaps %+v", r)
	}
}

// TestLeftOutLongChain: neither the split nor the propagation recurses, and
// both are linear.
func TestLeftOutLongChain(t *testing.T) {
	const n = 20000
	failed := lineage.Evidence{Type: lineage.Execution, Ref: "f", Verification: lineage.Unsigned, Outcome: lineage.OutcomeFailed}
	g := &lineage.Graph{Version: lineage.Version}
	for i := range n {
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: fmt.Sprintf("n%06d", i), Kind: lineage.KindDataset})
		g.Edges = append(g.Edges, lineage.Edge{From: fmt.Sprintf("n%06d", i), To: fmt.Sprintf("n%06d", (i+1)%n), Relation: "r", Evidence: []lineage.Evidence{failed}})
	}
	if out := lineage.SplitUncertain(g); len(out) != n {
		t.Fatalf("%d edges left out, want %d", len(out), n)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues[0])
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "n000000"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Count(NeedsReview); c != n-1 {
		t.Errorf("%d needs_review, want %d", c, n-1)
	}
}

// TestPropertyLeavesOut: leavesOut, which looks only at the edges near the
// ones a fill adds, agrees with the split of the whole graph.
func TestPropertyLeavesOut(t *testing.T) {
	yes, no := 0, 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		addUncertain(r, c)
		c.g.LeftOutEdges = nil
		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			return fmt.Sprintf("invalid graph: %v", issues)
		}
		rep, err := Analyze(ix, c.event, Options{})
		if err != nil {
			return err.Error()
		}
		a := newGapAnalysis(ix, ix.Resolve(c.event.Target), rep.Results[0], Options{target: c.event.Target})
		ids := []string{"new1", "new2"} // content the graph does not have
		for _, art := range c.g.Artifacts {
			ids = append(ids, art.ID)
		}
		for range 10 {
			var es []lineage.Edge
			for range 1 + r.IntN(4) {
				ev := lineage.Evidence{Type: lineage.Execution, Ref: "f", Verification: lineage.Unsigned}
				if r.IntN(3) == 0 {
					ev.Outcome = lineage.OutcomeFailed
				}
				es = append(es, lineage.Edge{From: ids[r.IntN(len(ids))], To: ids[r.IntN(len(ids))], Relation: "fill", Evidence: []lineage.Evidence{ev}})
			}
			want := lineage.UncertainOnCycle(slices.Concat(c.g.Edges, es))
			if got := a.leavesOut(es); got != want {
				return fmt.Sprintf("leavesOut %v, want %v: adding %+v", got, want, es)
			}
			if want {
				yes++
			} else {
				no++
			}
		}
		return ""
	})
	if yes < *propCases || no < *propCases {
		t.Errorf("%d fills leave edges out, %d do not: too few of one", yes, no)
	}
}

// TestPropertyRemoveEvidenceLeftOutNeverAddsCleared: property 4 of
// docs/properties.md on graphs with edges left out for a cycle.
func TestPropertyRemoveEvidenceLeftOutNeverAddsCleared(t *testing.T) {
	onLeftOut, cleared := 0, 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		addUncertain(r, c)
		if len(c.g.LeftOutEdges) == 0 {
			return ""
		}
		type pos struct{ e, v int } // v -1: all the evidence of the edge
		var cands []pos
		for i, e := range c.g.RecordedEdges() {
			left := i >= len(c.g.Edges)
			if !left {
				cands = append(cands, pos{i, -1})
			}
			records := 0
			for _, ev := range e.Evidence {
				if ev.Type != lineage.Influence {
					records++
				}
			}
			for v, ev := range e.Evidence {
				// Without a record a left out edge is refused.
				if ev.Type != lineage.Influence && !ev.ByName && (!left || records > 1) {
					cands = append(cands, pos{i, v})
				}
			}
		}
		if len(cands) == 0 {
			return ""
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		if countCleared(before) > 0 {
			cleared++
		}
		for _, p := range cands {
			g := clone(t, c.g)
			e, left := g.RecordedEdge(p.e)
			if left {
				onLeftOut++
			}
			if p.v < 0 {
				e.Evidence = nil
			} else {
				e.Evidence = slices.Delete(e.Evidence, p.v, p.v+1)
			}
			after := propStatuses(t, g, c.event, ModeEvidence)
			for id, s := range after {
				if s == Cleared && before[id] != Cleared {
					return fmt.Sprintf("removing evidence %d of %s clears %s (was %s)", p.v, e.Key(), id, before[id])
				}
			}
		}
		return ""
	})
	if onLeftOut == 0 || cleared == 0 {
		t.Errorf("%d removals from left out edges, %d graphs with cleared artifacts", onLeftOut, cleared)
	}
}

// TestLeftOutEdgeClearedNote: a left out edge that its measurement clears
// does not say needs_review at most.
func TestLeftOutEdgeClearedNote(t *testing.T) {
	g := leftOutGraph(lineage.Evidence{Type: lineage.Execution, Ref: "f", Verification: lineage.Unsigned, Outcome: lineage.OutcomeFailed}, 0.1)
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "a"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fs := rep.Results[0].Findings
	i := slices.IndexFunc(fs, func(f Finding) bool { return f.Artifact == "b" })
	if i < 0 {
		t.Fatalf("findings %+v", fs)
	}
	if f, note := fs[i], fs[i].Reason(); f.Status != Cleared || !strings.Contains(note, leftOutNote) || strings.Contains(note, "needs_review at most") {
		t.Errorf("%s %s: %s", f.Artifact, f.Status, note)
	}
}
