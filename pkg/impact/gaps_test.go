package impact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// RFC 0002, acceptance criterion 1: for random graphs of up to 12 nodes with
// gaps of every kind, fill each gap in the graph itself, run Analyze again,
// and compare with what the ranking predicted.

// genLeverageCase is genCase with what makes gaps: records that share a run
// (ref), and tables with versions (table scope).
func genLeverageCase(r *rand.Rand) *propCase {
	c := genCase(r)
	g := c.g
	n := len(g.Artifacts)
	refs := []string{"", "r1", "r2", "r3"}
	for j := range g.Edges {
		e := &g.Edges[j]
		for k := range e.Evidence {
			ev := &e.Evidence[k]
			ev.Ref = refs[r.IntN(len(refs))]
			if ev.Type == lineage.Influence && ev.Ref != "" {
				ev.Ref = "report-" + ev.Ref
			}
		}
	}
	// A record with an invalid signature that names a digest-less input
	// without a digest, next to a measurement (invalid_by_name).
	for j := range g.Edges {
		e := &g.Edges[j]
		if artifact(g, e.From).Digest() == "" && slices.ContainsFunc(e.Evidence, func(ev lineage.Evidence) bool { return ev.Type == lineage.Influence }) && r.IntN(2) == 0 {
			e.Evidence = append(e.Evidence, lineage.Evidence{Type: lineage.Execution, Ref: refs[1+r.IntN(3)], ByName: true, Verification: lineage.InvalidSignature})
		}
	}
	// Tables with versions: T (no series) and one or two of its versions.
	// Sometimes T is a place, without a digest, with one version: the
	// attestation an unverified or not_accepted gap into T asks for names
	// that version (placeEdges).
	if n >= 3 && r.IntN(2) == 0 {
		t := 1 + r.IntN(n-1)
		g.Artifacts[t].Series = nil
		nv := 1 + r.IntN(2)
		if r.IntN(2) == 0 {
			nv = 1
			id := g.Artifacts[t].ID
			g.Artifacts[t].Digests = nil
			for j := range g.Edges {
				e := &g.Edges[j]
				var kept []lineage.Evidence
				for _, ev := range e.Evidence {
					if ev.Type == lineage.Integrity {
						if e.From == id {
							ev.FromDigest = ""
						}
						if e.To == id {
							ev.ToDigest = ""
						}
						if ev.FromDigest == "" && ev.ToDigest == "" {
							continue
						}
					}
					kept = append(kept, ev)
				}
				e.Evidence = kept
			}
		}
		vs := r.Perm(n)[:nv]
		if g.Artifacts[t].Digests == nil {
			// The version: another artifact, content with a digest.
			v := (t + 1 + r.IntN(n-1)) % n
			if len(g.Artifacts[v].Digests) == 0 {
				g.Artifacts[v].Digests = map[string]string{"sha256": fmt.Sprintf("%064x", v+1)}
			}
			vs = []int{v}
		}
		for k, v := range vs {
			if v == t {
				continue
			}
			g.Artifacts[v].Series = []lineage.Membership{{Series: g.Artifacts[t].ID, Version: fmt.Sprintf("v%d", k),
				Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		}
	}
	if r.IntN(3) == 0 {
		genTwoVersions(r, g)
	}
	return c
}

// genTwoVersions adds a run whose OpenLineage records name two or three
// versions of one dataset S as its output, or as an input (#126): edges
// into (out of) each version, with an unsigned execution record of run
// "ol" and, sometimes, to_datasets (from_datasets) naming S. Edges go
// forward, as genCase's do, so the graph stays acyclic.
func genTwoVersions(r *rand.Rand, g *lineage.Graph) {
	n := len(g.Artifacts)
	var free []int
	for i := 1; i < n; i++ {
		if len(g.Artifacts[i].Series) == 0 && !slices.ContainsFunc(g.Artifacts, func(a lineage.Artifact) bool {
			return slices.ContainsFunc(a.Series, func(m lineage.Membership) bool { return m.Series == g.Artifacts[i].ID })
		}) {
			free = append(free, i)
		}
	}
	if len(free) < 2 {
		return
	}
	r.Shuffle(len(free), func(i, j int) { free[i], free[j] = free[j], free[i] })
	vs := free[:2+r.IntN(min(2, len(free)-1))]
	input := r.IntN(2) == 0
	for k, v := range vs {
		a := &g.Artifacts[v]
		a.Series = []lineage.Membership{{Series: "S", Version: fmt.Sprintf("s%d", k), Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		if r.IntN(4) > 0 && a.Digest() == "" {
			a.SetDigest(fmt.Sprintf("sha256:%064x", 0x500+v))
		}
		// The other end: before v for an output, after it for an input.
		lo, hi := 0, v
		if input {
			lo, hi = v+1, n
		}
		if lo >= hi {
			continue
		}
		for range 1 + r.IntN(2) {
			o := lo + r.IntN(hi-lo)
			from, to := g.Artifacts[o].ID, a.ID
			if input {
				from, to = a.ID, g.Artifacts[o].ID
			}
			ev := lineage.Evidence{Type: lineage.Execution, Ref: "ol", Verification: lineage.Unsigned}
			if r.IntN(2) == 0 {
				if input {
					ev.FromDatasets = []string{"S"}
				} else {
					ev.ToDatasets = []string{"S"}
				}
			}
			j := slices.IndexFunc(g.Edges, func(e lineage.Edge) bool { return e.From == from && e.To == to })
			if j < 0 {
				g.Edges = append(g.Edges, lineage.Edge{From: from, To: to, Relation: "derived_from"})
				j = len(g.Edges) - 1
			}
			if !slices.ContainsFunc(g.Edges[j].Evidence, func(x lineage.Evidence) bool { return x.Ref == "ol" && x.Type == lineage.Execution }) {
				g.Edges[j].Evidence = append(g.Edges[j].Evidence, ev)
			}
		}
	}
}

type gapCase struct {
	ix  *lineage.Index
	rep *Report
	a   *gapAnalysis
	r   *GapReport
}

// gapTrust is the trust root the gap tests analyse with; nil but in
// TestPropertyGapLeverageScoped.
var gapTrust *trust.Root

// gapsOf analyses c and ranks its gaps; nil when the analysis has no
// needs_review finding.
func gapsOf(t *testing.T, g *lineage.Graph, ev lineage.Event, k int) *gapCase {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("generated graph is invalid: %v", issues)
	}
	rep, err := Analyze(ix, ev, Options{Trust: gapTrust})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Count(NeedsReview) == 0 {
		return nil
	}
	srcs := rep.Sources
	if srcs == nil {
		srcs = ix.Resolve(rep.Event.Target)
	}
	a := newGapAnalysis(ix, policySources(ix, rep.Results[0].Policy, rep.Event.Target, srcs), rep.Results[0], Options{Mode: ModeEvidence, Trust: gapTrust, target: rep.Event.Target})
	return &gapCase{ix: ix, rep: rep, a: a, r: a.report(k)}
}

// statusesOf analyses g, which must be valid; ok is false when it is not
// (a fill closed a cycle).
func statusesOf(t *testing.T, g *lineage.Graph, ev lineage.Event) (map[string]Status, bool) {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		return nil, false
	}
	rep, err := Analyze(ix, ev, Options{Trust: gapTrust})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Status{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f.Status
	}
	return out, true
}

// applyGaps returns g with the fills of S, as an import would add them:
// the version copies, the digests, then the records.
func applyGaps(t *testing.T, a *gapAnalysis, g0 *lineage.Graph, S []*Gap) *lineage.Graph {
	t.Helper()
	g := clone(t, g0)
	applyVersionFill(g, a, S)
	for j := range g.Edges {
		jj := j
		if j >= len(a.edges) {
			jj = -1
		}
		g.Edges[j] = a.fillEdge(g.Edges[j], jj, S)
	}
	return g
}

// applyRefute returns g with the record that refutes x.
func applyRefute(t *testing.T, a *gapAnalysis, g0 *lineage.Graph, x *Gap) *lineage.Graph {
	g := clone(t, g0)
	for _, j := range x.edges {
		g.Edges[j] = a.refuteEdge(j, x)
	}
	return g
}

// applyNegative returns g as it would be if the answer to confirm-only gap
// x were no: the edges with no record outside the gap are gone, and a
// version is no longer one of the table's.
func applyNegative(t *testing.T, x *Gap, g0 *lineage.Graph) *lineage.Graph {
	g := clone(t, g0)
	var edges []lineage.Edge
	for j, e := range g.Edges {
		if !slices.Contains(x.nec, j) {
			edges = append(edges, e)
		}
	}
	g.Edges = edges
	if x.Kind == GapVersionUnknown {
		for i := range g.Artifacts {
			if g.Artifacts[i].ID == x.version {
				g.Artifacts[i].Series = slices.DeleteFunc(g.Artifacts[i].Series, func(m lineage.Membership) bool { return m.Series == x.table })
			}
		}
	}
	return g
}

func needsReview(s map[string]Status) []string {
	var out []string
	for id, st := range s {
		if st == NeedsReview {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func sorted(xs []string) []string {
	out := slices.Clone(xs)
	sort.Strings(out)
	return out
}

func TestPropertyGapLeverageExhaustive(t *testing.T) {
	var stats [3]int
	forEachCase(t, leverageCheck(&stats, nil))
	t.Logf("checked: %d confirmations, %d refutations, %d either-way counts", stats[0], stats[1], stats[2])
}

// TestPropertyGapLeverageScoped is TestPropertyGapLeverageExhaustive with a
// trust root whose keys have scopes (RFC 0004), half the policies requiring
// verified evidence: records out of scope are unverified gaps, and an
// out_of_scope measurement may keep an edge from clearing.
func TestPropertyGapLeverageScoped(t *testing.T) {
	var stats [3]int
	forEachCase(t, leverageCheck(&stats, func(t *testing.T, r *rand.Rand, c *propCase) {
		if r.IntN(2) == 0 {
			c.g.Policies[0].RequireVerified = true
		}
		for i := range c.g.Edges {
			for j := range c.g.Edges[i].Evidence {
				if ev := &c.g.Edges[i].Evidence[j]; ev.Type == lineage.Execution && r.IntN(2) == 0 {
					ev.Builder = []string{"b1", "b2"}[r.IntN(2)]
				}
			}
		}
		gapTrust, _ = scopeRoots(t, map[string]map[string]any{"k1": genScope(r), "k2": genScope(r)})
	}))
	gapTrust = nil
	t.Logf("checked: %d confirmations, %d refutations, %d either-way counts", stats[0], stats[1], stats[2])
}

// leverageCheck fills each gap of a generated case in the graph itself and
// compares what Analyze gives with what the ranking predicted; prep, when
// set, changes the case first.
func leverageCheck(stats *[3]int, prep func(t *testing.T, r *rand.Rand, c *propCase)) func(t *testing.T, r *rand.Rand, c0 *propCase) string {
	return func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		if prep != nil {
			prep(t, r, c)
		}
		return checkLeverage(t, stats, c)
	}
}

// checkLeverage fills each gap of c in the graph itself and compares what
// Analyze gives with what the ranking predicted.
func checkLeverage(t *testing.T, stats *[3]int, c *propCase) string {
	defer func(c int) { gapListCap = c }(gapListCap)
	gapListCap = 1 << 30
	gc := gapsOf(t, c.g, c.event, 0)
	if gc == nil {
		return ""
	}
	before, _ := statusesOf(t, c.g, c.event)
	nr := needsReview(before)
	if gc.r.NeedsReview != len(nr) {
		return fmt.Sprintf("findings_needs_review %d, analysis has %d", gc.r.NeedsReview, len(nr))
	}
	// #142: a by_name gap is left out only when the version_unknown gap it
	// repeats predicts at least what it would: analysed with it raised, the
	// by_name gap settles if confirmed a subset of what that gap settles.
	if len(gc.r.repeated) > 0 {
		gapKeepRepeats = true
		kc := gapsOf(t, c.g, c.event, 0)
		gapKeepRepeats = false
		byKey := map[string]*Gap{}
		for _, g := range gc.r.all {
			byKey[g.key] = g
		}
		for _, x := range gc.r.repeated {
			var bn *Gap
			for _, g := range kc.r.all {
				if g.key == x.key {
					bn = g
				}
			}
			if bn == nil || bn.group == nil {
				continue // not ranked if raised (a cycle): it predicts nothing
			}
			vu := byKey[string(GapVersionUnknown)+"\x00v\x00"+x.input+"\x00"+bn.group.id]
			if vu == nil {
				return fmt.Sprintf("by_name %q left out, no version_unknown gap of its version", x.key)
			}
			for _, f := range bn.Findings {
				if !slices.Contains(vu.Findings, f) {
					return fmt.Sprintf("by_name %q left out: it settles %v if confirmed, version_unknown %q settles %v", x.key, bn.Findings, vu.key, vu.Findings)
				}
			}
		}
	}
	// #142: a by_name gap whose group sits on a version in the graph is not
	// raised next to the version_unknown gap of that version that copies
	// both its records, the run's read and the writer's write.
	for _, x := range gc.r.all {
		if x.Kind != GapByName || x.group == nil || !x.group.existing {
			continue
		}
		for _, y := range gc.r.all {
			if y.Kind == GapVersionUnknown && y.na == "" && y.table == x.input && y.version == x.group.id && y.records["run\x00"+x.ref] && y.records["run\x00"+x.group.writer] {
				return fmt.Sprintf("by_name %q repeats version_unknown %q", x.key, y.key)
			}
		}
	}
	eitherOf := map[string][]*Gap{}
	for _, g := range gc.r.all {
		var confirmed []string
		affected := map[string]bool{}
		if g.Kind.confirms() {
			after, ok := statusesOf(t, applyGaps(t, gc.a, c.g, []*Gap{g}), c.event)
			if !ok {
				return fmt.Sprintf("%s: the fill makes the graph invalid", g.key)
			}
			for _, f := range nr {
				if s, ok := after[f]; !ok || s != NeedsReview {
					confirmed = append(confirmed, f)
					if s == Affected {
						affected[f] = true
					}
				}
			}
			if g.confirmed != len(confirmed) || !slices.Equal(sorted(g.Findings), confirmed) {
				return fmt.Sprintf("%s %q: settles_if_confirmed %d %v, filled graph %v", g.Kind, g.key, g.confirmed, g.Findings, confirmed)
			}
			stats[0]++
		}
		if g.Kind.refutes() {
			after, _ := statusesOf(t, applyRefute(t, gc.a, c.g, g), c.event)
			var refuted []string
			for _, f := range nr {
				if s, ok := after[f]; !ok || s == Cleared {
					refuted = append(refuted, f)
				}
			}
			if g.refuted != len(refuted) || !slices.Equal(sorted(g.FindingsIfRefuted), refuted) {
				return fmt.Sprintf("%s %q: settles_if_refuted %d %v, refuted graph %v", g.Kind, g.key, g.refuted, g.FindingsIfRefuted, refuted)
			}
			stats[1]++
		}
		if g.Kind.eitherWay() {
			after, _ := statusesOf(t, applyNegative(t, g, c.g), c.event)
			var either []string
			for _, f := range confirmed {
				if s, ok := after[f]; !ok || s == Cleared {
					either = append(either, f)
					if affected[f] {
						eitherOf[f] = append(eitherOf[f], g)
					}
				}
			}
			if g.either != len(either) {
				return fmt.Sprintf("%s %q: settles_either_way %d, filled and negated graphs give %v", g.Kind, g.key, g.either, either)
			}
			stats[2]++
		}
	}
	// RFC 0002 §3.2: a finding that becomes affected is settled either
	// way by one gap at most. Two questions about the same records (by_name
	// and unverified of one run) stand on the same support and count as
	// one; two gaps in series can each clear it. A two_versions gap asks
	// about the run's records of one version, on every edge where they
	// are the only records: any other gap necessary on one of those
	// edges (one of the whole run, not_accepted of the edge) asks about
	// the same records, and the two stand on the same support too. A
	// by_name gap whose group sits on a version in the graph asks what the
	// version_unknown gap of that version asks (#142): it is not raised,
	// and would count as the same question.
	for f, gs := range eitherOf {
		var ids []string
		for _, g := range gs {
			ids = append(ids, fmt.Sprint(g.nec, g.table, g.version))
		}
		if ids = slices.Compact(sorted(ids)); len(ids) <= 1 {
			continue
		}
		for _, x := range gs {
			for _, y := range gs {
				same := fmt.Sprint(x.nec, x.table, x.version) == fmt.Sprint(y.nec, y.table, y.version) ||
					x.Kind == GapByName && x.group != nil && x.group.existing && y.Kind == GapVersionUnknown && y.table == x.input && y.version == x.group.id ||
					y.Kind == GapByName && y.group != nil && y.group.existing && x.Kind == GapVersionUnknown && x.table == y.input && x.version == y.group.id
				nested := (x.Kind == GapTwoVersions || y.Kind == GapTwoVersions) &&
					slices.ContainsFunc(x.nec, func(j int) bool { return slices.Contains(y.nec, j) })
				if !same && !nested {
					return fmt.Sprintf("%s is settled either way by %d gaps: %q", f, len(ids), ids)
				}
			}
		}
	}
	return ""
}

// The sparse passes give what the dense ones give: every number, finding
// and the suggestion. Most generated support graphs only go forward; in the
// others the sparse must pass goes by components (TestMustPassSparseDense
// has more of them, with cycles).
func TestPropertyGapPassesSparseDense(t *testing.T) {
	forward := 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		sparse := gapsOf(t, c.g, c.event, 3)
		if sparse == nil {
			return ""
		}
		if !sparse.a.supBack {
			forward++
		}
		denseGapPasses = true
		dense := gapsOf(t, c.g, c.event, 3)
		denseGapPasses = false
		js, _ := json.Marshal(sparse.r)
		jd, _ := json.Marshal(dense.r)
		if string(js) != string(jd) {
			return fmt.Sprintf("sparse passes\n%s\ndense passes\n%s", js, jd)
		}
		return ""
	})
	t.Logf("%d cases with a forward support graph", forward)
}

// Every kind turns up in the generated cases, so the exhaustive test covers
// each of them.
func TestPropertyGapKindsCovered(t *testing.T) {
	seen := map[GapKind]int{}
	groups, groupsSettle := 0, 0
	reach, na := map[GapKind]int{}, map[GapKind]int{}
	reachSettle, groupsOnVersion, twoSettle := 0, 0, 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		if gc := gapsOf(t, c.g, c.event, 0); gc != nil {
			for _, g := range gc.r.all {
				seen[g.Kind]++
				if g.Kind == GapTwoVersions && g.confirmed > 0 {
					twoSettle++
				}
				if len(g.reach) > 0 {
					reach[g.Kind]++
					if g.confirmed > 0 {
						reachSettle++
					}
				}
				if g.na != "" {
					na[g.Kind]++
				}
				if g.group != nil && g.group.existing {
					groupsOnVersion++
				}
				if g.group != nil {
					groups++
					if g.confirmed > 0 {
						groupsSettle++
					}
				}
			}
		}
		return ""
	})
	// by_name gaps with the group a fill by import needs, some settling
	// something, so that the exhaustive test checks the group's model.
	if (groups == 0 || groupsSettle == 0) && *propCases >= 400 {
		t.Errorf("by_name groups: %d, %d settling something, in %d cases", groups, groupsSettle, *propCases)
	}
	if reachSettle == 0 && *propCases >= 4000 {
		t.Errorf("no gap reaching a version settles anything in %d cases", *propCases)
	}
	t.Logf("by_name groups: %d (%d on a version in the graph), %d settling something; reaching a version: %v, %d settling something; not ranked: %v", groups, groupsOnVersion, groupsSettle, reach, reachSettle, na)
	for _, k := range []GapKind{GapByName, GapIncompleteRun, GapUnverified, GapNotAccepted, GapVersionUnknown,
		GapInfluenceMissing, GapInfluenceClose, GapInvalidByName, GapTwoVersions} {
		if seen[k] == 0 && *propCases >= 400 {
			t.Errorf("no %s gap in %d cases", k, *propCases)
		}
	}
	if (na[GapTwoVersions] == seen[GapTwoVersions] || twoSettle == 0) && *propCases >= 4000 {
		t.Errorf("two_versions: %d gaps, %d not ranked, %d settling something, in %d cases", seen[GapTwoVersions], na[GapTwoVersions], twoSettle, *propCases)
	}
	t.Logf("gaps by kind: %v; two_versions settling something: %d", seen, twoSettle)
}

// Filling every gap found on a needs_review edge makes it affected or
// cleared: the gaps
// found are all that stand between the edge and a certain verdict. Two
// exceptions: an invalid_by_name gap can only refute, and when the policy
// counts neither execution nor integrity evidence no record can bind the
// input or record a completed run, so by_name and incomplete_run have no
// fill. Nor is there one when the gap's own records are of a type the
// policy does not count, or when the policy accepts no record the edge can
// have (integrity evidence needs a digest).
func TestPropertyGapsExplainEdges(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		gc := gapsOf(t, c.g, c.event, 0)
		if gc == nil {
			return ""
		}
		a := gc.a
		for j, v := range a.verd {
			if v != NeedsReview {
				continue
			}
			var S []*Gap
			for _, id := range a.touch[j] {
				if g := a.gaps[id]; g.Kind.confirms() {
					S = append(S, g)
				}
			}
			got := a.verdictWith(a.edgeUnder(j, S), S)
			// A by_name or incomplete_run fill copies the run's own record:
			// it counts only when the policy counts that record's type.
			uncounted := func(g *Gap) bool {
				for _, ev := range a.edges[j].Evidence {
					capping := ev.Verification != lineage.InvalidSignature &&
						((g.Kind == GapByName && ev.ByName) || (g.Kind == GapIncompleteRun && ev.Outcome != ""))
					if g.matches(ev, j) && capping && a.p.Accepts(ev.Type) {
						return false
					}
				}
				return true
			}
			noFill := func(g *Gap) bool {
				return len(a.fillEdge(a.edges[j], j, []*Gap{g}).Evidence) == len(a.edges[j].Evidence)
			}
			// Into a place, no fill signs a run's record (an attestation
			// names its output by digest): one left unsigned may still cap
			// the edge, as a record of a failed run does.
			unsignable := a.intoPlace(a.edges[j]) && slices.ContainsFunc(a.edgeUnder(j, S).Evidence, func(ev lineage.Evidence) bool {
				return ev.Type != lineage.Influence && effective(ev, a.opt.Trust, a.p) != lineage.SignatureValid
			})
			if got != NeedsReview || unsignable || slices.ContainsFunc(a.touch[j], func(id int32) bool {
				g := a.gaps[id]
				return g.Kind == GapInvalidByName || noFill(g) || ((g.Kind == GapByName || g.Kind == GapIncompleteRun) && uncounted(g))
			}) {
				continue
			}
			_, note := verdict(a.ix, a.edgeUnder(j, S), a.p, a.opt)
			return fmt.Sprintf("edge %s needs review (%s) and stays %v with all %d of its gaps filled: %s", a.edges[j].Key(), a.noteOf(j), got, len(S), note)
		}
		return ""
	})
}

func (a *gapAnalysis) noteOf(j int) string {
	_, note := verdict(a.ix, a.edges[j], a.p, a.opt)
	return note
}

// RFC 0002, acceptance criterion 3: the greedy combination against the best
// one found by enumeration, for k ≤ 3. The greedy count must be what the
// filled graph gives; how far it is from the best is recorded, not tuned. The
// best is over the ranked gaps, the only ones greedy may choose, as in
// TestGreedyMeasure.
func TestPropertyGapGreedy(t *testing.T) {
	var cases, worse, lost int
	forEachCase(t, func(t *testing.T, r *rand.Rand, c0 *propCase) string {
		c := genLeverageCase(r)
		gc := gapsOf(t, c.g, c.event, 3)
		if gc == nil {
			return ""
		}
		a := gc.a
		var conf []*Gap
		for _, g := range a.gaps {
			if g.Kind.confirms() && g.na == "" {
				conf = append(conf, g)
			}
		}
		if len(conf) > 14 {
			return ""
		}
		before, _ := statusesOf(t, c.g, c.event)
		nr := needsReview(before)
		settles := func(S []*Gap) (int, bool) {
			after, ok := statusesOf(t, applyGaps(t, a, c.g, S), c.event)
			n := 0
			for _, f := range nr {
				if after[f] == Affected {
					n++
				}
			}
			return n, ok
		}
		sug, got := a.greedy(3)
		n, ok := settles(sug)
		if !ok {
			return "" // the chosen version fills close a cycle together
		}
		if n != got {
			return fmt.Sprintf("greedy %d gaps settle %d by the model, %d in the filled graph", len(sug), got, n)
		}
		best := 0
		for i := range conf {
			for j := i; j < len(conf); j++ {
				for k := j; k < len(conf); k++ {
					S := uniqGaps(conf[i], conf[j], conf[k])
					if m, ok := settles(S); ok && m > best {
						best = m
					}
				}
			}
		}
		if len(conf) > 0 {
			cases++
		}
		if got > best {
			return fmt.Sprintf("greedy settles %d, more than the best combination %d", got, best)
		}
		if got < best {
			worse++
			lost += best - got
		}
		return ""
	})
	t.Logf("greedy k=3 below the best combination in %d of %d cases, %d findings in all", worse, cases, lost)
}

func uniqGaps(gs ...*Gap) []*Gap {
	var out []*Gap
	for _, g := range gs {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}

// chain is S → A → B, each edge recorded by one unsigned run, under a
// policy that requires verified evidence.
func chain(t *testing.T, byName bool) (*lineage.Index, *Report) {
	t.Helper()
	g := &lineage.Graph{Version: lineage.Version,
		// A and B are content, with a digest: an attestation can name them.
		Artifacts: []lineage.Artifact{{ID: "S", Kind: lineage.KindDataset},
			{ID: "A", Kind: lineage.KindDataset, Digests: map[string]string{"sha256": strings.Repeat("a", 64)}},
			{ID: "B", Kind: lineage.KindModel, Digests: map[string]string{"sha256": strings.Repeat("b", 64)}}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "airflow://x/job1", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run-1", Verification: lineage.Unsigned, ByName: byName}}},
			{From: "A", To: "B", Relation: "airflow://x/job2", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "run-2", Verification: lineage.Unsigned}}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse, RequireVerified: true}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return ix, rep
}

func TestRankGapsRanksAndSuggests(t *testing.T) {
	ix, rep := chain(t, false)
	r := RankGaps(ix, rep, Options{}, 3)[0]
	if r == nil || r.NeedsReview != 2 || len(r.Ranked) != 2 {
		t.Fatalf("report %+v", r)
	}
	// run-1 settles A, and B through A once run-2 is signed too: alone, A.
	first, second := r.Ranked[0], r.Ranked[1]
	if first.Kind != GapUnverified || first.At.Run != "run-1" || *first.IfConfirmed != 1 || *first.EitherWay != 1 ||
		first.IfRefuted != nil || !slices.Equal(first.Findings, []string{"A"}) || first.At.Step != "airflow://x/job1" {
		t.Errorf("first %+v", first)
	}
	if second.At.Run != "run-2" || *second.IfConfirmed != 0 || *second.EitherWay != 0 || second.inSuggestion != true {
		t.Errorf("second %+v", second)
	}
	if s := r.Suggestion; s == nil || s.K != 3 || !slices.Equal(s.Gaps, []int{0, 1}) || s.Settles != 2 || s.Method != SuggestAll {
		t.Errorf("suggestion %+v", r.Suggestion)
	}
	if !strings.Contains(first.Action, "sign an attestation of run run-1") {
		t.Errorf("action %q", first.Action)
	}
}

// Two unsigned runs in series settle nothing alone: greedy does not find
// the pair, and says so in Limits. The input of the first is named without
// a digest, and is the source itself, which no run wrote: that by_name gap
// is not ranked.
func TestRankGapsSeriesGreedyMisses(t *testing.T) {
	ix, rep := chain(t, true)
	r := RankGaps(ix, rep, Options{}, 3)[0]
	if r.Suggestion != nil || len(r.Ranked) != 0 || r.NoLeverage != 2 {
		t.Fatalf("report %+v", r)
	}
	if len(r.NotRanked) != 1 || r.NotRanked[0].Kind != GapByName || r.NotRanked[0].Reason != naNoWriter {
		t.Errorf("not ranked %+v", r.NotRanked)
	}
	if !slices.ContainsFunc(r.Limits, func(l string) bool { return strings.Contains(l, "when gaps help only together") }) {
		t.Error("limits do not say greedy misses pairs")
	}
}

func TestRankGapsNone(t *testing.T) {
	ix, rep := chain(t, false)
	if r := RankGaps(ix, rep, Options{Mode: ModeAncestry}, 3); r[0] != nil {
		t.Error("ancestry mode ranked gaps")
	}
	kr, err := Analyze(ix, lineage.Event{Type: lineage.KeyRevoked, Target: "k1"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r := RankGaps(ix, kr, Options{}, 3); len(r) != 1 || r[0] != nil {
		t.Error("key_revoked ranked gaps")
	}
	ix.Graph.Policies[0].RequireVerified = false
	ok, _ := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if r := RankGaps(ix, ok, Options{}, 3); r[0] != nil {
		t.Error("ranked gaps without needs_review findings")
	}
}

// liftGraph: an influence policy, and for each i a table Ti that run-i
// wrote from Ui (affected) and, named without a digest, from Pi
// (needs_review), and its one version Vi, followed by depth[i] more
// artifacts. Ui -> Vi is recorded by a run that failed; Pi -> Vi is
// measured above the threshold. Recording that run-i wrote Vi settles Vi
// and what follows, and lowers Pi -> Vi, which the by-name record then
// caps: the fill is analysed on a copy.
func liftGraph(t *testing.T, depth []int) (*lineage.Index, *Report) {
	t.Helper()
	dig := func(id string) map[string]string {
		h := sha256.Sum256([]byte(id))
		return map[string]string{"sha256": hex.EncodeToString(h[:])}
	}
	high := 0.9
	m := lineage.Evidence{Type: lineage.Influence, Method: "tracin", Score: &high, Signer: "k1", Verification: lineage.SignatureValid}
	run := func(ref string, byName bool, o lineage.Outcome) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned, ByName: byName, Outcome: o}
	}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: "S", Kind: lineage.KindDataset, Digests: dig("S")}},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}}
	edge := func(from, to string, evs ...lineage.Evidence) {
		g.Edges = append(g.Edges, lineage.Edge{From: from, To: to, Relation: "r", Evidence: evs})
	}
	for i, d := range depth {
		u, p, tab, v := fmt.Sprintf("U%d", i), fmt.Sprintf("P%d", i), fmt.Sprintf("T%d", i), fmt.Sprintf("V%d", i)
		ref := fmt.Sprintf("run-%d", i)
		for _, id := range []string{u, p} {
			g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: id, Kind: lineage.KindDataset, Digests: dig(id)})
		}
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: tab, Kind: lineage.KindDataset},
			lineage.Artifact{ID: v, Kind: lineage.KindDataset, Digests: dig(v), Series: []lineage.Membership{{Series: tab, Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}})
		edge("S", u, m)
		edge("S", p, run("read-"+p, false, ""))
		edge(u, tab, run(ref, false, ""))
		edge(p, tab, run(ref, true, ""))
		edge(u, v, run("old-"+ref, false, lineage.OutcomeFailed), m)
		edge(p, v, m)
		prev := v
		for k := range d {
			w := fmt.Sprintf("W%d-%d", i, k)
			g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: w, Kind: lineage.KindDataset, Digests: dig(w)})
			edge(prev, w, m)
			prev = w
		}
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return ix, rep
}

// -gaps-exact: the gaps analysed on copies are chosen by their upper bound
// (findings reachable from their edges), then by key; the others are not
// ranked, with their action, and are not in the suggestion. Those kept
// have the numbers they have without a limit.
func TestRankGapsExactLimit(t *testing.T) {
	notRanked := func(r *GapReport) (out []NotRankedGap) { // the by_name gaps of the Pi are not ranked either
		for _, n := range r.NotRanked {
			if n.Kind == GapVersionUnknown {
				out = append(out, n)
			}
		}
		return out
	}
	ix, rep := liftGraph(t, []int{0, 2, 1})
	full := RankGapsN(ix, rep, Options{}, 3, 100)[0]
	want := map[string]int{"run-0": 1, "run-1": 3, "run-2": 2}
	got := map[string]int{}
	for _, g := range full.Ranked {
		if g.Kind == GapVersionUnknown {
			got[g.At.Run] = *g.IfConfirmed
		} else {
			t.Logf("also ranked: %s at %+v", g.Kind, g.At)
		}
	}
	if !maps.Equal(got, want) || len(notRanked(full)) != 0 {
		t.Fatalf("no limit: ranked %v, not ranked %+v", got, full.NotRanked)
	}
	for _, tc := range []struct {
		limit int
		kept  []string
	}{{3, []string{"run-0", "run-1", "run-2"}}, {2, []string{"run-1", "run-2"}}, {1, []string{"run-1"}}, {0, nil}} {
		r := RankGapsN(ix, rep, Options{}, 3, tc.limit)[0]
		var kept []string
		for _, g := range r.Ranked {
			if g.Kind != GapVersionUnknown {
				continue
			}
			kept = append(kept, g.At.Run)
			if *g.IfConfirmed != want[g.At.Run] {
				t.Errorf("limit %d: %s settles %d, %d without a limit", tc.limit, g.At.Run, *g.IfConfirmed, want[g.At.Run])
			}
		}
		slices.Sort(kept)
		if !slices.Equal(kept, tc.kept) || r.ExactLimit != tc.limit {
			t.Errorf("limit %d: ranked %v, want %v (exact_limit %d)", tc.limit, kept, tc.kept, r.ExactLimit)
		}
		if len(notRanked(r)) != 3-len(tc.kept) {
			t.Errorf("limit %d: not ranked %+v", tc.limit, r.NotRanked)
		}
		for _, n := range notRanked(r) {
			if n.Reason != naTooCostly || n.Action == "" || slices.Contains(tc.kept, n.At.Run) {
				t.Errorf("limit %d: not ranked %+v", tc.limit, n)
			}
		}
		if r.Suggestion != nil {
			for _, i := range r.Suggestion.Gaps {
				if x := r.Ranked[i]; x.Kind == GapVersionUnknown && !slices.Contains(tc.kept, x.At.Run) {
					t.Errorf("limit %d: suggestion has %s", tc.limit, r.Ranked[i].At.Run)
				}
			}
		}
	}
	// Equal bounds: by key.
	ix, rep = liftGraph(t, []int{1, 1, 1})
	r := RankGapsN(ix, rep, Options{}, 3, 1)[0]
	var kept []string
	for _, g := range r.Ranked {
		if g.Kind == GapVersionUnknown {
			kept = append(kept, g.At.Run)
		}
	}
	if !slices.Equal(kept, []string{"run-0"}) {
		t.Errorf("tie: ranked %v", kept)
	}
}

// The default limit depends on the graph's size only.
func TestGapsExactDefault(t *testing.T) {
	for _, c := range []struct{ size, want int }{
		{0, 8}, {156_250, 8}, {156_251, 7}, {250_000, 5}, {500_000, 2}, {625_001, 1}, {1_250_000, 1}, {1_250_001, 0}, {2_500_000, 0},
	} {
		if got := gapsExactFor(c.size); got != c.want {
			t.Errorf("size %d: %d, want %d", c.size, got, c.want)
		}
	}
	ix, rep := liftGraph(t, []int{0, 2, 1})
	if r := RankGaps(ix, rep, Options{}, 3)[0]; r.ExactLimit != 8 || r.ExactLimitSource != ExactLimitGraphSize {
		t.Errorf("default: %d, %q", r.ExactLimit, r.ExactLimitSource)
	}
	if r := RankGapsN(ix, rep, Options{}, 3, 1)[0]; r.ExactLimit != 1 || r.ExactLimitSource != ExactLimitFlag {
		t.Errorf("set: %d, %q", r.ExactLimit, r.ExactLimitSource)
	}
}

// The same graph gives the same report, whatever the machine: nothing in
// the ranking depends on time or on the number of CPUs.
func TestRankGapsDeterministic(t *testing.T) {
	ix, rep := liftGraph(t, []int{0, 2, 1, 1, 3})
	var want []byte
	for _, procs := range []int{1, 2, 8} {
		prev := runtime.GOMAXPROCS(procs)
		for _, limit := range []int{-1, 0, 2} {
			got, err := json.Marshal(RankGapsN(ix, rep, Options{}, 3, limit))
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, byte(limit+'0'))
			if procs == 1 {
				want = append(want, got...)
				continue
			}
			if !bytes.Contains(want, got) {
				t.Errorf("GOMAXPROCS %d, limit %d: report differs", procs, limit)
			}
		}
		runtime.GOMAXPROCS(prev)
	}
}
