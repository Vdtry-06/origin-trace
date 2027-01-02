package impact

// Gap leverage (docs/rfc/0002-gap-leverage.md): name each uncertainty the
// analysis of one event already has as a gap, and count, for each gap, the
// needs_review findings that filling it would settle.
//
// The model follows impact's own rules, so that the numbers are exact (the
// property tests fill each gap in the graph and run Analyze again):
//
//   - an artifact is affected exactly when a path of affected edges leads to
//     it from a source: table scope only ever raises a status to
//     needs_review. So "affected if g is confirmed" is reachability over the
//     edges that are affected once g's fill is added (L⁺), counted 64 gaps
//     at a time with one word per artifact;
//   - an artifact is reached (needs_review or affected) exactly when the
//     support graph reaches it: edges whose verdict is needs_review or
//     affected, and table scope, which reaches everything derived from a
//     scope root whatever the edges say. A gap is a label on the support it
//     stands on, and "every path to f passes g" is g ∈ must(f), with
//     must(v) = ∩ over v's support in-edges (u, labels) of must(u) ∪ labels.
//     This intersection is the label form of dominance: unlike a dominator
//     tree it is exact when one gap (the signature of one run) labels many
//     edges, which do not share a node. It costs the same as L⁺, 64 gaps per
//     pass.
//
// Settles if refuted (L⁻) is |NR ∩ must| over the labels a recorded refutation
// removes; settles either way (L±) is |NR ∩ C ∩ must| over the labels of the
// support a negative answer would take away. Each finding is in L± of at most
// one gap (RFC 0002 §3.2, lemma); a test checks it.

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// GapKind names an uncertainty impact already reports (RFC 0002, §2.2).
type GapKind string

// The gap kinds, each raised by a rule of the analysis.
const (
	// GapByName: input X of run R is named without a digest (the by_name cap).
	GapByName GapKind = "by_name"
	// GapIncompleteRun: the edge is recorded only by runs that did not complete.
	GapIncompleteRun GapKind = "incomplete_run"
	// GapUnverified: the policy requires verified evidence and the records of
	// run R (or report R) are not valid: unsigned, failing verification, or
	// signed by a trusted key or identity outside its scope (out_of_scope,
	// RFC 0004). The fill is a record of R signed by a key the trust root
	// trusts for it.
	GapUnverified GapKind = "unverified"
	// GapNotAccepted: the edge has no evidence of a type the policy accepts.
	GapNotAccepted GapKind = "not_accepted"
	// GapVersionUnknown: table scope; which version of a table a step wrote
	// or read is not known.
	GapVersionUnknown GapKind = "version_unknown"
	// GapInfluenceMissing: influence trigger, and no accepted measurement.
	GapInfluenceMissing GapKind = "influence_missing"
	// GapInfluenceClose: influence trigger, every counted measurement is
	// below the threshold, and a measurement on the edge keeps it from
	// clearing: one too close to the threshold, or one that doubt names.
	// Never ranked: import removes no measurement, so none can clear it.
	GapInfluenceClose GapKind = "influence_close"
	// GapInvalidByName: a measurement would clear the edge, but a record
	// with an invalid signature names the input without a digest.
	GapInvalidByName GapKind = "invalid_by_name"
	// GapTwoVersions: run R names two or more versions of a dataset as its
	// output (or input), so its records of this version are needs_review at
	// most (#126). The fill is a signed attestation of R that lists the
	// version by digest, with the other end of each of R's edges at it.
	GapTwoVersions GapKind = "two_versions"
	// GapSeveralKeys: every measurement would clear the edge, but it may be
	// of something else: an end has more than one digest, version or earlier
	// ID (severalKeys), or the policy may not be about what the event names
	// (otherKeyPolicy). Never ranked: import takes no key away.
	GapSeveralKeys GapKind = "several_keys"
)

// confirms reports whether a fill of this kind can make its part of a path
// propagate. An invalid_by_name fill lets a measurement clear the edge: it
// can only refute.
func (k GapKind) confirms() bool { return k != GapInvalidByName }

// refutes reports whether a record added today can show that a path does not
// go through the gap: only a measurement below the threshold blocks an edge.
// Import adds records next to existing ones and never replaces one, so for
// the other kinds a refuting record changes nothing.
func (k GapKind) refutes() bool {
	return k == GapInfluenceMissing || k == GapInfluenceClose || k == GapInvalidByName || k == GapSeveralKeys
}

// eitherWay reports whether settles_either_way is given: for the kinds that
// can only confirm. A measurement can be inconclusive (still too close), so
// for influence kinds it is not given (RFC 0002 §3.4).
func (k GapKind) eitherWay() bool { return k.confirms() && !k.refutes() }

// GapAt says where a gap sits: the fields that apply to its kind.
type GapAt struct {
	Run      string `json:"run,omitempty"`
	Step     string `json:"step,omitempty"`
	Input    string `json:"input,omitempty"`
	Edge     string `json:"edge,omitempty"`
	Artifact string `json:"artifact,omitempty"`
	Version  string `json:"version,omitempty"`
	// WrittenBy: by_name, the run that wrote the input.
	WrittenBy string `json:"written_by,omitempty"`
}

// Gap is one gap of an event, with what filling it would settle. A count is
// nil when it does not apply to the kind.
type Gap struct {
	Kind   GapKind `json:"gap"`
	At     GapAt   `json:"at"`
	Action string  `json:"action"`
	// IfConfirmed: needs_review findings that get a certain verdict once the
	// record the gap asks for is imported: affected, or, under an influence
	// trigger, cleared when the record lets an existing measurement count.
	IfConfirmed *int `json:"settles_if_confirmed"`
	// IfRefuted: needs_review findings that become cleared or unreached once
	// a record refuting the gap is imported.
	IfRefuted *int `json:"settles_if_refuted"`
	// EitherWay: needs_review findings that depend on this gap alone: they
	// are settled if it is confirmed, and every path to them passes it.
	EitherWay *int `json:"settles_either_way"`
	// Findings settled if confirmed, and if refuted; at most gapListCap each.
	Findings          []string `json:"findings"`
	FindingsIfRefuted []string `json:"findings_if_refuted,omitempty"`

	key            string
	id             int
	ref            string          // ref-level kinds: the records' ref
	edge           int             // edge-level kinds, and ref-level kinds whose records have no ref; else -1
	input          string          // by_name
	table, version string          // version_unknown
	side, dataset  string          // two_versions: lineage.SideOutput or SideInput, and the first dataset
	datasets       []string        // two_versions: every dataset the run names two versions of, v among them
	named          string          // two_versions: the version
	records        map[string]bool // version_unknown: the records it copies, by run ID or edge
	virt           []int           // version_unknown, two_versions: indices into gapAnalysis.virt
	adds           [][2]int        // the ends of the edges its fill adds, those into a source too (which virt has not)
	edges          []int           // the edges its fill changes, ascending
	nec            []int           // confirm-only: edges with no record outside the gap
	group          *nameGroup      // by_name: the two records its fill needs
	repeats        bool            // by_name: the version_unknown gap of its group's version and run asks the same question; not raised
	reach          []string        // unverified, not_accepted: "place\x00version" its record names instead of the place
	na             string          // not ranked: why
	confirmed      int
	refuted        int
	either         int
	inSuggestion   bool
	blocks         bool // its confirming record clears some edge (labelEdge)
	exactKept      bool // its fill is analysed on copies, within the limit
}

// GapReport is the ranking for one policy result.
type GapReport struct {
	NeedsReview int `json:"findings_needs_review"`
	// Ranked lists the gaps that settle at least one finding, most settled
	// first (settles_either_way, then settles_if_confirmed, then
	// settles_if_refuted).
	Ranked []Gap `json:"ranked"`
	// NoLeverage counts the gaps found on the event's paths that settle no
	// finding on their own and are not in the suggestion.
	NoLeverage int `json:"no_leverage"`
	// NoLeverageGaps lists them, when Options.ListNoLeverage is set.
	NoLeverageGaps []Gap `json:"-"`
	// NotRanked lists the gaps found whose fill no import gives today, or
	// gives in a way the ranking cannot name, with the reason: they get no
	// numbers.
	NotRanked []NotRankedGap `json:"not_ranked,omitempty"`
	// ExactLimit is how many gaps whose fill had to be analysed on a copy
	// of the graph the ranking analysed at most (audit -gaps-exact); the
	// others are not ranked, as too costly.
	ExactLimit int `json:"exact_limit"`
	// ExactLimitSource says where ExactLimit comes from: ExactLimitGraphSize
	// (the default) or ExactLimitFlag (audit -gaps-exact).
	ExactLimitSource string      `json:"exact_limit_source"`
	Suggestion       *Suggestion `json:"suggestion,omitempty"`
	Limits           []string    `json:"limits"`

	// LeftOut: the graph has edges left out, so no gap is ranked
	// (naLeftOut), and LeftOutWhy says why (lineage.LeftOutWhy). Unpredicted: a gap's fill would leave edges out
	// (naLeftOutFill). For the reports' text.
	LeftOut     bool   `json:"-"`
	LeftOutWhy  string `json:"-"`
	Unpredicted bool   `json:"-"`

	all      []*Gap // every gap found, ranked or not (tests)
	repeated []*Gap // the by_name gaps not raised, as repeating a version_unknown gap (tests)
}

// NotRankedGap is a gap the report does not rank, and why.
type NotRankedGap struct {
	Kind   GapKind `json:"gap"`
	At     GapAt   `json:"at"`
	Reason string  `json:"reason"`
	// Action: for a gap too costly to predict, what fills it.
	Action string `json:"action,omitempty"`
}

// Methods of a Suggestion.
const (
	// SuggestGreedy: at each step, the gap that settles the most further
	// findings if confirmed. Choosing the best k gaps is NP-hard
	// (RFC 0002 §4), and greedy has no bound.
	SuggestGreedy = "greedy"
	// SuggestAll: there were at most k gaps to fill, and the suggestion
	// settles at least as many findings as filling all of them.
	SuggestAll = "all_gaps"
)

// Suggestion is a combination of at most K gaps to fill together.
type Suggestion struct {
	K int `json:"k"`
	// Gaps are indices into Ranked, in the order they were chosen.
	Gaps    []int  `json:"gaps"`
	Settles int    `json:"settles"`
	Method  string `json:"method"` // SuggestGreedy or SuggestAll
}

// gapListCap bounds the findings listed per gap; the counts are exact.
var gapListCap = 20

// GapLimits are the limits stated with every ranking.
var GapLimits = []string{
	"settles_if_confirmed counts the needs_review findings that get a certain verdict once the record the gap asks for is imported: affected, or, under an influence trigger, cleared when that record lets an existing measurement below the threshold count",
	"a fill by import can only confirm: import adds records next to the existing ones and never replaces one, so a record saying the path does not go through the gap leaves the existing record, and the verdict, as they are; for version_unknown too: an event that names another version of the table adds that version, while the run's earlier record still names the table, so what derives from it stays needs_review; settles_if_refuted is given only where an added record can show it today: an influence measurement below the threshold clears the edge (influence_missing). A measurement already on the edge that keeps it from clearing stays there, so influence_close is not ranked, nor is influence_missing on such an edge; nor does any measurement clear an edge with an end that has more than one digest, version or earlier ID (several_keys)",
	"settles_either_way counts the findings that depend on the gap alone: confirmed, they are settled; every path to them passes the gap, so a refutation, once one can be recorded, would leave them unreached; not given for influence gaps, whose fill can be inconclusive",
	"the suggestion is greedy: each step takes the gap that settles the most further findings, so when gaps help only together (two runs in series, for example) it can settle far fewer findings than the best combination, or none; with at most k gaps to fill, filling all of them is compared too; choosing the best k gaps is NP-hard; it counts the findings that become affected",
	"the counts predict what the next impact run says after the fill; that run decides, and its verdicts are about the records, not about the world",
}

// RankGaps ranks the gaps of each policy result of rep, the report Analyze
// returned for ix and opt: one GapReport per result, nil for a result
// without needs_review findings, and all nil for key_revoked events and in
// ancestry mode. k is the size of the greedy suggestion; 0 or 1 gives none.
// The default of audit -gaps-exact: how many gaps whose fill must be
// analysed on a copy of the graph the ranking analyses at most. A copy
// costs about ten times impact, which grows with the artifacts and edges
// of the graph; so the default is the largest N, at most GapsExactMax,
// with N × (artifacts + edges) at most GapsExactBudget, down to 0. On the
// 4-CPU runner of the bench workflow a gap analysed on a copy cost about
// 17.6 µs per artifact or edge, so the copies take at most about 22 s, and
// the whole ranking, with its passes, about 30 s at the size where N is 1.
// It depends on the graph only: the same graph gets the same limit, and
// the same report, on any machine.
const (
	GapsExactMax    = 8
	GapsExactBudget = 1_250_000
)

// Sources of the limit, in GapReport.ExactLimitSource.
const (
	ExactLimitGraphSize = "graph_size" // the default for the graph's size
	ExactLimitFlag      = "flag"       // set by audit -gaps-exact
)

// DefaultGapsExact returns the default limit for the graph of ix.
func DefaultGapsExact(ix *lineage.Index) int {
	return gapsExactFor(len(ix.Graph.Artifacts) + len(ix.Graph.Edges))
}

func gapsExactFor(size int) int {
	if size <= 0 {
		return GapsExactMax
	}
	return min(GapsExactMax, GapsExactBudget/size)
}

// RankGaps is RankGapsN with the default limit for the graph's size.
func RankGaps(ix *lineage.Index, rep *Report, opt Options, k int) []*GapReport {
	return RankGapsN(ix, rep, opt, k, -1)
}

// RankGapsN ranks the gaps of each policy result with needs_review
// findings, and suggests k of them together. A fill the passes cannot
// count (it lowers an edge, or raises a cleared one into an artifact the
// event does not reach) is analysed by impact on a copy of the graph; at
// most exact such gaps are, chosen by a cheap upper bound of what they can
// settle, then by key. The others are not ranked, as too costly. A
// negative exact means the default for the graph's size
// (DefaultGapsExact).
func RankGapsN(ix *lineage.Index, rep *Report, opt Options, k, exact int) []*GapReport {
	source := ExactLimitFlag
	if exact < 0 {
		exact, source = DefaultGapsExact(ix), ExactLimitGraphSize
	}
	out := make([]*GapReport, len(rep.Results))
	if opt.Mode == "" {
		opt.Mode = ModeEvidence
	}
	if rep.Event.Type == lineage.KeyRevoked || opt.Mode != ModeEvidence {
		return out
	}
	sources := rep.Sources
	if sources == nil {
		sources = ix.Resolve(rep.Event.Target)
	}
	for i, res := range rep.Results {
		if res.Count(NeedsReview) == 0 {
			continue
		}
		srcs := res.srcs
		if srcs == nil {
			srcs = policySources(ix, res.Policy, rep.Event.Target, sources)
		}
		opt.target = rep.Event.Target
		opt.notCleared = otherKeyPolicy(ix, srcs, res.Policy, opt.target)
		opt.looseSources = cmp.Or(rep.twoSpellings, looseSources(ix, srcs, res.Policy, opt.target))
		a := newGapAnalysis(ix, srcs, res, opt)
		a.exactLimit = exact
		out[i] = a.report(k)
		out[i].ExactLimitSource = source
	}
	return out
}

// gapAnalysis holds one policy result's support graph. Artifacts are
// numbered by their position in ix.Order(); support node 2i is "artifact i
// is reached" and 2i+1 "artifact i carries table scope" (it derives from a
// scope root, or is one).
//
// A source that is itself a finding (sourceFindings) has two positions: its
// own, as a source, and one after every artifact of ix.Order(), for the
// finding. That one has no edges in or out, only support: it is reached when
// one of the source's steps is taken, and it is never affected. Table scope
// passes through a source that is not a sure one (sureSources), at its own
// position. No gap is raised for it, nor for a table it brings in.
type gapAnalysis struct {
	ix       *lineage.Index
	p        lineage.Policy
	opt      Options
	order    []string // ix.Order(), then the sources that are findings
	arts     int      // how many of order are ix.Order()
	pos      map[string]int
	srcAt    map[string]int // by source: the position of its finding
	noDigest []bool         // artifact i has no digest: a place or table (intoPlace)
	// exactLimit bounds the gaps analysed on copies (RankGapsN); -1, as
	// newGapAnalysis leaves it (tests), for no limit.
	exactLimit int
	isSrc      []bool
	sure       map[string]bool // sureSources
	r0         []bool          // affected; sources included
	reach      []bool          // needs_review or affected; sources included
	rt         []bool          // carries table scope
	nr         []int           // needs_review findings, by position, in report order
	verd       []Status
	edges      []lineage.Edge
	uncertain  bool // an edge of edges is uncertain (lineage.Uncertain)
	gaps       []*Gap
	byKey      map[string]*Gap
	touch      [][]int32 // per edge: gaps whose fill changes it
	nec        [][]int32 // per edge: confirm-only gaps every record of it belongs to
	virt       []virtEdge
	vin        [][]int32 // per artifact: new virtual edges into it
	sup        [][]supIn // per support node: support in-edges
	back       bool      // some virtual edge goes against ix.Order()
	tail       []int32   // per edge: position of From
	head       []int32   // per edge: position of To
	inE        [][]int   // per artifact: its in-edges
	bit        []uint64  // per gap: its bit in the chunk mustPass works on
	outE       [][]int   // per artifact: its out-edges

	// The must pass, built on first use (prepareMust).
	supOut  [][]int32   // per support node: the nodes it has support edges to
	supBack bool        // some support edge does not go forward (n → m, m <= n)
	comps   *components // the order of the must pass when supBack; nil when nodes go in order
	labelAt [][]int32   // per gap: the support nodes with an in-edge it labels
	blockAt [][]int32   // per gap: the support nodes with an in-edge it blocks
	mustBuf [2][]uint64 // must, block
	mustT   [2][]int32
	nrRank  []int // per artifact: its place in nr, -1 if not needs_review

	// named: the versions each run's OpenLineage records name, by run,
	// side and dataset (lineage.NamedVersions), built on first use.
	named map[lineage.RunDataset][]string

	// failed: the records the last check did not confirm, by the ends of
	// their edge, built on first use (failedChecks).
	failed map[[2]string][]failedCheck
}

// denseGapPasses makes the passes visit every node (tests compare).
var denseGapPasses = false

// virtEdge is an edge a version_unknown fill adds: the run that wrote the
// table wrote the version (X → version), or the run that read the table
// read the version (version → Y). When the graph has that edge already,
// the copies are added to it (existing >= 0).
type virtEdge struct {
	gap      int32
	from, to int
	existing int
	edge     lineage.Edge
	// chain, when set, replaces edge: the artifact the fill adds between
	// from and to (a by_name group's version), as the two edges through it.
	chain []lineage.Edge
}

// supIn is a support in-edge. labels: the gaps whose negative answer
// (confirm-only kinds) or recorded refutation (the others) removes it;
// blocks: the gaps whose confirming record clears it (an existing
// measurement then counts).
type supIn struct {
	from   int32
	labels []int32
	blocks []int32
}

const unreached Status = -1

func newGapAnalysis(ix *lineage.Index, srcs []string, res PolicyResult, opt Options) *gapAnalysis {
	order := slices.Clip(ix.Order())
	pos := make(map[string]int, len(order))
	for i, id := range order {
		pos[id] = i
	}
	srcAt := map[string]int{} // source -> the position of its finding
	source := make(map[string]bool, len(srcs))
	for _, s := range srcs {
		source[s] = true
	}
	for _, f := range res.Findings {
		if source[f.Artifact] {
			srcAt[f.Artifact] = len(order)
			order = append(order, f.Artifact)
		}
	}
	arts := len(pos)
	n := len(order)
	a := &gapAnalysis{ix: ix, p: res.Policy, opt: opt, order: order, arts: arts, pos: pos, srcAt: srcAt, exactLimit: -1,
		isSrc: make([]bool, n), r0: make([]bool, n), reach: make([]bool, n), rt: make([]bool, n),
		edges: ix.Graph.Edges, uncertain: lineage.HasUncertain(ix.Graph), byKey: map[string]*Gap{}}
	a.tail, a.head, a.inE = make([]int32, len(a.edges)), make([]int32, len(a.edges)), make([][]int, n)
	for j := range a.edges {
		a.tail[j], a.head[j] = int32(a.pos[a.edges[j].From]), int32(a.pos[a.edges[j].To])
	}
	a.outE = make([][]int, n)
	for i, id := range order[:arts] {
		a.inE[i], a.outE[i] = ix.InEdgeIndices(id), ix.OutEdgeIndices(id)
	}
	for _, f := range res.Findings {
		i, src := srcAt[f.Artifact]
		if !src {
			i = pos[f.Artifact]
		}
		a.reach[i] = f.Status >= NeedsReview
		a.r0[i] = f.Status == Affected
		if f.Status == NeedsReview {
			a.nr = append(a.nr, i)
		}
	}
	for _, s := range srcs {
		i := a.pos[s]
		a.isSrc[i], a.reach[i], a.r0[i] = true, true, true
	}
	a.sure = sureSources(ix, srcs, opt)
	a.noDigest = make([]bool, n)
	for i, id := range a.order {
		art, _ := ix.Artifact(id)
		a.noDigest[i] = !slices.ContainsFunc(lineage.AcceptedDigestAlgorithms, func(alg string) bool { _, ok := art.Digests[alg]; return ok })
	}
	a.verd = make([]Status, len(a.edges))
	a.touch = make([][]int32, len(a.edges))
	a.nec = make([][]int32, len(a.edges))
	a.sup = make([][]supIn, 2*n)
	a.vin = make([][]int32, n)

	a.scope(srcs)
	// Verdicts of the edges that leave what the event reaches or what
	// carries scope; no other edge is on a path.
	for j := range a.edges {
		a.verd[j] = unreached
		u, v := a.pos[a.edges[j].From], a.pos[a.edges[j].To]
		if !a.isSrc[v] && (a.reach[u] || a.rt[u]) {
			a.verd[j], _ = verdict(ix, a.edges[j], a.p, opt)
		}
	}
	// The gaps each needs_review edge raises.
	found := make([][]*Gap, len(a.edges))
	for j, v := range a.verd {
		if v == NeedsReview {
			found[j] = a.findGaps(j)
		}
	}
	// What each fill touches, and the labels of the support graph. A run's
	// fill adds its records wherever the run has records: on an edge where
	// it raised no gap, and on a cleared edge, where a measurement that now
	// counts can lift the edge. A cleared edge is not support.
	for j, v := range a.verd {
		if v == Affected {
			if u := a.pos[a.edges[j].From]; a.reach[u] {
				w := a.pos[a.edges[j].To]
				a.sup[2*w] = append(a.sup[2*w], supIn{from: int32(2 * u)})
			}
			continue
		}
		if v != NeedsReview && v != Cleared {
			continue
		}
		gs := found[j]
		for _, ev := range a.edges[j].Evidence {
			for _, kind := range []GapKind{GapByName, GapIncompleteRun, GapUnverified, GapInvalidByName} {
				key := string(kind) + "\x00r\x00" + ev.Ref
				if ev.Ref == "" {
					continue
				}
				if kind == GapByName {
					key += "\x00" + a.edges[j].From
				}
				if g, ok := a.byKey[key]; ok && !slices.Contains(gs, g) {
					gs = append(gs, g)
				}
			}
		}
		labels, blocks := a.labelEdge(j, gs)
		if v == Cleared {
			continue
		}
		u, w := a.pos[a.edges[j].From], a.pos[a.edges[j].To]
		if a.reach[u] {
			a.sup[2*w] = append(a.sup[2*w], supIn{from: int32(2 * u), labels: labels, blocks: blocks})
		}
	}
	// Table scope passes every edge, whatever its verdict; only the support
	// a negative answer removes (the edge itself) labels it.
	for j, v := range a.verd {
		u, w := a.pos[a.edges[j].From], a.pos[a.edges[j].To]
		if v == unreached || !a.rt[u] {
			continue
		}
		a.sup[2*w+1] = append(a.sup[2*w+1], supIn{from: int32(2*u + 1), labels: a.nec[j]})
		a.sup[2*w] = append(a.sup[2*w], supIn{from: int32(2*u + 1), labels: a.nec[j]})
	}
	a.sourceSupport()
	for _, g := range a.gaps {
		switch g.Kind {
		case GapVersionUnknown:
			a.versionEdges(g)
		case GapInvalidByName:
			g.na = naInvalidByName
		case GapUnverified, GapNotAccepted:
			a.placeEdges(g)
		case GapTwoVersions:
			a.twoVersionEdges(g)
		}
	}
	// After the version_unknown gaps, whose records a by_name gap may
	// repeat (#142).
	for _, g := range a.gaps {
		if g.Kind == GapByName {
			a.nameGroup(g)
		}
	}
	for _, g := range a.gaps {
		if g.na == "" && a.cycleWith(nil, g) {
			g.na = naCycle
		}
	}
	return a
}

// sourceSupport adds to the support graph the steps to the findings on
// sources. No gap labels one: such a step is taken whatever its records say.
func (a *gapAnalysis) sourceSupport() {
	for j := range a.edges { // scope through a source: no gap changes it
		if w := a.pos[a.edges[j].To]; a.isSrc[w] && a.rt[w] {
			if u := a.pos[a.edges[j].From]; a.rt[u] {
				a.sup[2*w+1] = append(a.sup[2*w+1], supIn{from: int32(2*u + 1)})
			}
		}
	}
	for i, id := range a.order[a.arts:] {
		n := 2 * (a.arts + i)
		for _, st := range sourceSteps(a.ix, id, a.sure) {
			u := a.pos[st.from]
			if st.edge < 0 && a.isSrc[u] { // a table that is a finding itself
				if f, ok := a.srcAt[st.from]; ok {
					a.sup[n] = append(a.sup[n], supIn{from: int32(2 * f)})
				}
				continue
			}
			if a.reach[u] {
				a.sup[n] = append(a.sup[n], supIn{from: int32(2 * u)})
			}
			if st.edge >= 0 && a.rt[u] {
				a.sup[n] = append(a.sup[n], supIn{from: int32(2*u + 1)})
			}
		}
	}
}

// statusKey is the key of position i in statusesUnder.
func (a *gapAnalysis) statusKey(i int) string {
	if i >= a.arts {
		return sourceKey(a.order[i])
	}
	return a.order[i]
}

// sourceKey is the key of the finding on source id in statusesUnder, where
// id is the key of the source itself.
func sourceKey(id string) string { return "\x00source\x00" + id }

// keepsSource reports whether g's fill adds an edge into the source that the
// finding at position f is on. The model does not follow such an edge, so it
// does not count that finding as settled.
func (a *gapAnalysis) keepsSource(g *Gap, f int) bool {
	return f >= a.arts && slices.ContainsFunc(g.adds, func(e [2]int) bool { return e[1] == a.pos[a.order[f]] })
}

// entersSource reports whether g's fill adds an edge into a source that is
// not a sure one: it can bring in table scope, which the model does not
// follow, so nothing is counted as cleared.
func (a *gapAnalysis) entersSource(g *Gap) bool {
	return slices.ContainsFunc(g.adds, func(e [2]int) bool { return a.isSrc[e[1]] && !a.sure[a.order[e[1]]] })
}

// joinedTable reports whether version is a version of table only by an ID
// that table had before a record joined it to another artifact.
func (a *gapAnalysis) joinedTable(table, version string) bool {
	v, _ := a.ix.Artifact(version)
	return !slices.ContainsFunc(v.Series, func(m lineage.Membership) bool { return m.Series == table })
}

// scope finds the scope roots, as propagate does, and adds their triggers to
// the support graph: a source that is a version of a table without one,
// and every reached artifact that is a version of such a table, or is a
// table with versions. Each trigger is labelled with the version_unknown gap
// of its table and version. It also marks which artifacts carry scope.
func (a *gapAnalysis) scope(srcs []string) {
	var roots []int
	trigger := func(from int, table, version string, root string) {
		if from >= a.arts || a.isSrc[a.pos[root]] || a.joinedTable(table, version) {
			// A record joined the table to something else, or made it or its
			// version a source: which of the two a record of the table is
			// about is not known, so no fill here.
			r := a.pos[root]
			a.sup[2*r+1] = append(a.sup[2*r+1], supIn{from: int32(2 * from)})
			roots = append(roots, r)
			return
		}
		g := a.gap(GapVersionUnknown, "v\x00"+table+"\x00"+version, func(g *Gap) { g.table, g.version = table, version })
		r := a.pos[root]
		a.sup[2*r+1] = append(a.sup[2*r+1], supIn{from: int32(2 * from), labels: []int32{int32(g.id)}})
		roots = append(roots, r)
	}
	for _, s := range srcs {
		art, _ := a.ix.Artifact(s)
		for _, table := range a.ix.Tables(art) {
			if !a.sure[table] {
				trigger(a.pos[s], table, s, table)
			}
		}
	}
	for i, id := range a.order { // the sources that are findings last
		if !a.reach[i] || a.isSrc[i] {
			continue
		}
		art, _ := a.ix.Artifact(id)
		for _, table := range a.ix.Tables(art) {
			if !a.sure[table] {
				trigger(i, table, id, table)
			}
		}
		for _, v := range a.ix.Versions(id) {
			if !a.sure[v] {
				trigger(i, id, v, v)
			}
		}
	}
	// Scope reaches everything derived from a root, except sure sources.
	stack := roots
	for _, r := range roots {
		a.rt[r] = true
	}
	for len(stack) > 0 {
		u := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, j := range a.ix.OutEdgeIndices(a.order[u]) {
			v := a.pos[a.edges[j].To]
			if !a.rt[v] && !a.sure[a.order[v]] {
				a.rt[v] = true
				stack = append(stack, v)
			}
		}
	}
}

// gap returns the gap with key, creating it with init.
func (a *gapAnalysis) gap(kind GapKind, key string, init func(*Gap)) *Gap {
	key = string(kind) + "\x00" + key
	if g, ok := a.byKey[key]; ok {
		return g
	}
	g := &Gap{Kind: kind, key: key, id: len(a.gaps), edge: -1}
	if init != nil {
		init(g)
	}
	a.gaps = append(a.gaps, g)
	a.byKey[key] = g
	return g
}

func decideStatus(ix *lineage.Index, e lineage.Edge, p lineage.Policy, opt Options) Status {
	s, _ := decide(ix, e, p, opt)
	return s
}

// refGap returns the gap of kind for the records with ref on edge j: one
// gap per ref, or per edge when the records have no ref.
func (a *gapAnalysis) refGap(kind GapKind, ref string, j int, input string) *Gap {
	key := "r\x00" + ref
	edge := -1
	if ref == "" {
		key, edge = "e\x00"+strconv.Itoa(j), j
	}
	if kind == GapByName {
		key += "\x00" + input
	}
	return a.gap(kind, key, func(g *Gap) { g.ref, g.edge, g.input = ref, edge, input })
}

// twoVersionsGap returns the two_versions gap of run's records of version
// v on side, one of the versions of dataset it names. A version of several
// datasets the run names two versions of has one gap, naming them all.
func (a *gapAnalysis) twoVersionsGap(run, side, v, dataset string) *Gap {
	g := a.gap(GapTwoVersions, "t\x00"+run+"\x00"+side+"\x00"+v, func(g *Gap) {
		g.ref, g.side, g.named = run, side, v
	})
	if !slices.Contains(g.datasets, dataset) {
		g.datasets = append(g.datasets, dataset)
		slices.Sort(g.datasets)
		g.dataset = g.datasets[0]
	}
	return g
}

func (a *gapAnalysis) edgeGap(kind GapKind, j int) *Gap {
	return a.gap(kind, "e\x00"+strconv.Itoa(j), func(g *Gap) { g.edge = j })
}

// matches reports whether record ev on edge j (-1: an edge a fill adds)
// belongs to ref-level gap g.
func (g *Gap) matches(ev lineage.Evidence, j int) bool {
	if g.ref != "" {
		return ev.Ref == g.ref
	}
	return ev.Ref == "" && j >= 0 && j == g.edge
}

// findGaps returns the gaps that make needs_review edge j need review,
// creating them.
func (a *gapAnalysis) findGaps(j int) []*Gap {
	e := a.edges[j]
	kept, _ := dropInvalid(e.Evidence)
	ek := e
	ek.Evidence = kept
	counted := countedEvidence(a.ix, ek, a.p, a.opt)
	var found []*Gap
	add := func(g *Gap) {
		if !slices.Contains(found, g) {
			found = append(found, g)
		}
	}
	if onlyByName(kept, counted) {
		for _, ev := range kept {
			if ev.ByName {
				add(a.refGap(GapByName, ev.Ref, j, e.From))
			}
		}
	}
	if notComplete(kept, counted) != nil {
		for _, ev := range kept {
			if ev.Outcome != "" {
				add(a.refGap(GapIncompleteRun, ev.Ref, j, ""))
			}
		}
	}
	if runTwoVersions(a.ix, ek, kept, counted) != nil {
		for _, ev := range kept {
			for _, c := range a.ix.TwoVersions(ek, ev) {
				v := e.To
				if c.Side == lineage.SideInput {
					v = e.From
				}
				add(a.twoVersionsGap(ev.Ref, c.Side, v, c.Dataset))
			}
		}
	}
	invalidByName := slices.ContainsFunc(e.Evidence, func(ev lineage.Evidence) bool {
		return ev.Current().Verification == lineage.InvalidSignature && ev.ByName
	})
	if invalidByName && onlyByName(e.Evidence, counted) && decideStatus(a.ix, ek, a.p, a.opt) == Cleared && !a.doubted(e.Evidence) {
		for _, ev := range e.Evidence {
			if ev.Current().Verification == lineage.InvalidSignature && ev.ByName {
				add(a.refGap(GapInvalidByName, ev.Ref, j, e.From))
			}
		}
	}
	// What decide saw.
	accepted, scored, notVerified, otherMethods := false, false, false, false
	var best, upper *float64
	for _, ev := range kept {
		if !a.ix.ValidEvidence(ek, ev) {
			continue
		}
		if !a.p.Accepts(ev.Type) {
			continue
		}
		if ev.Type == lineage.Influence && !a.p.AcceptsMethod(ev.Method) {
			otherMethods = true
			continue
		}
		if a.p.RequireVerified && effective(ev, a.opt.Trust, a.p) != lineage.SignatureValid {
			notVerified = true
			add(a.refGap(GapUnverified, ev.Ref, j, ""))
			continue
		}
		accepted = true
		if ev.Type == lineage.Influence && ev.Score != nil {
			scored = true
			if best == nil || *ev.Score > *best {
				s := *ev.Score
				best = &s
			}
			if u := *ev.Score + clearMargin(ev, a.p); upper == nil || u > *upper {
				upper = &u
			}
		}
	}
	switch {
	case a.p.Trigger != lineage.TriggerUse:
		if !scored {
			g := a.edgeGap(GapInfluenceMissing, j)
			if a.doubted(e.Evidence) {
				g.na = naMeasured
			}
			add(g)
		} else if *best < a.p.Threshold && (*upper >= a.p.Threshold || a.doubted(e.Evidence)) {
			g := a.edgeGap(GapInfluenceClose, j)
			g.na = naMeasured
			add(g)
		} else if *best < a.p.Threshold {
			// Below the threshold with its margin, and not in doubt.
			why, form := severalKeys(a.ix, e), naSeveralKeys
			if why == "" {
				why, form = a.opt.notCleared, naOtherKey
			}
			if why != "" {
				g := a.edgeGap(GapSeveralKeys, j)
				g.na = fmt.Sprintf(form, why)
				add(g)
			}
		}
	case !accepted && !notVerified && !otherMethods:
		add(a.edgeGap(GapNotAccepted, j))
	}

	return found
}

// doubted reports whether the measurements evs keep their edge from
// clearing, whatever is added to them (doubt).
func (a *gapAnalysis) doubted(evs []lineage.Evidence) bool {
	why, _ := doubt(evs, a.p, a.opt)
	return why != ""
}

// labelEdge adds edge j to the touch lists of gs, the gaps whose fill
// changes it, and returns the labels of its support: confirm-only gaps
// every record of j belongs to (a negative answer leaves the edge without a
// record), refutable gaps whose refuting record drops it below
// needs_review, and, in blocks, gaps whose confirming record does.
func (a *gapAnalysis) labelEdge(j int, gs []*Gap) (labels, blocks []int32) {
	kept, _ := dropInvalid(a.edges[j].Evidence)
	for _, g := range gs {
		a.touch[j] = append(a.touch[j], int32(g.id))
		g.edges = append(g.edges, j)
		if a.verd[j] != NeedsReview {
			continue
		}
		if g.Kind.refutes() && a.verdictWith(a.refuteEdge(j, g), nil) < NeedsReview {
			labels = append(labels, int32(g.id))
		}
		// Only an influence measurement below the threshold clears an
		// edge, and only under an influence trigger (decide).
		if g.Kind.confirms() && a.p.Trigger != lineage.TriggerUse && a.verdictWith(a.fillEdge(a.edges[j], j, []*Gap{g}), nil) < NeedsReview {
			blocks = append(blocks, int32(g.id))
			g.blocks = true
		}
		if !g.Kind.refutes() && a.necessary(g, j, kept) {
			labels = append(labels, int32(g.id))
			a.nec[j] = append(a.nec[j], int32(g.id))
			g.nec = append(g.nec, j)
		}
	}
	return labels, blocks
}

// necessary reports whether every record kept on edge j belongs to
// confirm-only gap g: then a negative answer to g leaves j without support.
func (a *gapAnalysis) necessary(g *Gap, j int, kept []lineage.Evidence) bool {
	for _, ev := range kept {
		if g.Kind == GapNotAccepted {
			return true
		}
		if !g.matches(ev, j) {
			return false
		}
	}
	return true
}

// addVirt adds e to the edges g's fill adds, merged into an existing edge
// with the same ends and relation. An edge that would close a cycle is
// never added: the callers leave out the whole record, which an import would
// refuse, or the gap. It reports whether e was added.
func (a *gapAnalysis) addVirt(g *Gap, e lineage.Edge) bool {
	u, w := a.pos[e.From], a.pos[e.To]
	if u == w || len(e.Evidence) == 0 || a.closesCycle(e) {
		return false
	}
	g.adds = append(g.adds, [2]int{u, w})
	if a.isSrc[w] {
		return false // a source keeps its status; the edge can still close a cycle
	}
	ve := virtEdge{gap: int32(g.id), from: u, to: w, existing: -1, edge: e}
	for _, j := range a.ix.InEdgeIndices(e.To) {
		if a.edges[j].From == e.From && a.edges[j].Relation == e.Relation {
			ve.existing = j
		}
	}
	g.virt = append(g.virt, len(a.virt))
	a.virt = append(a.virt, ve)
	if ve.existing >= 0 {
		if !slices.Contains(a.touch[ve.existing], int32(g.id)) {
			a.touch[ve.existing] = append(a.touch[ve.existing], int32(g.id))
			g.edges = append(g.edges, ve.existing)
			slices.Sort(g.edges)
		}
	} else {
		a.vin[w] = append(a.vin[w], int32(len(a.virt)-1))
		if u > w {
			a.back = true
		}
	}
	return true
}

// intoPlace reports whether e ends at an artifact of the graph without a
// digest: a place or table. An attestation names its output by digest, so
// no signed record of a run can end there; only an OpenLineage event (not
// signed) or an influence report can.
func (a *gapAnalysis) intoPlace(e lineage.Edge) bool {
	i, ok := a.pos[e.To]
	return ok && a.noDigest[i]
}

// placeEdges handles the edges into a place of an unverified or
// not_accepted gap. The record its action asks for is an attestation,
// whose output has a digest: it reaches the content, not the place. When
// the place has one version in the graph, the action names it, and the
// fill adds the edge into that version (the place stays a finding: the
// run's earlier record names it). Otherwise the edge is not filled; a gap
// none of whose edges can be filled is not ranked.
func (a *gapAnalysis) placeEdges(g *Gap) {
	fillable, why := false, ""
	var add []lineage.Edge        // into versions, by the fill's record
	refused := map[string]bool{}  // versions the record cannot name
	places := map[string]string{} // version -> place
	for _, j := range g.edges {   // addVirt may append to g.edges: range reads it once
		e := a.edges[j]
		if !a.intoPlace(e) {
			fillable = true
			continue
		}
		switch g.Kind {
		case GapUnverified:
			if slices.ContainsFunc(e.Evidence, func(ev lineage.Evidence) bool { return g.matches(ev, j) && ev.Type == lineage.Influence }) {
				fillable = true // a signed influence report can name the place
				continue
			}
		case GapNotAccepted:
			if _, ok := a.acceptedRecord(e); ok {
				fillable = true
				continue
			}
		}
		vs := a.ix.Versions(e.To)
		if len(vs) == 1 {
			if d, _ := a.ix.Artifact(vs[0]); d.Digest() == "" {
				vs = nil // no digest for the attestation to name
			}
		}
		if len(vs) != 1 {
			if why == "" || len(vs) > 1 {
				why = naIntoPlace
				if len(vs) > 1 {
					why = naPlaceVersions
				}
			}
			continue
		}
		v := e
		v.To = vs[0]
		v.Evidence = nil
		switch g.Kind {
		case GapUnverified:
			for _, ev := range e.Evidence {
				if g.matches(ev, j) && ev.Type != lineage.Integrity && ev.Type != lineage.Influence {
					ev.FromDigest, ev.ToDigest = "", ""
					ev.Verification, ev.Signer, ev.SignedAt, ev.Checks, ev.Recheck = lineage.SignatureValid, "", "", nil, nil
					ev.FromDatasets, ev.ToDatasets = nil, nil // OpenLineage records only
					ev.Outcome = ""                           // the attestation import adds has none
					v.Evidence = append(v.Evidence, ev)
				}
			}
		case GapNotAccepted:
			if r, ok := a.acceptedRecord(v); ok {
				v.Evidence = []lineage.Evidence{r}
			}
		}
		if a.closesCycle(v) {
			refused[v.To] = true
		}
		places[v.To] = e.To
		add = append(add, v)
	}
	if a.leavesOut(add) {
		g.na = naLeftOutFill
		return
	}
	for _, v := range add {
		if refused[v.To] { // import refuses a record that closes a cycle
			why = naCycle
			continue
		}
		if a.addVirt(g, v) {
			fillable = true
			if r := places[v.To] + "\x00" + v.To; !slices.Contains(g.reach, r) {
				g.reach = append(g.reach, r)
			}
		}
	}
	if !fillable {
		if why == "" {
			why = naIntoPlace
		}
		g.na = why
	}
}

// versionEdges computes the edges a version_unknown fill adds: for every
// edge into the table, the same run's records onto the version; for every
// edge out of it, the reading run's records from the version, now binding it
// by digest. An integrity record of the reading run comes from its
// attestation, which now commits to the version's digest too; one into the
// table is not copied, as no attestation has an output without a digest. A
// measurement is not copied: it is a report on the table's edge, and
// importing the run again adds none. A run whose record would close a cycle
// is left out with all its edges, since import refuses the whole record; when
// no run is left, the gap is not ranked.
func (a *gapAnalysis) versionEdges(g *Gap) {
	t, v := g.table, g.version
	va, _ := a.ix.Artifact(v)
	var es []lineage.Edge
	var recs [][]string // per edge of es, the records it copies
	attested := false   // a reading attestation cannot name the version
	copies := func(j int, e lineage.Edge, read bool) {
		var evs []lineage.Evidence
		for _, ev := range e.Evidence {
			switch {
			case ev.Type == lineage.Influence:
				continue
			case read && va.Digest() == "" && !olRecord(ev):
				attested = true
				continue
			case ev.Type != lineage.Integrity:
				ev.FromDigest, ev.ToDigest = "", ""
			case read && va.Digest() != "":
				ev.FromDigest = va.Digest()
			default:
				continue
			}
			if read {
				ev.ByName = false
			}
			// Import records that the run named the version as the table
			// (from_datasets, to_datasets): the version may be one of
			// several tables'.
			if lineage.OpenLineageRecord(ev) {
				if read {
					ev.FromDatasets = []string{t}
				} else {
					ev.ToDatasets = []string{t}
				}
			}
			evs = append(evs, ev)
		}
		if len(evs) > 0 {
			var rs []string
			for _, ev := range evs {
				if ev.Ref != "" {
					rs = append(rs, "run\x00"+ev.Ref)
				} else {
					rs = append(rs, fmt.Sprintf("edge\x00%d", j))
				}
			}
			e.Evidence = evs
			es = append(es, e)
			recs = append(recs, rs)
		}
	}
	for _, j := range a.ix.InEdgeIndices(t) {
		if e := a.edges[j]; e.From != v {
			e.To = v
			copies(j, e, false)
		}
	}
	for _, j := range a.ix.OutEdgeIndices(t) {
		if e := a.edges[j]; e.To != v {
			e.From = v
			copies(j, e, true)
		}
	}
	if a.leavesOut(es) {
		g.na = naLeftOutFill
		return
	}
	refused := map[string]bool{}
	cyclic := make([]bool, len(es))
	for i, e := range es {
		if cyclic[i] = a.closesCycle(e); cyclic[i] {
			for _, ev := range e.Evidence {
				refused[ev.Ref] = true
			}
		}
	}
	delete(refused, "") // records without a run ID: only their own edge
	kept := false
	for i, e := range es {
		if cyclic[i] {
			continue
		}
		if len(refused) > 0 {
			e.Evidence = slices.DeleteFunc(e.Evidence, func(ev lineage.Evidence) bool { return refused[ev.Ref] })
		}
		if len(e.Evidence) > 0 && a.addVirt(g, e) {
			kept = true
			if g.records == nil {
				g.records = map[string]bool{}
			}
			// The records copied: those left once a run whose copy closes
			// a cycle is refused (#142 asks whether the gap copies a run).
			for _, r := range recs[i] {
				if !strings.HasPrefix(r, "run\x00") || !refused[strings.TrimPrefix(r, "run\x00")] {
					g.records[r] = true
				}
			}
		}
	}
	switch {
	case !kept && slices.Contains(cyclic, true):
		g.na = naCycle
	case !kept && attested:
		g.na = naVersionAttest
	}
}

// twoVersionEdges adds the edges two_versions gap g's fill adds: a signed
// attestation of the run that lists the version by digest, with the other
// end of each of the run's edges at it (its inputs, when it wrote the
// version; its output, when it read it). Import adds such a record on an
// edge of its own (relation built_from), next to the run's OpenLineage
// edge, which stays needs_review: the attestation's edge is what counts.
// An end without a digest cannot be named by an attestation, so its edge
// gets no record.
func (a *gapAnalysis) twoVersionEdges(g *Gap) {
	v := g.named
	if !a.hasDigest(v) {
		g.na = naTwoNoDigest
		if g.side == lineage.SideInput {
			g.na = naTwoNoDigestIn
		}
		return
	}
	idx := a.ix.InEdgeIndices(v)
	if g.side == lineage.SideInput {
		idx = a.ix.OutEdgeIndices(v)
	}
	digest := func(id string) string {
		art, _ := a.ix.Artifact(id)
		return art.Digest()
	}
	var es []lineage.Edge
	for _, j := range idx {
		e := a.edges[j]
		other := e.From
		if g.side == lineage.SideInput {
			other = e.To
		}
		if !a.hasDigest(other) || !slices.ContainsFunc(e.Evidence, func(ev lineage.Evidence) bool {
			return ev.Ref == g.ref && slices.ContainsFunc(a.ix.TwoVersions(e, ev), func(c lineage.RunVersions) bool { return c.Side == g.side })
		}) {
			continue
		}
		att := lineage.Edge{From: e.From, To: e.To, Relation: attestationRelation, Evidence: []lineage.Evidence{
			{Type: lineage.Execution, Ref: "gap-fill", Verification: lineage.SignatureValid},
			{Type: lineage.Integrity, Ref: "gap-fill", Verification: lineage.SignatureValid, FromDigest: digest(e.From), ToDigest: digest(e.To)},
		}}
		if !slices.ContainsFunc(es, func(x lineage.Edge) bool { return x.From == att.From && x.To == att.To }) {
			es = append(es, att)
		}
	}
	if a.leavesOut(es) {
		g.na = naLeftOutFill
		return
	}
	kept, cyclic := false, false
	for _, e := range es {
		if a.closesCycle(e) {
			cyclic = true
			continue
		}
		kept = a.addVirt(g, e) || kept
	}
	switch {
	case kept:
	case cyclic:
		g.na = naCycle
	default:
		g.na = naTwoNoEdge
	}
}

// attestationRelation is the relation of the edges import intoto adds
// (intoto.Relation).
const attestationRelation = "built_from"

// conflicts reports whether g's fill makes a run name a version of a
// dataset it named another version of, or adds one to a run that already
// names two: it copies a run's OpenLineage record to a version (a
// version_unknown fill, a by_name group). The two_versions cap then falls
// on edges the fill does not touch, so such a fill is analysed on a copy
// of the graph, as one that lifts is.
func (a *gapAnalysis) conflicts(g *Gap) bool {
	if g.Kind != GapVersionUnknown && g.Kind != GapByName {
		return false
	}
	if a.named == nil {
		a.named = lineage.NamedVersions(a.ix.Graph)
	}
	added := map[lineage.RunDataset][]string{}
	seriesOf := func(id string) []string {
		if art, ok := a.ix.Artifact(id); ok {
			var out []string
			for _, m := range art.Series {
				out = append(out, m.Series)
			}
			return out
		}
		if gr := g.group; gr != nil && gr.id == id {
			return []string{g.input}
		}
		return nil
	}
	note := func(run, side, id string, field []string) bool {
		ds := field
		if len(ds) == 0 {
			ds = seriesOf(id)
		}
		for _, d := range ds {
			k := lineage.RunDataset{Run: run, Side: side, Dataset: d}
			if !slices.Contains(added[k], id) {
				added[k] = append(added[k], id)
			}
			for _, v := range slices.Concat(a.named[k], added[k]) {
				if v != id {
					return true
				}
			}
		}
		return false
	}
	var edges []lineage.Edge
	for _, vi := range g.virt {
		edges = append(edges, a.virt[vi].edge)
	}
	if gr := g.group; gr != nil {
		for _, e := range gr.writes {
			e.To = gr.id
			edges = append(edges, e)
		}
		for _, e := range gr.reads {
			e.From = gr.id
			edges = append(edges, e)
		}
	}
	for _, e := range edges {
		for _, ev := range e.Evidence {
			if !lineage.OpenLineageRecord(ev) || ev.Ref == "" {
				continue
			}
			if note(ev.Ref, lineage.SideOutput, e.To, ev.ToDatasets) || note(ev.Ref, lineage.SideInput, e.From, ev.FromDatasets) {
				return true
			}
		}
	}
	return false
}

// olRecord reports whether ev is the record of an OpenLineage event: an
// unsigned execution record without a source file. Any other run record
// comes from an attestation, which names its inputs by digest only.
func olRecord(ev lineage.Evidence) bool {
	return ev.Type == lineage.Execution && ev.Source == "" && ev.Verification == lineage.Unsigned
}

// leavesOut reports whether importing the edges es, all of them, those into
// a source too, would close a cycle that an uncertain edge lies on
// (lineage.Uncertain), before the fill or after it. Import then leaves
// uncertain edges out rather than refuse the records, so neither the passes
// nor a copy of the graph say what the fill gives. An end of es that is not
// in the graph is new content.
func (a *gapAnalysis) leavesOut(es []lineage.Edge) bool {
	if !a.uncertain && !slices.ContainsFunc(es, lineage.Uncertain) {
		return false
	}
	// The graph has no cycle, so one takes an edge of es against the
	// topological order, or one to or from new content. Its other edges are
	// reachable from that edge's end, and none passes last, the highest
	// position such an edge starts from: only edges found so are looked at.
	last := -1
	var stack []string
	seen := map[string]bool{}
	enter := func(id string) {
		if i, ok := a.pos[id]; !seen[id] && (!ok || i <= last) {
			seen[id] = true
			stack = append(stack, id)
		}
	}
	var ends []string
	out := map[string][]lineage.Edge{}
	for _, e := range es {
		out[e.From] = append(out[e.From], e)
		u, ok1 := a.pos[e.From]
		w, ok2 := a.pos[e.To]
		if ok1 && ok2 && u <= w {
			continue
		}
		if ends = append(ends, e.To); ok1 {
			last = max(last, u)
		}
	}
	for _, id := range ends {
		enter(id)
	}
	var near []lineage.Edge
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, j := range a.ix.OutEdgeIndices(id) {
			near = append(near, a.edges[j])
			enter(a.edges[j].To)
		}
		for _, e := range out[id] {
			near = append(near, e)
			enter(e.To)
		}
	}
	return lineage.UncertainOnCycle(near)
}

// closesCycle reports whether adding e to the graph would close a cycle.
func (a *gapAnalysis) closesCycle(e lineage.Edge) bool {
	u, w := a.pos[e.From], a.pos[e.To]
	return u > w && a.reaches(w, u)
}

// reaches reports whether artifact from reaches artifact to in the graph.
func (a *gapAnalysis) reaches(from, to int) bool { return a.reachesWith(from, to, nil) }

// reachesWith is reaches with the edges of extra added to the graph.
func (a *gapAnalysis) reachesWith(from, to int, extra map[int][]int) bool {
	seen := map[int]bool{from: true}
	stack := []int{from}
	for len(stack) > 0 {
		u := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if u == to {
			return true
		}
		for _, j := range a.ix.OutEdgeIndices(a.order[u]) {
			if w := a.pos[a.edges[j].To]; !seen[w] {
				seen[w] = true
				stack = append(stack, w)
			}
		}
		for _, w := range extra[u] {
			if !seen[w] {
				seen[w] = true
				stack = append(stack, w)
			}
		}
	}
	return false
}

// nameGroup is what filling a by_name gap takes by import (RFC 0002 §11).
// Record R names input X, a place or table, by name. An attestation that
// lists X's digest does not change the edge X → Y: it adds the content D,
// a version of X, and an edge D → Y. D is then reached only by table scope,
// unless a record says which run wrote it: the run W that wrote X, its
// event again with D's digest on that output, adds W's edges into D. So
// the fill is both records, and is modelled as such: for each edge w → X of
// W and X → Y of R, a virtual edge w → Y through D. Its verdict is the
// lower of the two copies: W's records, and R's records now binding X by
// digest. The existing edges stay as they are.
type nameGroup struct {
	writer   string // W's ref
	olWriter bool   // W is recorded by OpenLineage
	id       string // D: X's one version, or a digest no artifact has
	existing bool   // D is in the graph
	writes   []lineage.Edge
	reads    []lineage.Edge
}

// Why a gap is not ranked.
const (
	naRepeats       = "the version_unknown gap of the same version and run asks the same question" // not reported
	naInvalidByName = "no import refutes it today: a valid record that binds the input by digest adds an edge from a new version of the input, while the record with the invalid signature stays on the edge from the input and keeps it from clearing"
	naNotPlace      = "the input is not a place or table without a version, so the fill cannot be named"
	naNoWriter      = "no run in the graph wrote the input, by name or with a digest, so no import can record where the version that was read came from"
	naWriterVersion = "no run in the graph wrote the input by name, only versions of it; which of them was read is a version_unknown question, not one a by_name fill answers"
	naVersionAttest = "the version has no digest, and the record that read the table is an attestation, which names its inputs by digest only: no single import records that it read this version. It takes two: the event that wrote the version again, with the originTrace_digest facet next to its datasetVersion on that output, and the attestation again, listing that digest"
	naManyWriters   = "several runs wrote the input; which of them wrote the version that was read is not known"
	naWriterNoRef   = "a record without a run ID wrote the input, so the run to record it again cannot be named"
	naCycle         = "the records would close a cycle, which import refuses"
	naLeftOut       = "the graph has edges left out %s (left_out_edges): importing a record can move edges in or out of them, and the ranking cannot predict what the import gives"
	naLeftOutFill   = "the records would close a cycle through an edge that import is not sure of (recorded by name only, or by a run that did not complete): import would leave such edges out (left_out_edges), and the ranking cannot predict what that gives"
	naNameVersions  = "the input has several versions in the graph, and which one was read is not known"
	naMeasured      = "a measurement already on the edge keeps it from clearing (too close to the threshold, at or above it, or in doubt because its signature was checked and is not valid), and no import removes or replaces one"
	naSeveralKeys   = "%s, and import takes none away, so no measurement clears this edge"
	naOtherKey      = "%s; nothing that can be imported changes that"
	naTooCostly     = "too costly to predict exactly (raise -gaps-exact)"
	naTwoNoDigest   = "an attestation cannot name a version without a digest, and every event of the run names two versions; only a counted record of another completed run on this edge would lift it, or a record of another run that wrote it (another edge) would settle the version"
	naTwoNoDigestIn = "an attestation cannot name a version without a digest, and every event of the run names two versions; only a counted record of another completed run on this edge would lift it, or a record of another run that read it and wrote the same output (another edge) would settle that output"
	naTwoNoEdge     = "the other end of each of the run's edges at this version has no digest, so an attestation of the run cannot name both ends of any of them"
	naIntoPlace     = "its edges end at a place, an output without a digest, and an attestation names its output by digest, so no signed record, and no other record the policy accepts, reaches the place. Record the version of that output (the originTrace_digest facet in the run's event), so that a signed record can reach the content; the place stays a finding, since the run's earlier record names it"
	naPlaceVersions = "its edges end at a place, an output without a digest, that has several versions in the graph; an attestation names its output by digest, and which version the run wrote is not known: see the version_unknown gaps of that place. The place stays a finding, since the run's earlier record names it"
)

// gapKeepRepeats, set by tests, raises the by_name gaps that repeat a
// version_unknown gap, to compare the two.
var gapKeepRepeats bool

func (a *gapAnalysis) nameGroup(g *Gap) {
	x, ok := a.ix.Artifact(g.input)
	if !ok || x.Digest() != "" || len(x.Series) > 0 {
		g.na = naNotPlace
		return
	}
	writers := map[string]bool{}
	for _, j := range a.ix.InEdgeIndices(g.input) {
		for _, ev := range a.edges[j].Evidence {
			if ev.Type == lineage.Influence {
				continue // a measurement, not a run
			}
			if ev.Ref == "" {
				g.na = naWriterNoRef
				return
			}
			writers[ev.Ref] = true
		}
	}
	switch {
	case len(writers) == 0:
		g.na = naNoWriter
		for _, v := range a.ix.Versions(g.input) {
			if len(a.ix.InEdgeIndices(v)) > 0 {
				g.na = naWriterVersion
			}
		}
		return
	case len(writers) > 1:
		g.na = naManyWriters
		return
	}
	gr := &nameGroup{olWriter: true}
	for w := range writers {
		gr.writer = w
	}
	// The version read: the one X has in the graph, which import joins by
	// its digest; or, when X has none, content import adds.
	switch vs := a.ix.Versions(g.input); len(vs) {
	case 0:
		sum := sha256.Sum256([]byte("origin-trace/gap-fill\x00" + g.key))
		gr.id = "sha256:" + hex.EncodeToString(sum[:])
	case 1:
		if d, _ := a.ix.Artifact(vs[0]); d.Digest() == "" {
			g.na = naNotPlace
			return
		}
		gr.id, gr.existing = vs[0], true
		// "Did the run read version V of X?" is then also the
		// version_unknown gap of X and V, when that gap copies both
		// records the by_name fill needs, the run's read and the writer's
		// write (none of them refused for a cycle): one question, and the
		// version_unknown action asks for every record the by_name fill
		// needed (#142).
		if vu, ok := a.byKey[string(GapVersionUnknown)+"\x00v\x00"+g.input+"\x00"+vs[0]]; !gapKeepRepeats && ok && vu.na == "" && vu.records["run\x00"+g.ref] && vu.records["run\x00"+gr.writer] {
			g.repeats, g.na = true, naRepeats
			return
		}
	default:
		g.na = naNameVersions
		return
	}
	of := func(e lineage.Edge, ref string, read bool) lineage.Edge {
		var evs []lineage.Evidence
		for _, ev := range e.Evidence {
			if ev.Ref != ref {
				continue
			}
			if read {
				ev.ByName = false
			}
			evs = append(evs, ev)
		}
		e.Evidence = evs
		return e
	}
	var wj, rj []int
	for _, j := range a.ix.InEdgeIndices(g.input) {
		e := of(a.edges[j], gr.writer, false)
		e.To = gr.id // into the version, which has a digest
		for _, ev := range e.Evidence {
			if ev.Type != lineage.Execution || ev.Source != "" || ev.Verification != lineage.Unsigned {
				gr.olWriter = false
			}
		}
		gr.writes, wj = append(gr.writes, e), append(wj, j)
	}
	for _, j := range g.edges {
		if a.edges[j].From != g.input {
			continue
		}
		if e := of(a.edges[j], g.ref, true); len(e.Evidence) > 0 {
			gr.reads, rj = append(gr.reads, e), append(rj, j)
		}
	}
	records := slices.Clone(gr.writes)
	for _, e := range gr.reads {
		e.From = gr.id
		records = append(records, e)
	}
	if a.leavesOut(records) {
		g.na = naLeftOutFill
		return
	}
	for _, w := range wj {
		for _, r := range rj {
			if u, v := int(a.tail[w]), int(a.head[r]); u == v || a.isSrc[v] || a.reaches(v, u) {
				g.na = naCycle
				return
			}
		}
	}
	if gr.existing {
		for _, e := range gr.writes {
			if a.closesCycle(e) {
				g.na = naCycle
				return
			}
		}
		for _, e := range gr.reads {
			if e.From = gr.id; a.closesCycle(e) {
				g.na = naCycle
				return
			}
		}
	}
	g.group = gr
	if gr.existing {
		// D is in the graph: the two records add edges into it and out of
		// it, as version_unknown copies do.
		for _, e := range gr.writes {
			a.addVirt(g, e)
		}
		d, _ := a.ix.Artifact(gr.id)
		for _, e := range gr.reads {
			e.From = gr.id
			e.Evidence = slices.Clone(e.Evidence)
			for i := range e.Evidence {
				if e.Evidence[i].Type == lineage.Integrity {
					e.Evidence[i].FromDigest = d.Digest()
				}
			}
			a.addVirt(g, e)
		}
		return
	}
	for wi, w := range wj {
		for ri, r := range rj {
			ve := virtEdge{gap: int32(g.id), from: int(a.tail[w]), to: int(a.head[r]), existing: -1,
				chain: []lineage.Edge{gr.writes[wi], gr.reads[ri]}}
			g.virt = append(g.virt, len(a.virt))
			g.adds = append(g.adds, [2]int{ve.from, ve.to})
			a.virt = append(a.virt, ve)
			a.vin[ve.to] = append(a.vin[ve.to], int32(len(a.virt)-1))
			if ve.from > ve.to {
				a.back = true
			}
		}
	}
}

// virtVerdict is the verdict of virtual edge ve with the records of the
// fills S: for a chain, the lowest of its edges.
func (a *gapAnalysis) virtVerdict(ve virtEdge, S []*Gap) Status {
	if ve.chain == nil {
		return a.verdictWith(a.fillEdge(ve.edge, -1, S), S)
	}
	s := Affected
	for _, e := range ve.chain {
		s = min(s, a.verdictWith(a.fillEdge(e, -1, S), S))
	}
	return s
}

// verdictWith is the verdict of e, an edge with the records of the fills S.
func (a *gapAnalysis) verdictWith(e lineage.Edge, S []*Gap) Status {
	s, _ := verdict(a.ix, e, a.p, a.opt)
	return s
}

// edgeUnder returns edge j with the fills of S: version copies first, then
// the records each other gap adds.
func (a *gapAnalysis) edgeUnder(j int, S []*Gap) lineage.Edge {
	e := a.edges[j]
	for _, g := range S {
		for _, vi := range g.virt {
			if a.virt[vi].existing == j {
				e.Evidence = append(slices.Clip(e.Evidence), a.virt[vi].edge.Evidence...)
			}
		}
	}
	return a.fillEdge(e, j, S)
}

// fillEdge returns e (edge j, or -1 for an edge a fill adds) with the
// records that confirm the gaps of S added: each gap adds the record its
// action asks for, as import would, and records are never merged across
// gaps. The records of e past those of edge j in the graph (all of them
// when j is -1) are copies a version or by_name fill made of a run's
// record, as that run's event imported again: an incomplete_run fill, a
// new completed run that names the same inputs and outputs, never reaches
// them, so they keep their outcome; an unverified fill reaches them only
// when it is an attestation that names inputs and outputs by digest and
// both ends of e have one (copyReached).
func (a *gapAnalysis) fillEdge(e lineage.Edge, j int, S []*Gap) lineage.Edge {
	orig := 0
	if j >= 0 {
		orig = len(a.edges[j].Evidence)
	}
	var add []lineage.Evidence
	for i, ev := range e.Evidence {
		if ev.Current().Verification == lineage.InvalidSignature {
			continue
		}
		copied := i >= orig
		for _, g := range S {
			if !g.matches(ev, j) {
				continue
			}
			// A by_name fill changes no existing record: it adds the
			// edges of its group (nameGroup).
			switch g.Kind {
			case GapIncompleteRun:
				if ev.Outcome != "" && !copied {
					c := ev
					c.Outcome = ""
					add = append(add, c)
				}
			case GapUnverified:
				if ev.Type != lineage.Influence && a.intoPlace(e) {
					break // placeEdges: the attestation reaches a version
				}
				if copied && !a.copyReached(g, ev, e) {
					break
				}
				if effective(ev, a.opt.Trust, a.p) != lineage.SignatureValid {
					c := ev
					c.Verification, c.Signer, c.SignedAt, c.Checks, c.Recheck = lineage.SignatureValid, "", "", nil, nil
					c.FromDatasets, c.ToDatasets = nil, nil // OpenLineage records only
					if c.Type != lineage.Influence {
						c.Outcome = "" // the attestation import adds has none
					}
					add = append(add, c)
				}
			}
		}
	}
	for _, g := range S {
		if g.edge != j || j < 0 {
			continue
		}
		switch g.Kind {
		case GapNotAccepted:
			if r, ok := a.acceptedRecord(e); ok {
				add = append(add, r)
			}
		case GapInfluenceMissing, GapInfluenceClose:
			add = append(add, a.measurement(a.p.Threshold))
		}
	}
	if len(add) == 0 {
		return e
	}
	e.Evidence = append(slices.Clip(e.Evidence), add...)
	return e
}

// copyReached reports whether the record unverified gap g asks for lands
// on edge e, which has a copy ev of the run's record that a version or
// by_name fill added: only an attestation that names the run's inputs and
// outputs by digest can, and only when both ends of e have a digest. A
// signed influence report stays on the edge it was measured on, and
// attestations signed as they are name what they named before.
func (a *gapAnalysis) copyReached(g *Gap, ev lineage.Evidence, e lineage.Edge) bool {
	if ev.Type == lineage.Influence || isFileRef(g.ref) {
		return false
	}
	return a.hasDigest(e.From) && a.hasDigest(e.To)
}

// failedCheck is the records from one source that a later check left without
// the result their import had.
type failedCheck struct {
	ref          string
	was, now     lineage.Verification
	needsKeyless bool // an analysis with -reverify may not be able to check it
	influence    bool
}

// failedChecks returns, by the two ends of their edge, the records that the
// policy could count as their import found them and that the last check did
// not confirm.
func (a *gapAnalysis) failedChecks() map[[2]string][]failedCheck {
	if a.failed != nil {
		return a.failed
	}
	a.failed = map[[2]string][]failedCheck{}
	for _, e := range a.edges {
		for _, ev := range e.Evidence {
			c, was := ev.Recheck, ev.Verification
			if was == "" {
				was = lineage.Unverified
			}
			if c == nil || c.Verification == was || c.Verification == lineage.SignatureValid ||
				was == lineage.InvalidSignature || a.p.RequireVerified && was != lineage.SignatureValid ||
				!a.p.Accepts(ev.Type) || ev.Type == lineage.Influence && !a.p.AcceptsMethod(ev.Method) ||
				effective(ev, a.opt.Trust, a.p) == lineage.SignatureValid {
				continue
			}
			f := failedCheck{ref: ev.Ref, was: was, now: c.Verification,
				needsKeyless: was != lineage.SignatureValid || ev.Checks != nil,
				influence:    ev.Type == lineage.Influence}
			ends := [2]string{e.From, e.To}
			a.failed[ends] = append(a.failed[ends], f)
		}
	}
	return a.failed
}

// recheckClause says, when the last check did not confirm a record between
// two artifacts that the record g asks for joins, that importing that same
// record again changes nothing: import keeps one of two equal records, with
// its last check. It looks at every record between them, whatever its ref
// and its edge's relation (an attestation's differs from an OpenLineage
// run's), since whoever fills g may take any of them for the record g asks
// for. It promises nothing for checking the record again: its key may no
// longer be trusted, which matters to some policies and not to others.
func (a *gapAnalysis) recheckClause(g *Gap) string {
	failed := a.failedChecks()
	if len(failed) == 0 {
		return ""
	}
	var ends [][2]string
	add := func(es ...lineage.Edge) {
		for _, e := range es {
			ends = append(ends, [2]string{e.From, e.To})
		}
	}
	for _, j := range g.edges {
		add(a.edges[j])
	}
	for _, vi := range g.virt {
		if ve := a.virt[vi]; ve.chain != nil {
			add(ve.chain...)
		} else {
			add(ve.edge)
		}
	}
	if g.group != nil {
		add(g.group.writes...)
		add(g.group.reads...)
	}
	const most = 3 // named; the rest are counted
	var names []string
	seen := map[string]bool{}
	more, keyless := 0, false
	for _, e := range ends {
		for _, f := range failed[e] {
			if (g.Kind == GapInfluenceMissing || g.Kind == GapInfluenceClose) && !f.influence {
				continue
			}
			name := fmt.Sprintf("%s (%s at its import, %s at the last check)", runName(f.ref), f.was, f.now)
			if seen[name] {
				continue
			}
			seen[name] = true
			keyless = keyless || f.needsKeyless
			if len(names) < most {
				names = append(names, name)
			} else {
				more++
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	list := strings.Join(names, ", ")
	if more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	again := "origin-trace-keyless verify -write"
	if !keyless {
		again += ", or analyse with -reverify"
	}
	return fmt.Sprintf(". The last check did not confirm %s: importing the same record again from the same file with the same result changes nothing. To use such a record, put its original file in place and run %s; this helps only when the policy counts what that check, with the trust root given, finds", list, again)
}

// hasDigest reports whether artifact id has a digest; an ID that is not in
// the graph is a version a by_name fill adds, named by its digest.
func (a *gapAnalysis) hasDigest(id string) bool {
	if i, ok := a.pos[id]; ok {
		return !a.noDigest[i]
	}
	return strings.Contains(id, ":") && !strings.Contains(id, "://")
}

// refuteEdge returns edge j with the record that refutes g: a measurement
// below the threshold (influence_missing), or a valid record of the run that
// binds the input by digest (invalid_by_name). No record refutes
// influence_close: the measurement that keeps the edge from clearing stays.
func (a *gapAnalysis) refuteEdge(j int, g *Gap) lineage.Edge {
	e := a.edges[j]
	switch g.Kind {
	case GapInfluenceMissing:
		e.Evidence = append(slices.Clip(e.Evidence), a.measurement(0))
	case GapInvalidByName:
		e.Evidence = append(slices.Clip(e.Evidence), lineage.Evidence{Type: lineage.Execution, Ref: g.ref, Verification: lineage.SignatureValid})
	}
	return e
}

// acceptedRecord is a signed record of e of a type the policy accepts: a
// run record when it can be one. An integrity record commits to the
// artifacts' digests, so it needs one of them to have a digest.
func (a *gapAnalysis) acceptedRecord(e lineage.Edge) (lineage.Evidence, bool) {
	place := a.intoPlace(e)
	for _, t := range []lineage.EvidenceType{lineage.Execution, lineage.Integrity, lineage.Declared, lineage.Influence} {
		if !a.p.Accepts(t) {
			continue
		}
		ev := lineage.Evidence{Type: t, Ref: "gap-fill", Verification: lineage.SignatureValid}
		if place {
			// Into a place, import adds an OpenLineage event (not signed)
			// or an influence report, nothing else.
			switch {
			case t == lineage.Execution && !a.p.RequireVerified:
				// A run of its own: the record of a run that names two
				// versions of a dataset is capped (two_versions).
				ev.Verification, ev.Ref = lineage.Unsigned, "gap-fill "+e.Key()
			case t != lineage.Influence:
				continue
			}
		}
		switch t {
		case lineage.Integrity:
			from, _ := a.ix.Artifact(e.From)
			to, _ := a.ix.Artifact(e.To)
			ev.FromDigest, ev.ToDigest = from.Digest(), to.Digest()
			if ev.FromDigest == "" && ev.ToDigest == "" {
				continue
			}
		case lineage.Influence:
			ev = a.measurement(1)
		}
		return ev, true
	}
	return lineage.Evidence{}, false
}

// measurement is a signed influence measurement with score s, by a method
// the policy accepts.
func (a *gapAnalysis) measurement(s float64) lineage.Evidence {
	m := "gap-fill"
	if len(a.p.InfluenceMethods) > 0 {
		m = a.p.InfluenceMethods[0]
	}
	return lineage.Evidence{Type: lineage.Influence, Ref: "gap-fill", Method: m, Score: &s, Verification: lineage.SignatureValid}
}

// chunks calls f for each group of up to 64 gaps, by id.
func chunks(n int, f func(base, size int)) {
	for base := 0; base < n; base += 64 {
		f(base, min(64, n-base))
	}
}

// affectedUnder returns which artifacts are affected once the fills of S
// are imported, computed from the sources: a version fill can also lower an
// edge (its copies name an input without a digest, which caps the edge
// they are added to).
func (a *gapAnalysis) affectedUnder(S []*Gap) []bool {
	if len(S) == 0 {
		return slices.Clone(a.r0)
	}
	aff := slices.Clone(a.isSrc)
	vS := a.verdictsUnder(S)
	var vnew []int
	for _, g := range S {
		for _, vi := range g.virt {
			if a.virt[vi].existing < 0 {
				vnew = append(vnew, vi)
			}
		}
	}
	for {
		changed := false
		for i := range a.order {
			if aff[i] {
				continue
			}
			for _, j := range a.inE[i] {
				if aff[a.tail[j]] && vS(j) == Affected {
					aff[i], changed = true, true
					break
				}
			}
			if aff[i] {
				continue
			}
			for _, vi := range a.vin[i] {
				ve := a.virt[vi]
				if slices.Contains(vnew, int(vi)) && aff[ve.from] && a.virtVerdict(ve, S) == Affected {
					aff[i], changed = true, true
					break
				}
			}
		}
		if !changed || (!a.back && len(vnew) == 0) {
			return aff
		}
	}
}

// lowers reports whether adding g's fill to those of S lowers the verdict
// of an edge: only a fill that copies records into an existing edge can
// (version_unknown, a by_name group on a version in the graph, an
// attestation that reaches a version), by adding records that cap it.
func (a *gapAnalysis) lowers(g *Gap, S []*Gap, vS func(int) Status) bool {
	if len(g.virt) == 0 {
		return false
	}
	with := append(slices.Clip(S), g)
	for _, vi := range g.virt {
		if j := a.virt[vi].existing; j >= 0 && a.verdictWith(a.edgeUnder(j, with), with) < vS(j) {
			return true
		}
	}
	return false
}

// limitExact marks the gaps whose fill alone must be analysed on copies:
// within exactLimit, those with the highest upper bound of what they can
// settle, then by key, are kept (exactKept); the others are not ranked.
func (a *gapAnalysis) limitExact(conf *confirmer) {
	var need []*Gap
	for _, g := range a.gaps {
		if g.na == "" && g.Kind.confirms() && (a.lowers(g, nil, conf.vS) || a.lifts(g, nil) || a.conflicts(g)) {
			need = append(need, g)
		}
	}
	if a.exactLimit < 0 || len(need) <= a.exactLimit {
		for _, g := range need {
			g.exactKept = true
		}
		return
	}
	ub := a.reachBound()
	bound := func(g *Gap) int {
		n := 0
		for _, j := range g.edges {
			n += ub[a.head[j]]
		}
		for _, vi := range g.virt {
			n += ub[a.virt[vi].to]
		}
		return min(n, len(a.nr))
	}
	b := make(map[*Gap]int, len(need))
	for _, g := range need {
		b[g] = bound(g)
	}
	slices.SortStableFunc(need, func(x, y *Gap) int {
		if b[x] != b[y] {
			return b[y] - b[x]
		}
		return strings.Compare(x.key, y.key)
	})
	for i, g := range need {
		if i < a.exactLimit {
			g.exactKept = true
		} else {
			g.na = naTooCostly
		}
	}
}

// reachBound returns, for each artifact, an upper bound of the
// needs_review findings reachable from it, itself included: the number of
// paths to them, at most all of them. The graph is acyclic and a.order is
// topological.
func (a *gapAnalysis) reachBound() []int {
	isNR := make([]bool, len(a.order))
	for _, f := range a.nr {
		isNR[f] = true
	}
	toSource := make([]int, len(a.order)) // findings on sources one step away
	for i := range a.order[a.arts:] {
		for _, in := range a.sup[2*(a.arts+i)] {
			toSource[in.from/2]++
		}
	}
	ub := make([]int, len(a.order))
	for i := len(a.order) - 1; i >= 0; i-- {
		n := 0
		if isNR[i] {
			n = 1
		}
		n += toSource[i]
		for _, j := range a.outE[i] {
			n = min(n+ub[a.head[j]], len(a.nr))
		}
		ub[i] = n
	}
	return ub
}

// mayCopy reports whether g's fill may be analysed on a copy of the graph.
func (a *gapAnalysis) mayCopy(g *Gap) bool { return a.exactLimit < 0 || g.exactKept }

// lifts reports whether adding g's fill to those of S raises a cleared edge
// into an artifact the event does not reach now, or, when g's record also
// clears an edge, into any artifact. The edges out of an artifact the
// event does not reach have no verdict in the model (only edges out of what
// the event reaches do). And a cleared edge is not support: the passes that
// find what g's record clears do not see the support it adds, so they would
// count as cleared a finding that the raised edge keeps needs_review. Such
// a fill is analysed on a copy of the graph.
func (a *gapAnalysis) lifts(g *Gap, S []*Gap) bool {
	var with []*Gap
	for _, j := range g.edges {
		if a.verd[j] != Cleared || a.reach[a.head[j]] && !g.blocks {
			continue
		}
		if with == nil {
			with = append(slices.Clip(S), g)
		}
		if a.verdictWith(a.edgeUnder(j, with), with) >= NeedsReview {
			return true
		}
	}
	return false
}

// filledGraph returns a copy of the graph with the records of the fills of
// S imported.
func (a *gapAnalysis) filledGraph(S []*Gap) (*lineage.Index, bool) {
	// A shallow copy: the fills replace edges and append artifacts and
	// edges, and never write into what the copy shares with the graph
	// (fillEdge and applyVersionFill append to clipped slices; Build reads
	// only).
	g := *a.ix.Graph
	c := &g
	c.Artifacts = slices.Clone(c.Artifacts)
	c.Edges = slices.Clone(c.Edges)
	applyVersionFill(c, a, S)
	for j := range c.Edges {
		jj := j
		if j >= len(a.edges) {
			jj = -1
		}
		c.Edges[j] = a.fillEdge(c.Edges[j], jj, S)
	}
	ix, issues := lineage.Build(c)
	return ix, !lineage.HasErrors(issues)
}

// statusesUnder returns the status of each artifact once the fills of S
// are imported, by impact itself; ok is false if the copy does not build.
func (a *gapAnalysis) statusesUnder(S []*Gap) (map[string]Status, bool) {
	ix, ok := a.filledGraph(S)
	if !ok {
		return nil, false
	}
	var srcs []string
	for i, src := range a.isSrc {
		if src {
			srcs = append(srcs, a.order[i])
		}
	}
	isSrc, roots, status, nodes := propagateFixed(ix, srcs, a.p, a.opt)
	for _, f := range sourceFindings(ix, srcs, isSrc, roots, status, nodes, a.opt) {
		status[sourceKey(f.Artifact)] = f.Status
	}
	return status, true
}

// exactAffected is affectedUnder computed by impact on a filled copy.
func (a *gapAnalysis) exactAffected(S []*Gap) []bool {
	st, ok := a.statusesUnder(S)
	if !ok {
		return slices.Clone(a.r0)
	}
	aff := slices.Clone(a.isSrc)
	for i := range a.order {
		if st[a.statusKey(i)] == Affected {
			aff[i] = true
		}
	}
	return aff
}

// verdictsUnder returns the verdict of each edge once the fills of S are
// imported: computed again only for the edges S touches.
func (a *gapAnalysis) verdictsUnder(S []*Gap) func(j int) Status {
	changed := map[int]Status{}
	for _, g := range S {
		for _, j := range g.edges {
			if _, ok := changed[j]; !ok {
				changed[j] = a.verdictWith(a.edgeUnder(j, S), S)
			}
		}
	}
	return func(j int) Status {
		if s, ok := changed[j]; ok {
			return s
		}
		return a.verd[j]
	}
}

// confirmer computes, 64 gaps at a time, which artifacts are affected once
// the fills of S and one more gap are imported. base is affectedUnder(S).
type confirmer struct {
	a       *gapAnalysis
	S       []*Gap
	base    []bool
	vS      func(int) Status
	inS     map[int32]bool
	vnewS   bool
	words   []uint64
	mask    []uint64
	touched []int32 // the artifacts whose word is not 0
	inQ     []bool
	sv      []vlink // the new virtual edges of S that are affected under S
}

// vlink is a virtual edge in a pass: bits of mask flow from → to.
type vlink struct {
	from, to int
	mask     uint64
}

func (a *gapAnalysis) newConfirmer(S []*Gap, base []bool) *confirmer {
	c := &confirmer{a: a, S: S, base: base, vS: a.verdictsUnder(S), inS: map[int32]bool{},
		words: make([]uint64, len(a.order)), mask: make([]uint64, len(a.edges)), inQ: make([]bool, len(a.order))}
	for _, g := range S {
		c.inS[int32(g.id)] = true
		for _, vi := range g.virt {
			if ve := a.virt[vi]; ve.existing < 0 {
				c.vnewS = true
				if a.virtVerdict(ve, S) == Affected {
					c.sv = append(c.sv, vlink{ve.from, ve.to, ^uint64(0)})
				}
			}
		}
	}
	return c
}

// opens reports whether the fill of g, imported with those of S, can make
// any artifact affected that is not affected under S. The first artifact
// that becomes affected on any new path is entered by an edge from an
// affected one whose verdict the fill raises to affected: an edge of g, or
// an edge g's version fill adds. Without one the fill settles nothing by
// confirming, and the bit-parallel pass can skip g. A fill that lowers an
// edge is analysed on its own and always kept.
func (c *confirmer) opens(g *Gap) bool {
	a, S := c.a, c.S
	if a.lowers(g, S, c.vS) || a.lifts(g, S) || a.interacts(g, S) || a.conflicts(g) {
		return true
	}
	with := append(slices.Clip(S), g)
	for _, j := range g.edges {
		if !c.base[a.tail[j]] || c.base[a.head[j]] || c.vS(j) == Affected {
			continue
		}
		if a.verdictWith(a.edgeUnder(j, with), with) == Affected {
			return true
		}
	}
	for _, vi := range g.virt {
		ve := a.virt[vi]
		if ve.existing >= 0 || !c.base[ve.from] || c.base[ve.to] {
			continue
		}
		if a.virtVerdict(ve, with) == Affected {
			return true
		}
	}
	return false
}

// chunk returns one word per artifact: bit c set when the artifact is
// affected once the fills of S and chunk[c] are imported (and not before).
// Only the words of artifacts not affected under S are meaningful, and only
// those in touched are not 0. A fill that lowers an edge is computed on its
// own, from the sources; such an artifact can then also lose its status
// (exact[c], nil otherwise). The words are reused by the next call.
//
// The pass is sparse: bits start at the edges the fills open, from an
// affected artifact, and flow along the edges that pass them, so it visits
// only what the fills can reach. Bits only ever join a word, so the order
// of the visits does not change the result.
func (c *confirmer) chunk(chunk []*Gap) (words []uint64, touched []int32, exact [][]bool) {
	a, S := c.a, c.S
	all := ^uint64(0) >> (64 - len(chunk))
	words, mask := c.words, c.mask
	for _, i := range c.touched {
		words[i] = 0
	}
	c.touched = c.touched[:0]
	exact = make([][]bool, len(chunk))
	var dirty []int
	vlinks := slices.Clone(c.sv)
	for i := range vlinks {
		vlinks[i].mask = all
	}
	for b, g := range chunk {
		low := a.lowers(g, S, c.vS)
		if (low || a.lifts(g, S) || a.conflicts(g)) && !a.mayCopy(g) {
			continue // beyond the limit: no bit, so it settles nothing more
		}
		if a.conflicts(g) {
			// The cap its fill makes falls on edges it does not touch.
			exact[b] = a.exactAffected(append(slices.Clip(S), g))
			continue
		}
		if low || a.interacts(g, S) {
			// Its fill changes what a fill of S adds, or the reverse:
			// computed together, not added up.
			exact[b] = a.affectedUnder(append(slices.Clip(S), g))
			continue
		}
		if a.lifts(g, S) {
			exact[b] = a.exactAffected(append(slices.Clip(S), g))
			continue
		}
		with := append(slices.Clip(S), g)
		for _, j := range g.edges {
			if c.vS(j) == Affected {
				continue
			}
			if a.verdictWith(a.edgeUnder(j, with), with) == Affected {
				if mask[j] == 0 {
					dirty = append(dirty, j)
				}
				mask[j] |= 1 << b
			}
		}
		for _, vi := range g.virt {
			if ve := a.virt[vi]; ve.existing < 0 && a.virtVerdict(ve, with) == Affected {
				vlinks = append(vlinks, vlink{ve.from, ve.to, 1 << b})
			}
		}
	}
	defer func() {
		for _, j := range dirty {
			mask[j] = 0
		}
	}()
	edgeMask := func(j int) uint64 {
		if c.vS(j) == Affected {
			return all
		}
		return mask[j]
	}
	var vout map[int][]vlink
	if len(vlinks) > 0 {
		vout = map[int][]vlink{}
		for _, l := range vlinks {
			vout[l.from] = append(vout[l.from], l)
		}
	}
	var queue []int32
	push := func(i int, m uint64) {
		if m == 0 || c.base[i] || a.isSrc[i] || words[i]|m == words[i] {
			return
		}
		if words[i] == 0 {
			c.touched = append(c.touched, int32(i))
		}
		words[i] |= m
		if !c.inQ[i] {
			c.inQ[i] = true
			queue = append(queue, int32(i))
		}
	}
	if denseGapPasses {
		for i := range a.order {
			if c.base[i] {
				for _, j := range a.outE[i] {
					push(int(a.head[j]), edgeMask(j))
				}
				for _, l := range vout[i] {
					push(l.to, l.mask)
				}
			}
		}
	} else {
		for _, j := range dirty {
			if c.base[a.tail[j]] {
				push(int(a.head[j]), mask[j])
			}
		}
		for _, l := range vlinks {
			if c.base[l.from] {
				push(l.to, l.mask)
			}
		}
	}
	for len(queue) > 0 {
		i := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		c.inQ[i] = false
		w := words[i]
		for _, j := range a.outE[i] {
			push(int(a.head[j]), w&edgeMask(j))
		}
		for _, l := range vout[int(i)] {
			push(l.to, w&l.mask)
		}
	}
	for b, ex := range exact {
		if ex == nil {
			continue
		}
		for i := range words {
			if ex[i] && !c.base[i] {
				if words[i] == 0 {
					c.touched = append(c.touched, int32(i))
				}
				words[i] |= 1 << b
			}
		}
	}
	return words, c.touched, exact
}

// prepareMust builds what the must pass needs: the support graph's out-
// edges, whether it only goes forward, and where each gap labels it.
func (a *gapAnalysis) prepareMust() {
	if a.supOut != nil {
		return
	}
	a.supOut = make([][]int32, len(a.sup))
	a.labelAt = make([][]int32, len(a.gaps))
	a.blockAt = make([][]int32, len(a.gaps))
	for n, ins := range a.sup {
		for _, in := range ins {
			a.supOut[in.from] = append(a.supOut[in.from], int32(n))
			if int(in.from) >= n {
				a.supBack = true
			}
			for _, l := range in.labels {
				if at := a.labelAt[l]; len(at) == 0 || at[len(at)-1] != int32(n) {
					a.labelAt[l] = append(at, int32(n))
				}
			}
			for _, l := range in.blocks {
				if at := a.blockAt[l]; len(at) == 0 || at[len(at)-1] != int32(n) {
					a.blockAt[l] = append(at, int32(n))
				}
			}
		}
	}
	a.mustBuf = [2][]uint64{make([]uint64, len(a.sup)), make([]uint64, len(a.sup))}
	a.mustT = [2][]int32{{}, {}}
	if a.supBack {
		a.comps = findComponents(a.supOut)
	}
}

// components are the strongly connected components of the support graph,
// numbered so that every edge between two of them goes to the higher number.
type components struct {
	of    []int32 // per node: its component
	nodes []int32 // the nodes, grouped by component
	start []int32 // per component: its first place in nodes; one more at the end
}

func (c *components) members(k int32) []int32 { return c.nodes[c.start[k]:c.start[k+1]] }

// findComponents is Tarjan's algorithm with its own stack, since a support
// path can be as long as the graph.
func findComponents(out [][]int32) *components {
	n := len(out)
	c := &components{of: make([]int32, n), nodes: make([]int32, 0, n)}
	num := make([]int32, n) // order of discovery, from 1; 0 is not seen
	low := make([]int32, n)
	next := make([]int32, n) // per node: the out-edges already followed
	for i := range c.of {
		c.of[i] = -1
	}
	var path, open []int32
	var seen, done int32
	visit := func(v int32) {
		seen++
		num[v], low[v] = seen, seen
		path, open = append(path, v), append(open, v)
	}
	for root := range out {
		if num[root] != 0 {
			continue
		}
		visit(int32(root))
		for len(path) > 0 {
			v := path[len(path)-1]
			if int(next[v]) < len(out[v]) {
				w := out[v][next[v]]
				next[v]++
				if num[w] == 0 {
					visit(w)
				} else if c.of[w] < 0 {
					low[v] = min(low[v], num[w])
				}
				continue
			}
			path = path[:len(path)-1]
			if len(path) > 0 {
				p := path[len(path)-1]
				low[p] = min(low[p], low[v])
			}
			if low[v] != num[v] {
				continue
			}
			for {
				w := open[len(open)-1]
				open = open[:len(open)-1]
				c.of[w] = done
				if w == v {
					break
				}
			}
			done++
		}
	}
	// A component is done after every one it leads to: count from the end.
	c.start = make([]int32, done+1)
	for v := range c.of {
		c.of[v] = done - 1 - c.of[v]
		c.start[c.of[v]+1]++
	}
	for k := range done {
		c.start[k+1] += c.start[k]
	}
	c.nodes = c.nodes[:n]
	at := slices.Clone(c.start)
	for v, k := range c.of {
		c.nodes[at[k]] = int32(v)
		at[k]++
	}
	return c
}

// mustPass computes must(v) for each support node, restricted to the gaps
// of chunk: bit c set when every support path to v passes a label of
// chunk[c] (blocks: a block). It returns the nodes whose must is not 0, or
// nil from the dense pass; both are reused by the next call with
// the same blocks.
//
// must is the greatest fixed point, from all-ones, which is exact on a
// support graph with cycles too; the dense pass computes it over every node
// (tests compare). must(v) is 0 unless v is reached from an edge a gap of
// chunk labels, so the sparse pass visits only what those edges reach. When
// every support edge goes forward, it visits the nodes once each, in order.
// Table scope can point back: then it visits the components of the support
// graph in order, and takes the fixed point inside each one.
func (a *gapAnalysis) mustPass(chunk []*Gap, blocks bool) ([]uint64, []int32) {
	a.prepareMust()
	all := ^uint64(0) >> (64 - len(chunk))
	if a.bit == nil {
		a.bit = make([]uint64, len(a.gaps))
	}
	bit := a.bit
	for c, g := range chunk {
		bit[g.id] = 1 << c
	}
	defer func() {
		for _, g := range chunk {
			bit[g.id] = 0
		}
	}()
	labelMask := func(labels []int32) uint64 {
		var m uint64
		for _, l := range labels {
			m |= bit[l]
		}
		return m
	}
	meet := func(must []uint64, n int) uint64 {
		w := all
		for _, in := range a.sup[n] {
			l := in.labels
			if blocks {
				l = in.blocks
			}
			if w &= must[in.from] | labelMask(l); w == 0 {
				break
			}
		}
		return w
	}
	if denseGapPasses {
		must := make([]uint64, len(a.sup))
		for i := range must {
			must[i] = all
		}
		for i := range a.order {
			if a.isSrc[i] {
				must[2*i] = 0
			}
		}
		for {
			changed := false
			for n := range a.sup {
				if (n%2 == 0 && a.isSrc[n/2]) || len(a.sup[n]) == 0 {
					continue
				}
				if w := meet(must, n); w != must[n] {
					must[n], changed = w, true
				}
			}
			if !changed {
				return must, nil
			}
		}
	}
	k := 0
	if blocks {
		k = 1
	}
	must, touched := a.mustBuf[k], a.mustT[k]
	for _, n := range touched {
		must[n] = 0
	}
	touched = touched[:0]
	defer func() { a.mustT[k] = touched }()
	// The heap holds nodes, or components when comps is set.
	comps := a.comps
	var h nodeHeap
	queued := map[int32]bool{}
	enqueue := func(n int32) {
		if comps != nil {
			n = comps.of[n]
		}
		if !queued[n] {
			queued[n] = true
			h.push(n)
		}
	}
	for _, g := range chunk {
		at := a.labelAt[g.id]
		if blocks {
			at = a.blockAt[g.id]
		}
		for _, n := range at {
			enqueue(n)
		}
	}
	fixed := func(n int32) bool { return n%2 == 0 && a.isSrc[n/2] } // must is 0
	var one [1]int32
	for h.len() > 0 {
		one[0] = h.pop()
		nodes := one[:]
		if comps != nil {
			nodes = comps.members(one[0])
		}
		if len(nodes) == 1 {
			if n := nodes[0]; !fixed(n) {
				must[n] = all // an edge to itself does not count
				must[n] = meet(must, int(n))
			}
		} else {
			for _, n := range nodes {
				if !fixed(n) {
					must[n] = all
				}
			}
			for changed := true; changed; {
				changed = false
				for _, n := range nodes {
					if fixed(n) {
						continue
					}
					if w := meet(must, int(n)); w != must[n] {
						must[n], changed = w, true
					}
				}
			}
		}
		for _, n := range nodes {
			if must[n] == 0 {
				continue
			}
			touched = append(touched, n)
			for _, m := range a.supOut[n] {
				if comps == nil || comps.of[m] != comps.of[n] {
					enqueue(m)
				}
			}
		}
	}
	return must, touched
}

// nodeHeap is a min-heap of support nodes.
type nodeHeap []int32

func (h nodeHeap) len() int { return len(h) }

func (h *nodeHeap) push(n int32) {
	*h = append(*h, n)
	s := *h
	for i := len(s) - 1; i > 0; {
		p := (i - 1) / 2
		if s[p] <= s[i] {
			break
		}
		s[p], s[i] = s[i], s[p]
		i = p
	}
}

func (h *nodeHeap) pop() int32 {
	s := *h
	n := s[0]
	last := len(s) - 1
	s[0] = s[last]
	s = s[:last]
	for i := 0; ; {
		l, r, m := 2*i+1, 2*i+2, i
		if l < len(s) && s[l] < s[m] {
			m = l
		}
		if r < len(s) && s[r] < s[m] {
			m = r
		}
		if m == i {
			break
		}
		s[i], s[m] = s[m], s[i]
		i = m
	}
	*h = s
	return n
}

// count fills in the three numbers of every gap, 64 gaps at a time. A
// finding is settled by a confirming record when it becomes affected, or
// when every path to it passes an edge the record clears. A version fill
// that lowers an edge it adds records to is analysed on its own (settled).
//
// Each pass runs only for the gaps whose numbers it can change: the
// affected pass for fills that open an edge (confirmer.opens), the block
// pass for gaps that label a block, the must pass for gaps that can refute
// and for either-way gaps with something to settle. The gaps are grouped
// by the passes they need, so that a chunk runs no pass for nothing.
func (a *gapAnalysis) count() {
	conf := a.newConfirmer(nil, a.r0)
	a.limitExact(conf)
	hasBlock := make([]bool, len(a.gaps))
	for _, ins := range a.sup {
		for _, in := range ins {
			for _, l := range in.blocks {
				hasBlock[l] = true
			}
		}
	}
	var groups [8][]*Gap
	for _, g := range a.gaps {
		if g.na == naTooCostly || g.na == naCycle {
			continue
		}
		cf := g.Kind.confirms() && conf.opens(g)
		bl := g.Kind.confirms() && hasBlock[g.id]
		mu := g.Kind.refutes() || (g.Kind.eitherWay() && (cf || bl))
		key := 0
		if cf {
			key |= 1
		}
		if bl {
			key |= 2
		}
		if mu {
			key |= 4
		}
		groups[key] = append(groups[key], g)
	}
	at := func(w []uint64, i int) uint64 {
		if w == nil {
			return 0
		}
		return w[i]
	}
	for key, gs := range groups[1:] {
		key++
		chunks(len(gs), func(off, size int) {
			chunk := gs[off : off+size]
			var aff, must, block []uint64
			var exact [][]bool
			cand := newCandidates(a)
			if key&1 != 0 {
				var t []int32
				aff, t, exact = conf.chunk(chunk)
				cand.add(t, 1)
			}
			if key&2 != 0 {
				var t []int32
				block, t = a.mustPass(chunk, true)
				cand.add(t, 2)
			}
			if key&4 != 0 {
				var t []int32
				must, t = a.mustPass(chunk, false)
				cand.add(t, 2)
			}
			var settled [64][]bool
			var lowering uint64
			for c, ex := range exact {
				if ex != nil {
					settled[c], lowering = a.settledBy(chunk[c]), lowering|1<<c
					cand.everything()
				}
			}
			for _, f := range cand.findings() {
				af, mf, bf := at(aff, f), at(must, 2*f), at(block, 2*f)
				for w := af | mf | bf | lowering; w != 0; w &= w - 1 {
					c := bits.TrailingZeros64(w)
					g := chunk[c]
					isC := (af>>c&1 == 1 || bf>>c&1 == 1 && !a.entersSource(g)) && !a.keepsSource(g, f)
					if settled[c] != nil {
						isC = settled[c][f]
					}
					isM := mf>>c&1 == 1
					if isC && g.Kind.confirms() {
						g.confirmed++
						if len(g.Findings) < gapListCap {
							g.Findings = append(g.Findings, a.order[f])
						}
					}
					if isM && g.Kind.refutes() {
						g.refuted++
						if len(g.FindingsIfRefuted) < gapListCap {
							g.FindingsIfRefuted = append(g.FindingsIfRefuted, a.order[f])
						}
					}
					if isC && isM && g.Kind.eitherWay() {
						g.either++
					}
				}
			}
		})
	}
}

// candidates collects the needs_review findings a chunk's passes touched,
// to visit only those, in report order.
type candidates struct {
	a   *gapAnalysis
	set map[int]bool
	all bool
}

func newCandidates(a *gapAnalysis) *candidates {
	if a.nrRank == nil {
		a.nrRank = make([]int, len(a.order))
		for i := range a.nrRank {
			a.nrRank[i] = -1
		}
		for r, f := range a.nr {
			a.nrRank[f] = r
		}
	}
	return &candidates{a: a, set: map[int]bool{}}
}

// add adds the touched nodes: artifacts (step 1) or support nodes, whose
// "reached" layer is the artifact's (step 2). nil means every node. So does
// a large share of the graph, as labels on a large cycle reach: visiting
// every finding then costs less than collecting and sorting those touched,
// and a finding no pass touched adds nothing.
func (c *candidates) add(touched []int32, step int) {
	if c.all {
		return
	}
	if touched == nil || len(touched) > max(16, len(c.a.nr)/8) {
		c.all = true
		return
	}
	for _, n := range touched {
		if int(n)%step == 0 {
			if f := int(n) / step; c.a.nrRank[f] >= 0 {
				c.set[f] = true
			}
		}
	}
}

func (c *candidates) everything() { c.all = true }

func (c *candidates) findings() []int {
	if c.all {
		return c.a.nr
	}
	out := make([]int, 0, len(c.set))
	for f := range c.set {
		out = append(out, f)
	}
	slices.SortFunc(out, func(x, y int) int { return c.a.nrRank[x] - c.a.nrRank[y] })
	return out
}

// settledBy returns, by position, the artifacts whose status is no longer
// needs_review once the fill of g is imported, from a copy of the graph with
// the fill, analysed again. Used for the fills the counting passes cannot
// model: a version fill that lowers an edge, which can change table scope.
func (a *gapAnalysis) settledBy(g *Gap) []bool {
	out := make([]bool, len(a.order))
	st, ok := a.statusesUnder([]*Gap{g})
	if !ok {
		return out
	}
	for _, f := range a.nr {
		if s, ok := st[a.statusKey(f)]; !ok || s != NeedsReview {
			out[f] = !a.keepsSource(g, f)
		}
	}
	return out
}

// applyVersionFill adds to g, the graph a was computed on, the records the
// version_unknown fills among S add: copies merged into an existing edge,
// or new edges appended after the existing ones.
func applyVersionFill(g *lineage.Graph, a *gapAnalysis, S []*Gap) {
	for _, x := range S {
		if gr := x.group; gr != nil && !gr.existing {
			applyNameGroup(g, x, gr)
			continue
		}
		for _, vi := range x.virt {
			ve := a.virt[vi]
			if ve.existing >= 0 {
				g.Edges[ve.existing].Evidence = append(slices.Clip(g.Edges[ve.existing].Evidence), ve.edge.Evidence...)
			} else {
				e := ve.edge
				e.Evidence = slices.Clone(e.Evidence)
				g.Edges = append(g.Edges, e)
			}
		}
	}
}

// applyNameGroup adds to g what the two records of a by_name group add:
// the version D of the input, W's edges into it, and R's edges out of it,
// binding it by digest.
func applyNameGroup(g *lineage.Graph, x *Gap, gr *nameGroup) {
	kind := ""
	for _, art := range g.Artifacts {
		if art.ID == x.input {
			kind = art.Kind
		}
	}
	_, hexd, _ := strings.Cut(gr.id, ":")
	g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: gr.id, Kind: kind, Digests: map[string]string{"sha256": hexd},
		Series: []lineage.Membership{{Series: x.input, Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}})
	for _, e := range gr.writes {
		e.To, e.Evidence = gr.id, slices.Clone(e.Evidence)
		g.Edges = append(g.Edges, e)
	}
	for _, e := range gr.reads {
		e.From, e.Evidence = gr.id, slices.Clone(e.Evidence)
		for i := range e.Evidence {
			if e.Evidence[i].Type == lineage.Integrity {
				e.Evidence[i].FromDigest = gr.id
			}
		}
		g.Edges = append(g.Edges, e)
	}
}

// leftOutWhy is lineage.LeftOutWhy for g.
func leftOutWhy(g *lineage.Graph) string {
	self := 0
	for _, e := range g.LeftOutEdges {
		if lineage.SelfEdge(e) {
			self++
		}
	}
	return lineage.LeftOutWhy(len(g.LeftOutEdges), self)
}

// report counts, ranks and phrases the gaps.
func (a *gapAnalysis) report(k int) *GapReport {
	if len(a.ix.Graph.LeftOutEdges) > 0 {
		// The passes and the copies know Edges only: no number is given
		// that an import may not give.
		k = 0
		for _, g := range a.gaps {
			g.na = fmt.Sprintf(naLeftOut, leftOutWhy(a.ix.Graph))
		}
	} else {
		a.count()
	}
	r := &GapReport{NeedsReview: len(a.nr), Ranked: []Gap{}, Limits: GapLimits, ExactLimit: a.exactLimit, all: slices.DeleteFunc(slices.Clone(a.gaps), func(g *Gap) bool { return g.repeats })}
	for _, g := range a.gaps {
		if g.repeats {
			r.repeated = append(r.repeated, g)
		}
	}
	if r.LeftOut = len(a.ix.Graph.LeftOutEdges) > 0; r.LeftOut {
		r.LeftOutWhy = leftOutWhy(a.ix.Graph)
	}
	r.Unpredicted = slices.ContainsFunc(a.gaps, func(g *Gap) bool { return g.na == naLeftOutFill })
	var sug []*Gap
	settles, method := 0, ""
	if k > 1 {
		sug, settles, method = a.suggest(k)
		if len(sug) < 2 {
			sug = nil
		}
		for _, g := range sug {
			g.inSuggestion = true
		}
	}
	var ranked []*Gap
	for _, g := range a.gaps {
		if g.repeats {
			continue
		}
		if g.na != "" {
			a.finish(g)
			nr := NotRankedGap{Kind: g.Kind, At: g.At, Reason: g.na}
			if g.na == naTooCostly || g.na == naMeasured {
				nr.Action = g.Action
			}
			r.NotRanked = append(r.NotRanked, nr)
			continue
		}
		if g.confirmed > 0 || g.refuted > 0 || g.inSuggestion {
			a.finish(g)
			ranked = append(ranked, g)
		} else {
			r.NoLeverage++
			if a.opt.ListNoLeverage {
				a.finish(g)
				r.NoLeverageGaps = append(r.NoLeverageGaps, *g)
			}
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		x, y := ranked[i], ranked[j]
		if x.either != y.either {
			return x.either > y.either
		}
		if x.confirmed != y.confirmed {
			return x.confirmed > y.confirmed
		}
		if x.refuted != y.refuted {
			return x.refuted > y.refuted
		}
		return x.key < y.key
	})
	idx := map[*Gap]int{}
	for i, g := range ranked {
		idx[g] = i
		r.Ranked = append(r.Ranked, *g)
	}
	if sug != nil {
		s := &Suggestion{K: k, Settles: settles, Method: method}
		for _, g := range sug {
			s.Gaps = append(s.Gaps, idx[g])
		}
		r.Suggestion = s
	}
	return r
}

// finish sets the public counts, place and action of g. Only ranked gaps
// are finished: the others are counted, not shown.
func (a *gapAnalysis) finish(g *Gap) {
	num := func(n int) *int { return &n }
	if g.Kind.confirms() {
		g.IfConfirmed = num(g.confirmed)
	}
	if g.Kind.refutes() {
		g.IfRefuted = num(g.refuted)
	}
	if g.Kind.eitherWay() {
		g.EitherWay = num(g.either)
	}
	if g.Findings == nil {
		g.Findings = []string{}
	}
	var first *lineage.Edge
	if len(g.edges) > 0 {
		first = &a.edges[g.edges[0]]
	}
	step := func() string {
		if first != nil && strings.Contains(first.Relation, "://") {
			return first.Relation
		}
		return ""
	}
	switch g.Kind {
	case GapByName:
		g.At = GapAt{Run: g.ref, Step: step(), Input: g.input}
		if gr := g.group; gr != nil {
			g.At.WrittenBy = gr.writer
			wrote := fmt.Sprintf("add the originTrace_digest facet with that digest to %s in the event of run %s, which wrote it, and import that event again", g.input, gr.writer)
			if !gr.olWriter {
				wrote = fmt.Sprintf("import a record of %s that names that version of %s as its output, by digest", runName(gr.writer), g.input)
			}
			g.Action = fmt.Sprintf("record which version of %s %s read, and where it came from: list its digest, with its uri, for that input in %s and import it again; and %s. Both records are needed: either alone settles nothing",
				g.input, runName(g.ref), runName(g.ref), wrote)
		}
	case GapIncompleteRun:
		g.At = GapAt{Run: g.ref, Step: step()}
		g.Action = fmt.Sprintf("import the record of a completed run of %s (%s did not complete)", stepName(step()), runName(g.ref))
	case GapTwoVersions:
		g.At = GapAt{Run: g.ref, Artifact: g.dataset, Version: g.named}
		var others []string
		for _, vi := range g.virt {
			e := a.virt[vi].edge
			o := e.From
			if g.side == lineage.SideInput {
				o = e.To
			}
			if !slices.Contains(others, o) {
				others = append(others, o)
			}
		}
		va, _ := a.ix.Artifact(g.named)
		list, with := "its output", "its inputs"
		if g.side == lineage.SideInput {
			list, with = "an input", "its output"
		}
		verb, it := "wrote", "it"
		if g.side == lineage.SideInput {
			verb = "read"
		}
		if d := va.Digest(); !strings.HasPrefix(d, g.named) {
			it = "its digest, " + d + "," // the ID is not its digest
		}
		g.Action = fmt.Sprintf("%s names more than one version of %s as its %s; if it %s %s, sign an attestation of the run that lists %s as %s, with %s by digest (%s), with a key in the trust root and import it with -trust",
			runName(g.ref), strings.Join(g.datasets, " and of "), g.side, verb, g.named, it, list, with, strings.Join(others, ", "))
	case GapUnverified:
		g.At = GapAt{Run: g.ref, Step: step()}
		key, scope := "a key in the trust root", ""
		if first != nil {
			for _, ev := range first.Evidence {
				if ev.Ref == g.ref && verification(ev, a.opt.Trust) == lineage.OutOfScope {
					// The reason the graph shows (a builder, a method) is
					// better than only the signer's name.
					if why := a.opt.Trust.EvidenceScope(ev); why != "" || scope == "" {
						key, scope = "a key the trust root trusts for it", " ("+outOfScopeNote(ev, a.opt.Trust)+")"
					}
				}
			}
		}
		if first != nil && slices.ContainsFunc(first.Evidence, func(ev lineage.Evidence) bool { return ev.Ref == g.ref && ev.Type == lineage.Influence }) {
			g.Action = fmt.Sprintf("sign influence report %s with %s%s, write the signed report to a new file and import that with -trust; keep the file of the earlier report as it is: once it is changed, a later check of the measurement recorded from it fails, and that keeps the edge from clearing", g.ref, key, scope)
			scope = ""
		} else if isFileRef(g.ref) {
			g.Action = fmt.Sprintf("sign the attestations in %s with %s and import them again with -trust", g.ref, key)
		} else {
			g.Action = fmt.Sprintf("sign an attestation of %s (inputs and outputs by digest) with %s and import it with -trust", runName(g.ref), key)
		}
		g.Action += scope + a.reachClause(g)
	case GapNotAccepted:
		g.At = GapAt{Edge: first.Key()}
		switch {
		case len(g.reach) > 0:
			_, v, _ := strings.Cut(g.reach[0], "\x00")
			g.Action = fmt.Sprintf("record %s -[%s]-> %s with evidence the policy accepts (%s)", first.From, first.Relation, v, acceptedTypes(a.p))
		case a.intoPlace(*first):
			g.Action = fmt.Sprintf("record %s with evidence the policy accepts that can name an output without a digest: an influence report, or an OpenLineage event if execution is accepted (%s)", first.Key(), acceptedTypes(a.p))
		default:
			g.Action = fmt.Sprintf("record %s with evidence the policy accepts (%s)", first.Key(), acceptedTypes(a.p))
		}
		g.Action += a.reachClause(g)
	case GapVersionUnknown:
		g.At = GapAt{Artifact: g.table, Version: g.version}
		var wrote, read, attRead []string // attRead: read by an attestation, by uri
		for _, vi := range g.virt {
			ve := a.virt[vi]
			for _, ev := range ve.edge.Evidence {
				if ev.Ref == "" {
					continue
				}
				if ve.to == a.pos[g.version] && !slices.Contains(wrote, ev.Ref) {
					wrote = append(wrote, ev.Ref)
				} else if ve.from == a.pos[g.version] && !slices.Contains(read, ev.Ref) {
					read = append(read, ev.Ref)
					if !olRecord(ev) {
						attRead = append(attRead, ev.Ref)
					}
				}
			}
		}
		if len(wrote) > 0 {
			g.At.Run = wrote[0]
		} else if len(read) > 0 {
			g.At.Run = read[0]
		}
		var parts []string
		if len(wrote) > 0 {
			parts = append(parts, fmt.Sprintf("record which version of %s %s wrote: add the originTrace_digest facet (or a dataset version facet) to that output in the run's event, and import the event again. After the import, %s itself stays a finding: the run's earlier record still names it, so it keeps its edges. That is expected, not an error",
				g.table, runList(wrote), g.table))
		}
		if len(read) > 0 {
			if va, _ := a.ix.Artifact(g.version); va.Digest() != "" {
				// The digest goes in the originTrace_digest facet, not in
				// datasetVersion. The version facet alone names another
				// artifact (the table at that version, with no digest), so
				// it does not settle the gap and the action does not offer it.
				var olRead []string
				for _, r := range read {
					if !slices.Contains(attRead, r) {
						olRead = append(olRead, r)
					}
				}
				if len(olRead) > 0 {
					parts = append(parts, fmt.Sprintf("record which version of %s %s read: the originTrace_digest facet with %s on that input in the run's event, imported again", g.table, runList(olRead), va.Digest()))
				}
				if len(attRead) > 0 {
					parts = append(parts, fmt.Sprintf("record which version of %s %s read: list %s for that input in the attestation and import it again", g.table, runList(attRead), va.Digest()))
				}
			} else {
				// No digest for an attestation to list: only an event can
				// name this version, by its dataset version facet.
				parts = append(parts, fmt.Sprintf("record which version of %s %s read: the dataset version facet of %s on that input in the run's event, imported again", g.table, runList(read), g.version))
			}
		}
		if len(parts) == 0 {
			parts = append(parts, fmt.Sprintf("record which version of %s the steps that wrote or read it used", g.table))
		}
		g.Action = strings.Join(parts, "; ")
	case GapSeveralKeys:
		g.At = GapAt{Edge: first.Key()}
	case GapInfluenceMissing, GapInfluenceClose:
		g.At = GapAt{Edge: first.Key()}
		if g.na == naMeasured {
			g.Action = fmt.Sprintf("measure the influence of %s on %s again (threshold %.3g)%s, and build a new graph from the reports that hold: this graph keeps the measurement that stops the edge from clearing, whatever is imported",
				first.From, first.To, a.p.Threshold, methodClause(a.p))
			break
		}
		g.Action = fmt.Sprintf("measure the influence of %s on %s%s and import the report", first.From, first.To, methodClause(a.p))
	case GapInvalidByName:
		g.At = GapAt{Run: g.ref, Input: g.input}
		g.Action = fmt.Sprintf("replace %s, whose signature is invalid, with a valid record that binds %s by digest", runName(g.ref), g.input)
	}
	if g.Action != "" && g.na != naMeasured {
		g.Action += a.recheckClause(g)
	}
}

// reachClause says, for a gap whose record reaches a version instead of a
// place, which version the record names and that the place stays a finding.
func (a *gapAnalysis) reachClause(g *Gap) string {
	if len(g.reach) == 0 {
		return ""
	}
	var parts []string
	for _, r := range g.reach {
		p, v, _ := strings.Cut(r, "\x00")
		parts = append(parts, fmt.Sprintf("%s as %s, its version in the graph", p, v))
	}
	return fmt.Sprintf(". The record names the output by digest: %s. %s itself stays a finding, since the run's earlier record names it",
		strings.Join(parts, "; "), strings.Join(placesOf(g.reach), ", "))
}

func placesOf(reach []string) []string {
	var out []string
	for _, r := range reach {
		p, _, _ := strings.Cut(r, "\x00")
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// runName names the records with ref: a run (OpenLineage run ID), or the
// file an attestation was imported from.
func runName(ref string) string {
	switch {
	case ref == "":
		return "the record of this edge"
	case isFileRef(ref):
		return "the record in " + ref
	}
	return "run " + ref
}

func isFileRef(ref string) bool {
	return !strings.Contains(ref, "://") && (strings.HasSuffix(ref, ".json") || strings.HasSuffix(ref, ".jsonl"))
}

func runList(refs []string) string {
	if len(refs) == 1 {
		return runName(refs[0])
	}
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = runName(r)
	}
	return strings.Join(names, ", ")
}

func stepName(step string) string {
	if step == "" {
		return "the same step"
	}
	return step
}

func acceptedTypes(p lineage.Policy) string {
	if len(p.AcceptEvidence) == 0 {
		return "any type"
	}
	var ts []string
	for _, t := range p.AcceptEvidence {
		ts = append(ts, string(t))
	}
	s := strings.Join(ts, ", ")
	if p.RequireVerified {
		s += "; signed with a key in the trust root"
	}
	return s
}

func methodClause(p lineage.Policy) string {
	if len(p.InfluenceMethods) == 0 {
		return ""
	}
	return " with a method in influence_methods (" + strings.Join(p.InfluenceMethods, ", ") + ")"
}

// cycleWith reports whether the edges the fills of S and g add close a cycle
// together, edges into a source among them. No single edge does
// (versionEdges, placeEdges, nameGroup), but two can: two versions of one
// table that both derive from it cannot each be the version the other's run
// read.
func (a *gapAnalysis) cycleWith(S []*Gap, g *Gap) bool {
	out := map[int][]int{} // the edges the fills add
	back := false
	for _, x := range append(slices.Clip(S), g) {
		for _, e := range x.adds {
			out[e[0]] = append(out[e[0]], e[1])
			back = back || e[0] > e[1]
		}
	}
	if !back { // every edge follows the topological order
		return false
	}
	for _, e := range g.adds {
		if a.reachesWith(e[1], e[0], out) {
			return true
		}
	}
	return false
}

// cyclic reports whether the fills of S close a cycle together.
func (a *gapAnalysis) cyclic(S []*Gap) bool {
	for i, g := range S {
		if a.cycleWith(S[:i], g) {
			return true
		}
	}
	return false
}

// alternative reports whether g and a gap of S are two answers to one
// question: version_unknown gaps of the same table, for different versions,
// that copy a record in common. The record names one version of the table
// it wrote or read, not both, so a suggestion takes at most one of them.
// Import accepts both records (the run then wrote two versions), which is
// why the suggestion has to leave them out itself.
func alternative(g *Gap, S []*Gap) bool {
	if g.Kind != GapVersionUnknown {
		return false
	}
	return slices.ContainsFunc(S, func(x *Gap) bool {
		if x == g || x.Kind != GapVersionUnknown || x.table != g.table || x.version == g.version {
			return false
		}
		for r := range x.records {
			if g.records[r] {
				return true
			}
		}
		return false
	})
}

// alternatives reports whether S holds two gaps that are alternatives.
func alternatives(S []*Gap) bool {
	return slices.ContainsFunc(S, func(g *Gap) bool { return alternative(g, S) })
}

// interacts reports whether g's fill and a fill of S concern the same run:
// a run with a gap of each, or a run whose record one fill copies (a
// version fill, either side of a by_name group) and the other changes.
// Their effects then do not add up, and g is evaluated together with S.
func (a *gapAnalysis) interacts(g *Gap, S []*Gap) bool {
	if len(S) == 0 {
		return false
	}
	mine := a.gapRuns(g)
	if len(mine) == 0 {
		return false
	}
	for _, x := range S {
		if x == g {
			continue
		}
		for r := range a.gapRuns(x) {
			if mine[r] {
				return true
			}
		}
	}
	return false
}

// gapRuns returns the runs g's fill concerns: its own, those whose records
// its version or by_name fill copies, and a by_name group's writer.
func (a *gapAnalysis) gapRuns(g *Gap) map[string]bool {
	runs := map[string]bool{}
	if g.ref != "" {
		runs[g.ref] = true
	}
	addEdge := func(e lineage.Edge) {
		for _, ev := range e.Evidence {
			if ev.Ref != "" {
				runs[ev.Ref] = true
			}
		}
	}
	for _, vi := range g.virt {
		ve := a.virt[vi]
		addEdge(ve.edge)
		for _, e := range ve.chain {
			addEdge(e)
		}
	}
	if gr := g.group; gr != nil {
		if gr.writer != "" {
			runs[gr.writer] = true
		}
		for _, e := range gr.writes {
			addEdge(e)
		}
		for _, e := range gr.reads {
			addEdge(e)
		}
	}
	return runs
}

// suggest chooses the gaps of the suggestion. With at most k gaps to fill,
// filling all of them is a choice too, and greedy can miss it: it stops when
// no gap gains anything alone. It is taken when it settles more, without the
// gaps that add nothing. Greedy's choice stays when import would refuse the
// fills together (they close a cycle), and in the rare case where one fill
// lowers what the others settle.
func (a *gapAnalysis) suggest(k int) ([]*Gap, int, string) {
	S, _, method := a.choose(k)
	n, ok := a.settledOnCopy(S)
	if !ok {
		return nil, 0, "" // import may refuse them together: suggest nothing
	}
	return S, n, method
}

// settledOnCopy counts the needs_review findings that are affected once the
// fills of S are imported, by impact on a copy of the graph with their
// records: the number every suggestion reports, whatever the passes
// predicted. ok is false when the copy does not build.
func (a *gapAnalysis) settledOnCopy(S []*Gap) (n int, ok bool) {
	if len(S) == 0 {
		return 0, true
	}
	st, ok := a.statusesUnder(S)
	if !ok {
		return 0, false
	}
	for _, f := range a.nr {
		if st[a.statusKey(f)] == Affected {
			n++
		}
	}
	return n, true
}

// maxFillings bounds the ways of filling every gap that choose compares:
// one per combination of answers when some gaps are alternatives.
const maxFillings = 16

// choose picks the gaps of the suggestion, with the count the passes give.
//
// "Filling every gap" takes one answer to each question where gaps are
// alternatives, so there can be several ways to do it: choose compares
// them all, and claims all_gaps only when greedy's choice or the best of
// them settles at least as much as every one. With more ways than
// maxFillings, or one larger than k, or one import refuses, it claims
// nothing and keeps greedy's.
func (a *gapAnalysis) choose(k int) ([]*Gap, int, string) {
	S, settled := a.greedy(k)
	fills, ok := a.fillings(k, S)
	if !ok {
		return S, settled, SuggestGreedy
	}
	var best []*Gap
	bestN := -1
	for _, all := range fills {
		if sameGaps(all, S) {
			if settled > bestN {
				best, bestN = slices.Clone(S), settled
			}
			continue
		}
		n, ok := a.settledTogether(all)
		if !ok {
			return S, settled, SuggestGreedy
		}
		if n > bestN {
			best, bestN = all, n
		}
	}
	if bestN <= settled {
		return S, settled, SuggestAll
	}
	all, n := best, bestN
	for i := len(all) - 1; i >= 0; i-- { // greedy's choices last
		rest := slices.Delete(slices.Clone(all), i, i+1)
		if m, ok := a.settledTogether(rest); ok && m >= n {
			all, n = rest, m
		}
	}
	return all, n, SuggestAll
}

// fillings returns every way of filling all the gaps that can confirm: the
// gaps that are no one's alternative, with one maximal set of answers from
// each group of alternatives. Greedy's choices come first in each, in its
// order, then the rest in the order of the gaps. ok is false when there are
// more than maxFillings ways, or one has more than k gaps.
func (a *gapAnalysis) fillings(k int, S []*Gap) (fills [][]*Gap, ok bool) {
	var pool []*Gap
	for _, g := range a.gaps {
		if g.Kind.confirms() && g.na == "" {
			pool = append(pool, g)
		}
	}
	// Groups of alternatives: gaps joined, directly or through others, by
	// sharing a record. The others are in every filling.
	group := make(map[*Gap]int, len(pool))
	var groups [][]*Gap
	for _, g := range pool {
		if _, seen := group[g]; seen || !alternative(g, pool) {
			continue
		}
		id := len(groups)
		members := []*Gap{g}
		group[g] = id
		for i := 0; i < len(members); i++ {
			for _, h := range pool {
				if _, seen := group[h]; !seen && alternative(h, []*Gap{members[i]}) {
					group[h] = id
					members = append(members, h)
				}
			}
		}
		groups = append(groups, members)
	}
	// The maximal sets of each group with no two alternatives.
	answers := make([][][]*Gap, len(groups))
	total := 1
	for i, members := range groups {
		if len(members) > 12 {
			return nil, false
		}
		for mask := 1; mask < 1<<len(members); mask++ {
			var set []*Gap
			for j, g := range members {
				if mask&(1<<j) != 0 {
					set = append(set, g)
				}
			}
			if alternatives(set) {
				continue
			}
			maximal := true
			for j, g := range members {
				if mask&(1<<j) == 0 && !alternative(g, set) {
					maximal = false
					break
				}
			}
			if maximal {
				answers[i] = append(answers[i], set)
			}
		}
		total *= len(answers[i])
		if total > maxFillings {
			return nil, false
		}
	}
	choice := make([]int, len(groups))
	for {
		in := map[*Gap]bool{}
		for _, g := range pool {
			if _, alt := group[g]; !alt {
				in[g] = true
			}
		}
		for i, c := range choice {
			for _, g := range answers[i][c] {
				in[g] = true
			}
		}
		var all []*Gap
		for _, g := range S {
			if in[g] {
				all = append(all, g)
			}
		}
		for _, g := range pool {
			if in[g] && !slices.Contains(S, g) {
				all = append(all, g)
			}
		}
		if len(all) > k {
			return nil, false
		}
		fills = append(fills, all)
		i := 0
		for ; i < len(choice); i++ {
			if choice[i]++; choice[i] < len(answers[i]) {
				break
			}
			choice[i] = 0
		}
		if i == len(choice) {
			return fills, true
		}
	}
}

// sameGaps reports whether S and T hold the same gaps.
func sameGaps(S, T []*Gap) bool {
	return len(S) == len(T) && !slices.ContainsFunc(S, func(g *Gap) bool { return !slices.Contains(T, g) })
}

// settledTogether counts the needs_review findings that become affected once
// the fills of S are imported. Fills that add edges, or raise a cleared one,
// are analysed on a copy of the graph; ok is false when import would refuse
// them together, or when -gaps-exact allows no copy.
func (a *gapAnalysis) settledTogether(S []*Gap) (n int, ok bool) {
	if a.cyclic(S) {
		return 0, false
	}
	if slices.ContainsFunc(S, a.needsCopy) {
		if a.exactLimit == 0 {
			return 0, false
		}
		st, ok := a.statusesUnder(S)
		if !ok {
			return 0, false
		}
		for _, f := range a.nr {
			if st[a.statusKey(f)] == Affected {
				n++
			}
		}
		return n, true
	}
	aff := a.affectedUnder(S)
	for _, f := range a.nr {
		if aff[f] {
			n++
		}
	}
	return n, true
}

// needsCopy reports whether g's fill, together with others, may do what the
// passes do not model: add edges, which can close a cycle, or raise a cleared
// edge into an artifact the event does not reach.
func (a *gapAnalysis) needsCopy(g *Gap) bool {
	return len(g.virt) > 0 || g.group != nil || slices.ContainsFunc(g.edges, func(j int) bool {
		return a.verd[j] == Cleared && !a.reach[a.head[j]]
	})
}

// greedy chooses up to k gaps that can confirm: at each step the one that
// settles the most further needs_review findings if confirmed together with
// those chosen before, and whose fill import accepts together with theirs.
// It stops when no gap adds any.
func (a *gapAnalysis) greedy(k int) ([]*Gap, int) {
	var S []*Gap
	settled := 0
	refused := map[*Gap]bool{} // import refuses its fill together with S
	for len(S) < k {
		base := a.affectedUnder(S)
		conf := a.newConfirmer(S, base)
		var cands []*Gap
		for _, g := range a.gaps {
			if g.Kind.confirms() && g.na == "" && !slices.Contains(S, g) && !refused[g] && !alternative(g, S) && conf.opens(g) {
				cands = append(cands, g)
			}
		}
		var best *Gap
		bestN := 0
		chunks(len(cands), func(off, size int) {
			chunk := cands[off : off+size]
			words, touched, exact := conf.chunk(chunk)
			cand := newCandidates(a)
			cand.add(touched, 1)
			var n [64]int
			for _, f := range cand.findings() {
				for w := words[f]; w != 0; w &= w - 1 {
					n[bits.TrailingZeros64(w)]++
				}
			}
			for c, ex := range exact {
				if ex == nil {
					continue
				}
				// A fill that lowers an edge can also unsettle: its gain
				// is what it settles in all, minus what S settles.
				n[c] = -settled
				for _, f := range a.nr {
					if ex[f] {
						n[c]++
					}
				}
			}
			for c, g := range chunk {
				if n[c] <= bestN {
					continue
				}
				if a.cycleWith(S, g) {
					refused[g] = true
					continue
				}
				best, bestN = g, n[c]
			}
		})
		if best == nil {
			break
		}
		S = append(S, best)
		settled = 0
		aff := a.affectedUnder(S)
		for _, f := range a.nr {
			if aff[f] {
				settled++
			}
		}
	}
	return S, settled
}
