// Package impact answers: when a source is revoked, which derived artifacts
// must be re-evaluated, why, and on what evidence?
//
// Each edge gets a verdict under a policy:
//
//	propagate  the policy reaches the child through this edge
//	review     evidence is missing or not accepted; a human must decide
//	block      evidence shows the policy does NOT reach the child
//	           (influence measured below threshold)
//
// An artifact's status is the best path from the source, where a path is only
// as strong as its weakest edge (max over paths of min over edges).
package impact

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"math/bits"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/jsonstream"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Status of a descendant after an event. Ordered: Cleared < NeedsReview < Affected.
type Status int

const (
	Cleared Status = iota
	NeedsReview
	Affected
)

func (s Status) String() string {
	switch s {
	case Affected:
		return "affected"
	case NeedsReview:
		return "needs_review"
	default:
		return "cleared"
	}
}

// MarshalText makes Status render as its name in JSON.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a Status written by MarshalText.
func (s *Status) UnmarshalText(b []byte) error {
	switch string(b) {
	case "affected":
		*s = Affected
	case "needs_review":
		*s = NeedsReview
	case "cleared":
		*s = Cleared
	default:
		return fmt.Errorf("unknown status %q", b)
	}
	return nil
}

// Mode selects the propagation rule.
type Mode string

const (
	// ModeEvidence uses typed evidence and policy triggers (default).
	ModeEvidence Mode = "evidence"
	// ModeAncestry is the baseline: every descendant is affected (PROV-style traversal).
	ModeAncestry Mode = "ancestry"
)

// Hop is one edge on the explanation path.
type Hop struct {
	Edge    string `json:"edge"`
	Verdict Status `json:"verdict"`
	Note    string `json:"note"`
	// edge is 1 + the number of the edge (Graph.RecordedEdge; 0: not set). It is
	// not in the JSON: an index is not stable across imports (#43).
	edge int
}

// EdgeIndex returns the number of the hop's edge in the analyzed graph
// (lineage.Graph.RecordedEdge): its index in Edges, or, for an edge left out
// for a cycle, len(Edges) + its index in LeftOutEdges. Edge, the key, is text for people; two edges with the same from,
// relation and to share it.
func (h Hop) EdgeIndex() (int, bool) { return h.edge - 1, h.edge > 0 }

// Finding is the outcome for one artifact.
//
// Its explanation path is not stored in the finding: it is a chain of
// nodes, one per reached artifact, each pointing to the node of the
// artifact it was reached from, so a report holds one hop per artifact
// rather than one path per finding (#35). Path, Hops and Len read it.
type Finding struct {
	Artifact string
	Status   Status
	// Caveat qualifies a cleared finding when some path from the source to
	// the artifact crosses a declared-only edge or an artifact without a
	// digest. It never changes Status.
	Caveat string
	// NoMargin marks a cleared finding that rests on an edge cleared with
	// no margin: the policy sets no clear_margin and one of the edge's
	// accepted measurements has no stderr (or stderr 0), so a noisy
	// measurement just below the threshold cleared it (#116). It is cleared
	// only because of such edges: were they needs_review, it would not be.
	// It never changes Status.
	NoMargin bool

	last *pathNode // the last hop of the path; nil when there is none
	hole string    // set only while Report.WriteJSON marshals a skeleton
}

// pathNode is one hop of an explanation path. parent is the hop before it,
// nil at the first hop. Hops of a propagation path belong to the artifact
// they lead to (to); a key revocation finding chains all of its hops, which
// all lead to its artifact.
type pathNode struct {
	hop      Hop
	from, to string // the edge's ends
	src      string // where the path starts: from of the first hop
	parent   *pathNode
	depth    int // hops up to and including this one
	// enc is the hop as WriteJSON writes it in a path at indent encIn, once
	// written: every finding whose path goes through this node, at that
	// indent, writes the same bytes.
	enc   []byte
	encIn string
	// first[s] is the first hop of the path whose verdict is s, nil if none.
	first [Affected + 1]*pathNode
}

func newNode(h Hop, from, to string, parent *pathNode) *pathNode {
	n := &pathNode{hop: h, from: from, to: to, src: from, parent: parent, depth: 1}
	if parent != nil {
		n.src, n.depth, n.first = parent.src, parent.depth+1, parent.first
	}
	if h.Verdict >= Cleared && h.Verdict <= Affected && n.first[h.Verdict] == nil {
		n.first[h.Verdict] = n
	}
	return n
}

// NewFinding returns a finding with the given path, for building reports
// outside Analyze (tests). Every hop is taken to lead to artifact.
func NewFinding(artifact string, status Status, path []Hop, caveat string) Finding {
	f := Finding{Artifact: artifact, Status: status, Caveat: caveat}
	for _, h := range path {
		f.last = newNode(h, "", artifact, f.last)
	}
	return f
}

// Len returns the number of hops on the path.
func (f Finding) Len() int {
	if f.last == nil {
		return 0
	}
	return f.last.depth
}

// Path returns the explanation path from the source, as a new slice.
func (f Finding) Path() []Hop {
	path := make([]Hop, f.Len())
	for n := f.last; n != nil; n = n.parent {
		path[n.depth-1] = n.hop
	}
	return path
}

// Hops yields the hops from position from (0-based) to the end of the path.
func (f Finding) Hops(from int) iter.Seq2[int, Hop] {
	return func(yield func(int, Hop) bool) {
		if f.last == nil || from >= f.last.depth {
			return
		}
		nodes := make([]*pathNode, f.last.depth-max(from, 0))
		for n := f.last; n != nil && n.depth > from; n = n.parent {
			nodes[n.depth-1-max(from, 0)] = n
		}
		for _, n := range nodes {
			if !yield(n.depth-1, n.hop) {
				return
			}
		}
	}
}

// Source returns the artifact the path starts from ("" without a path).
func (f Finding) Source() string {
	if f.last == nil {
		return ""
	}
	return f.last.src
}

// Parent returns the artifact whose path this one continues, and the
// number of hops they share; "" and 0 when every hop of the path leads to
// this finding's own artifact (a path from the source in one hop, or a key
// revocation finding). The parent is itself a finding of the same result.
func (f Finding) Parent() (string, int) {
	n := f.last
	for n != nil && n.to == f.Artifact {
		n = n.parent
	}
	if n == nil {
		return "", 0
	}
	return n.to, n.depth
}

// Reason returns the note of the decisive hop: the first hop where the path
// drops to its final status, or the last hop if the path never drops.
func (f Finding) Reason() string {
	if f.last == nil {
		return ""
	}
	if f.Status != Affected && f.Status >= Cleared && f.Status <= Affected {
		if n := f.last.first[f.Status]; n != nil {
			return n.hop.Note
		}
	}
	return f.last.hop.Note
}

// MarshalJSON writes the finding with its whole path, as before #35.
func (f Finding) MarshalJSON() ([]byte, error) {
	if f.hole != "" {
		return json.Marshal(f.hole)
	}
	return json.Marshal(struct {
		Artifact string `json:"artifact"`
		Status   Status `json:"status"`
		Basis    string `json:"basis,omitempty"`
		Path     []Hop  `json:"path,omitempty"`
		Caveat   string `json:"caveat,omitempty"`
		NoMargin bool   `json:"no_clear_margin,omitempty"`
	}{f.Artifact, f.Status, f.Basis(), f.Path(), f.Caveat, f.NoMargin})
}

// BasisInfluence is the basis of a cleared finding: an influence
// measurement below the threshold, the only evidence that clears an edge
// (decide). Influence is experimental (ClearedNote).
const BasisInfluence = "influence"

// Basis names the evidence a finding's status rests on, when that matters
// to the reader: BasisInfluence for a cleared finding, "" otherwise.
func (f Finding) Basis() string {
	if f.Status == Cleared {
		return BasisInfluence
	}
	return ""
}

// PolicyResult groups findings under one policy.
type PolicyResult struct {
	Policy   lineage.Policy `json:"policy"`
	Findings []Finding      `json:"findings"`
	// scopeNotes explain the table-scope roots that paths brought in;
	// Analyze adds them to the report's notes.
	scopeNotes []string
	// srcs is where Analyze started the propagation; nil in a result built
	// elsewhere (tests).
	srcs []string
}

// Count returns how many findings have status s.
func (r PolicyResult) Count(s Status) int {
	n := 0
	for _, f := range r.Findings {
		if f.Status == s {
			n++
		}
	}
	return n
}

// Report is the full answer for one event.
type Report struct {
	// Schema names the JSON layout: Schema.
	Schema string        `json:"schema"`
	Event  lineage.Event `json:"event"`
	// Sources are the artifacts the event's target names, when it names
	// more than the one artifact with that ID: a dataset series and all its
	// versions. Empty when the target is a single artifact.
	Sources []string       `json:"sources,omitempty"`
	Mode    Mode           `json:"mode"`
	Results []PolicyResult `json:"results"`
	Notes   []string       `json:"notes,omitempty"`

	// twoSpellings, when set, says that the event is on what the target
	// names as typed and in lower case (Options.looseSources).
	twoSpellings string
}

// Schema names the layout of Report as JSON. A release may add fields to
// it under the same name; a change that is not compatible gets a new name.
const Schema = "origin-trace/impact/v1"

// WriteJSON writes the report as indented JSON, exactly as json.Encoder
// with SetIndent("", "  ") writes it, but one finding at a time: the paths
// of all findings together can be much larger than the graph (#35).
// It keeps the encoded hops in the report, so two goroutines must not write
// the same report at once.
func (r *Report) WriteJSON(w io.Writer) error {
	sp, err := jsonstream.New()
	if err != nil {
		return err
	}
	skel := *r
	skel.Results = nil
	if r.Results != nil {
		skel.Results = make([]PolicyResult, len(r.Results))
	}
	var all []*Finding
	for k, res := range r.Results {
		skel.Results[k].Policy = res.Policy
		if res.Findings == nil {
			continue
		}
		skel.Results[k].Findings = make([]Finding, len(res.Findings))
		for i := range res.Findings {
			skel.Results[k].Findings[i].hole = sp.Token(len(all))
			all = append(all, &r.Results[k].Findings[i])
		}
	}
	b, err := json.MarshalIndent(&skel, "", "  ")
	if err != nil {
		return err
	}
	fw := findingWriter{}
	return sp.Write(w, append(b, '\n'), len(all), func(w io.Writer, i int, indent string) error {
		return fw.write(w, all[i], indent)
	})
}

// findingWriter writes a finding as json.MarshalIndent(f, indent, "  ")
// does, byte for byte, without marshalling its path again for every
// finding. Paths share their prefixes (one node per reached artifact,
// #35), but in the JSON each finding repeats its whole path: marshalling
// it per finding costs time in the length of the output times the cost of
// encoding. Each node's hop is encoded once, at the first finding whose
// path holds it, and copied after that.
type findingWriter struct {
	buf []byte
}

func (fw *findingWriter) write(w io.Writer, f *Finding, indent string) error {
	in1, in2 := indent+"  ", indent+"    "
	b := append(fw.buf[:0], '{', '\n')
	field := func(name string) {
		b = append(b, in1...)
		b = append(b, '"')
		b = append(b, name...)
		b = append(b, '"', ':', ' ')
	}
	str := func(s string) error {
		e, err := json.Marshal(s)
		b = append(b, e...)
		return err
	}
	field("artifact")
	if err := str(f.Artifact); err != nil {
		return err
	}
	b = append(b, ',', '\n')
	field("status")
	st, err := json.Marshal(f.Status)
	if err != nil {
		return err
	}
	b = append(b, st...)
	if basis := f.Basis(); basis != "" {
		b = append(b, ',', '\n')
		field("basis")
		if err := str(basis); err != nil {
			return err
		}
	}
	if n := f.Len(); n > 0 {
		b = append(b, ',', '\n')
		field("path")
		b = append(b, '[', '\n')
		nodes := make([]*pathNode, n)
		for x := f.last; x != nil; x = x.parent {
			nodes[x.depth-1] = x
		}
		for k, x := range nodes {
			if x.enc == nil || x.encIn != in2 {
				e, err := json.MarshalIndent(x.hop, in2, "  ")
				if err != nil {
					return err
				}
				x.enc, x.encIn = e, in2
			}
			if k > 0 {
				b = append(b, ',', '\n')
			}
			b = append(b, in2...)
			b = append(b, x.enc...)
		}
		b = append(b, '\n')
		b = append(b, in1...)
		b = append(b, ']')
	}
	if f.Caveat != "" {
		b = append(b, ',', '\n')
		field("caveat")
		if err := str(f.Caveat); err != nil {
			return err
		}
	}
	if f.NoMargin {
		b = append(b, ',', '\n')
		field("no_clear_margin")
		b = append(b, "true"...)
	}
	b = append(b, '\n')
	b = append(b, indent...)
	b = append(b, '}')
	fw.buf = b
	_, err = w.Write(b)
	return err
}

// Options tune Analyze.
type Options struct {
	Mode Mode
	// PolicyID restricts analysis to one attached policy (rights events only).
	PolicyID string
	// Trust, if set, is the current trust root. It can only downgrade the
	// verification stored in the graph: valid evidence whose signer is now
	// revoked counts as revoked_key. It never upgrades; Reverified does that.
	// It also supplies revoked_at for key_revoked events.
	Trust *trust.Root
	// Reverified: the graph is the result of reverify.Apply with Trust.
	// Evidence still unverified then had no source record to check, and
	// key_revoked says so instead of suggesting -reverify.
	Reverified bool
	// ListNoLeverage makes RankGaps fill GapReport.NoLeverageGaps, so that
	// a test can compare a count of 0 with import too.
	ListNoLeverage bool

	// unmargined: decide returns needs_review instead of cleared when the
	// clearing measurement has no margin (markNoMargin).
	unmargined bool
	// target is the event's target as Analyze resolved it.
	target string
	// notCleared, when set, is why decide's cleared counts as needs_review
	// on every edge: the policy may not be about what the event names
	// (otherKeyPolicy).
	notCleared string
	// looseSources, when set, is why every source that another one leads to
	// is a finding (looseSources, Report.twoSpellings).
	looseSources string
}

// Analyze computes the impact of ev on the lineage in ix.
func Analyze(ix *lineage.Index, ev lineage.Event, opt Options) (*Report, error) {
	if opt.Mode == "" {
		opt.Mode = ModeEvidence
	}
	if opt.Mode != ModeEvidence && opt.Mode != ModeAncestry {
		return nil, fmt.Errorf("unknown mode %q", opt.Mode)
	}
	if !ev.Type.Valid() {
		return nil, fmt.Errorf("unknown event type %q", ev.Type)
	}
	rep := &Report{Schema: Schema, Event: ev, Mode: opt.Mode}
	if orphans := ix.ModelsWithoutInputs(); len(orphans) > 0 {
		verb := "models have"
		if len(orphans) == 1 {
			verb = "model has"
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d %s no recorded inputs and cannot be evaluated: %s",
			len(orphans), verb, shortList(orphans, 5)))
	}
	if note := compromisedNote(ix, opt); note != "" {
		rep.Notes = append(rep.Notes, note)
	}
	if opt.Trust != nil {
		rep.Notes = append(rep.Notes,
			"trust root applied: valid evidence signed by a key now revoked counts as revoked_key, or as valid_at_signing_revoked_now if its recorded signed_at is before revoked_at (downgrade only; -reverify or origin-trace-keyless verify -write to upgrade)")
	}

	if ev.Type == lineage.KeyRevoked {
		res, notes := keyRevocation(ix, ev.Target, opt.Trust, opt.Reverified)
		rep.Results = []PolicyResult{res}
		rep.Notes = append(rep.Notes,
			"key revocation invalidates evidence signed by the key; it does not by itself revoke any usage right")
		rep.Notes = append(rep.Notes, notes...)
		if len(rep.Results[0].Findings) == 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("no evidence in the graph is signed by %q", ev.Target))
		}
		return rep, nil
	}

	sources := ix.Resolve(ev.Target)
	// own are the sources that ev.Target names, all but those of the target
	// as typed when that is another spelling.
	own := sources
	// A Postgres table typed with an uppercase scheme or host: import writes
	// those in lowercase (#54). What the target as typed names is a source
	// too: a graph from an older release has such IDs, and a record may use
	// the text as a name, which must not hide the table.
	if c, changed := lineage.PostgresHostLower(ev.Target); changed {
		if s := ix.Resolve(c); len(s) > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("%s normalized to %s (RFC 3986: scheme and host are case-insensitive)", ev.Target, c))
			all, typed := slices.Clone(s), len(sources) > 0
			for _, id := range sources {
				if !slices.Contains(s, id) {
					rep.Notes = append(rep.Notes, fmt.Sprintf("%s is a source too: %s names it, as typed", id, ev.Target))
					all = append(all, id)
				}
			}
			if typed && (len(all) > len(s) || slices.ContainsFunc(s, func(id string) bool { return !slices.Contains(sources, id) })) {
				rep.twoSpellings = fmt.Sprintf("the event is on %s and on what %s names, as typed: it may mean only one of them", c, ev.Target)
			}
			ev.Target, rep.Event.Target, sources, own = c, c, all, s
		}
	}
	if len(sources) == 0 {
		return nil, unknownTarget(ix, ev.Target)
	}
	if canon, ok := ix.AliasOf(ev.Target); ok {
		rep.Sources = sources
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s has the same content (digest) as %s; the event applies to %s", ev.Target, canon, canon))
	} else if len(sources) > 1 || sources[0] != ev.Target {
		rep.Sources = sources
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s names a dataset; the event applies to its %d %s: %s",
			ev.Target, len(sources), plural(len(sources), "artifact", "artifacts"), shortList(sources, 10)))
	}

	isSource := make(map[string]bool, len(sources))
	for _, s := range sources {
		isSource[s] = true
	}
	for _, root := range sortedKeys(tableRoots(ix, sources, isSource)) {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s is in the graph without a version; what was derived from it is marked needs_review at least, since which version it used is not known", root))
	}

	var policies []lineage.Policy
	var uncovered []string // the sources that none of policies applies to
	attached := false      // policies are the graph's, not a builtin one
	switch ev.Type {
	case lineage.ArtifactRevoked:
		policies = []lineage.Policy{{ID: "builtin:artifact-revoked", Source: ev.Target, Trigger: lineage.TriggerUse}}
		rep.Notes = append(rep.Notes, "artifact withdrawal follows any derivation (use trigger); attached usage policies are not consulted")
	default: // dataset / derived rights
		policies = policiesFor(ix, ev.Target, sources)
		if opt.PolicyID != "" {
			policies = filterPolicy(policies, opt.PolicyID)
			if len(policies) == 0 {
				return nil, fmt.Errorf("policy %q is not attached to %q", opt.PolicyID, ev.Target)
			}
		}
		if attached = len(policies) > 0; !attached {
			policies = []lineage.Policy{{ID: "builtin:default-use", Source: ev.Target, Trigger: lineage.TriggerUse}}
			rep.Notes = append(rep.Notes, fmt.Sprintf("no policy attached to %s; defaulting to use trigger", ev.Target))
		} else if opt.PolicyID == "" {
			uncovered = withoutPolicy(ix, policies, ev.Target, sources, own)
		}
	}

	if len(uncovered) > 0 {
		policies = append(policies, lineage.Policy{ID: "builtin:default-use", Source: ev.Target, Trigger: lineage.TriggerUse})
		rep.Notes = append(rep.Notes, fmt.Sprintf("no policy attached to %s, which %s names; defaulting to use trigger for %s",
			shortList(uncovered, 10), ev.Target, plural(len(uncovered), "it", "them")))
	}
	opt.target = ev.Target
	seen := map[string]bool{}
	noMargin := 0
	for i, p := range policies {
		srcs := sources
		switch {
		case len(uncovered) > 0 && i == len(policies)-1:
			srcs = uncovered
		case attached:
			srcs = attachedSources(ix, p, ev.Target, sources, own)
		}
		opt.notCleared = otherKeyPolicy(ix, srcs, p, ev.Target)
		opt.looseSources = cmp.Or(rep.twoSpellings, looseSources(ix, srcs, p, ev.Target))
		res := propagate(ix, srcs, p, opt)
		res.srcs = srcs
		noMargin += markNoMargin(ix, srcs, p, opt, res.Findings)
		for _, n := range res.scopeNotes {
			if !seen[n] {
				seen[n] = true
				rep.Notes = append(rep.Notes, n)
			}
		}
		rep.Results = append(rep.Results, res)
	}
	if n := rep.Count(Cleared); n > 0 {
		rep.Notes = append(rep.Notes, ClearedNote(n))
	}
	if noMargin > 0 {
		rep.Notes = append(rep.Notes, NoMarginNote(noMargin))
	}
	return rep, nil
}

// markNoMargin sets NoMargin on the cleared findings fs of policy p that
// rest on an edge cleared with no margin, and returns how many. Such a
// finding is no longer cleared when those edges are needs_review instead:
// propagation runs again with them so, only when p sets no clear_margin
// and something is cleared (a clear_margin above 0 gives every
// measurement a margin).
func markNoMargin(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options, fs []Finding) int {
	if p.ClearMargin > 0 || !slices.ContainsFunc(fs, func(f Finding) bool { return f.Status == Cleared }) {
		return 0
	}
	opt.unmargined = true
	strict := propagateStatuses(ix, srcs, p, opt)
	n := 0
	for i := range fs {
		if fs[i].Status == Cleared && strict[fs[i].Artifact] != Cleared {
			fs[i].NoMargin = true
			n++
		}
	}
	return n
}

// NoMarginText marks a cleared finding with NoMargin in reports.
const NoMarginText = "cleared with no margin: " + NoMarginReason

// NoMarginReason is NoMarginText without its label, for reports that set
// the label apart.
const NoMarginReason = "the policy sets no clear_margin and a measurement has no stderr, or stderr 0, so a measurement just below the threshold, within its noise, clears it"

// NoMarginNote says that n cleared findings rest on a measurement with no
// margin (#116).
func NoMarginNote(n int) string {
	return fmt.Sprintf("%d cleared %s on influence measurements with no margin: the policy sets no clear_margin and the measurements have no stderr, or stderr 0, so a noisy measurement just below the threshold clears; set clear_margin (docs/propagation.md)",
		n, plural(n, "result rests", "results rest"))
}

// ClearedNote says that n cleared findings rest on influence, which is
// experimental. Only a measured influence below the threshold clears an
// edge (decide), so every cleared finding rests on one.
func ClearedNote(n int) string {
	return fmt.Sprintf("%d cleared %s on influence measurements, which are experimental: a per-edge score does not compose over several steps, so check a clearance before relying on it (docs/limits.md)",
		n, plural(n, "result rests", "results rest"))
}

// Count is the number of findings with status s, over every policy.
func (r *Report) Count(s Status) int {
	n := 0
	for _, pr := range r.Results {
		for _, f := range pr.Findings {
			if f.Status == s {
				n++
			}
		}
	}
	return n
}

// unknownTarget explains a target that names nothing: for name@version
// whose series exists, it lists the versions the graph has.
func unknownTarget(ix *lineage.Index, target string) error {
	if i := strings.LastIndex(target, "@"); i > 0 {
		series, version := target[:i], target[i+1:]
		if vs := ix.VersionNames(series); len(vs) > 0 {
			return fmt.Errorf("dataset %q has no version %q in the graph; its versions: %s", series, version, shortList(vs, 10))
		}
	}
	return fmt.Errorf("unknown artifact %q", target)
}

// policiesFor returns the policies attached to the target, to its series
// (when the target is one version) and to each of its versions, without
// duplicates, in graph order. A policy is attached to an artifact, however
// it names it: one on t@v1 applies after a record gives that version a
// digest, and so another ID.
func policiesFor(ix *lineage.Index, target string, sources []string) []lineage.Policy {
	names := map[string]bool{target: true}
	isSource := map[string]bool{}
	for _, s := range sources {
		names[s], isSource[s] = true, true
		if a, ok := ix.Artifact(s); ok {
			for _, m := range a.Series {
				names[m.Series] = true // the table's policies apply to each of its versions
			}
		}
	}
	var out []lineage.Policy
	for _, p := range ix.Graph.Policies {
		if names[p.Source] || slices.ContainsFunc(ix.Resolve(p.Source), func(id string) bool { return isSource[id] }) {
			out = append(out, p)
		}
	}
	return out
}

// policySources returns where a policy's propagation starts: every source
// of the event that the policy's source names (namedSources): one version,
// say, or a dataset and its versions. A policy on the table of one of several
// sources, when the table is not a source, starts from all of them, as in
// v0.27.2: which of them a record put in the table may be wrong.
func policySources(ix *lineage.Index, p lineage.Policy, target string, sources []string) []string {
	if p.Source == target || !slices.Contains(sources, p.Source) && slices.ContainsFunc(sources, func(id string) bool {
		a, _ := ix.Artifact(id)
		return a.InSeries(p.Source)
	}) {
		return sources
	}
	return namedSources(ix, p, target, sources)
}

// namedSources returns the sources that p's source names (Index.Resolve). A
// record can add to them, not take one away.
func namedSources(ix *lineage.Index, p lineage.Policy, target string, sources []string) []string {
	if p.Source == target {
		return sources
	}
	// Every source that p names, not only the first: another record may
	// have used the same name for something else.
	of := namedBy(ix, p)
	if out := slices.DeleteFunc(slices.Clone(sources), func(id string) bool { return !of[id] }); len(out) > 0 {
		return out
	}
	return sources
}

// namedBy is the set of artifacts that p's source names.
func namedBy(ix *lineage.Index, p lineage.Policy) map[string]bool {
	of := map[string]bool{}
	for _, id := range ix.Resolve(p.Source) {
		of[id] = true
	}
	return of
}

// attachedSources is policySources for a policy of the graph. When the event
// is on two spellings, one policy on ev.Target is on what that names (own),
// not on what only the text as typed names.
func attachedSources(ix *lineage.Index, p lineage.Policy, target string, sources, own []string) []string {
	if p.Source == target {
		return own
	}
	return policySources(ix, p, target, sources)
}

// withoutPolicy returns the sources that no policy of ps names: the
// versions of a dataset, say, when only another version has a policy of its
// own. An event on one of them alone would use the default policy, so an
// event on the dataset does too, for them.
func withoutPolicy(ix *lineage.Index, ps []lineage.Policy, target string, sources, own []string) []string {
	covered := map[string]bool{}
	for _, p := range ps {
		srcs := own
		if p.Source != target {
			srcs = namedSources(ix, p, target, sources)
		}
		for _, s := range srcs {
			covered[s] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(sources), func(s string) bool { return covered[s] })
}

// looseSources says why the sources srcs of p, for an event on target, may
// not all be p's, or "". With one policy for some of the event's sources, a
// source of that policy that derives from another source is a finding, also
// when the policy is on one of them by its ID: of
// the run that starts from the other. A record that gives the other source
// a name or a key that p uses puts both in one run, so there it stays one.
func looseSources(ix *lineage.Index, srcs []string, p lineage.Policy, target string) string {
	if p.Source == target || len(srcs) < 2 {
		return ""
	}
	if slices.Contains(srcs, p.Source) {
		// v0.27.2 started from this source only, so another one that derives
		// from it was a finding.
		return fmt.Sprintf("policy %s is on %s, and the event names other sources too: it may mean only one of them", p.ID, p.Source)
	}
	named := namedBy(ix, p)
	for _, s := range srcs {
		if !named[s] {
			return fmt.Sprintf("policy %s is on %s, which does not name %s", p.ID, p.Source, s)
		}
		if a, _ := ix.Artifact(s); a.KeyCount() > 1 || !namedByKey(a, p.Source) {
			return fmt.Sprintf("policy %s is on %s, and that this names %s rests on what a record says: if that record is wrong, only one of the sources has the policy", p.ID, p.Source, s)
		}
	}
	return ""
}

// otherKeyPolicy says why p cannot clear anything for an event on target,
// or "". A source with more than one key (Artifact.KeyCount) may be two
// things that a wrong record joined, and a policy may be attached to it by
// a name or a place that a wrong record gave it: then p may be about the other thing,
// and the measurements it accepts say nothing about what the event names.
func otherKeyPolicy(ix *lineage.Index, srcs []string, p lineage.Policy, target string) string {
	if p.Trigger == lineage.TriggerUse || p.Source == target {
		return ""
	}
	pd, okP := lineage.FullDigest(p.Source)
	td, okT := lineage.FullDigest(target)
	if okP && target == lineage.DigestID(pd) || okT && p.Source == lineage.DigestID(td) {
		return "" // one digest, in full and as an ID
	}
	named := namedBy(ix, p)
	for _, s := range srcs {
		if !named[s] {
			return fmt.Sprintf("policy %s is on %s, which does not name %s, so never cleared", p.ID, p.Source, s)
		}
		a, _ := ix.Artifact(s)
		if a.KeyCount() > 1 {
			return fmt.Sprintf("policy %s is on %s, and the event names %s as %s: records say they are one artifact, but the policy may be about another, so never cleared", p.ID, p.Source, s, target)
		}
		if !namedByKey(a, p.Source) {
			return fmt.Sprintf("policy %s is on %s, which is only a name or a place that a record gave %s, so never cleared", p.ID, p.Source, s)
		}
	}
	return ""
}

// severalKeys says which ends of e have more than one key
// (Artifact.KeyCount), or "". Such an artifact may be two things that a
// wrong record joined, and a measurement does not say which of them it was
// of: it clears no edge of either.
func severalKeys(ix *lineage.Index, e lineage.Edge) string {
	var ends []string
	for _, id := range []string{e.From, e.To} {
		if a, _ := ix.Artifact(id); a.KeyCount() > 1 {
			ends = append(ends, id)
		}
	}
	switch len(ends) {
	case 0:
		return ""
	case 1:
		return ends[0] + " has more than one digest, version or earlier ID"
	}
	return strings.Join(ends, " and ") + " each have more than one digest, version or earlier ID"
}

func filterPolicy(ps []lineage.Policy, id string) []lineage.Policy {
	for _, p := range ps {
		if p.ID == id {
			return []lineage.Policy{p}
		}
	}
	return nil
}

// verification returns the status of ev for analysis: the result of its last
// check (lineage.Evidence.Current),
// re-evaluated when the trust root now lists the signer as revoked. Such
// evidence is valid_at_signing_revoked_now when its verified signed_at is
// before revoked_at, else revoked_key; evidence without signed_at is always
// revoked_key, and claimed_at never counts. Valid evidence that the graph
// shows is outside its signer's scope (trust.Root.EvidenceScope) is
// out_of_scope. Evidence with no recorded result counts as unverified.
func verification(ev lineage.Evidence, root *trust.Root) lineage.Verification {
	ev = ev.Current()
	v := ev.Verification
	if v == "" {
		return lineage.Unverified
	}
	switch v {
	case lineage.SignatureValid, lineage.RevokedKey, lineage.ValidAtSigningRevokedNow:
		at, _, revoked := root.Revocation(ev.Signer)
		// Only downgrade: a stored signed_at never lifts a recorded
		// revoked_key, since whoever edits the graph can write one.
		if v == lineage.RevokedKey {
			return v
		}
		if revoked {
			if signedBefore(ev.SignedAt, at) {
				return lineage.ValidAtSigningRevokedNow
			}
			return lineage.RevokedKey
		}
		if root.EvidenceScope(ev) != "" {
			return lineage.OutOfScope
		}
	}
	return v
}

// compromisedNote: evidence that origin-trace-keyless checked records the
// identity the certificate matched then. An identity revoked as compromised
// under another ID (added to the trust root later, say) changes nothing
// until the certificate is matched again, by origin-trace-keyless verify, or
// until -reverify counts the evidence as unverified.
func compromisedNote(ix *lineage.Index, opt Options) string {
	if opt.Trust == nil || opt.Reverified {
		return ""
	}
	ids := opt.Trust.CompromisedIdentities()
	if len(ids) == 0 {
		return ""
	}
	compromised := map[string]bool{}
	for _, id := range ids {
		compromised[id] = true
	}
	n := 0
	for _, e := range ix.Graph.RecordedEdges() {
		for _, ev := range e.Evidence {
			ev = ev.Current()
			switch ev.Verification {
			case lineage.SignatureValid, lineage.RevokedKey, lineage.ValidAtSigningRevokedNow:
				if ev.Checks != nil && !compromised[ev.Signer] {
					n++
				}
			}
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("trust root has compromised identities [%s]; %d evidence checked by origin-trace-keyless keeps the identity its certificate matched then, so a compromised identity applies to it only after origin-trace-keyless verify or with -reverify",
		strings.Join(ids, ","), n)
}

// signedBefore reports whether a verified signing time is strictly before t.
func signedBefore(signedAt string, t time.Time) bool {
	st, err := time.Parse(time.RFC3339, signedAt)
	return err == nil && st.Before(t)
}

// effective is the status that counts under policy p: verification, with
// valid_at_signing_revoked_now counted as valid only when p sets
// accept_signed_before_revocation and the trust root gives the revocation
// reason rotated, and as revoked_key otherwise.
func effective(ev lineage.Evidence, root *trust.Root, p lineage.Policy) lineage.Verification {
	v := verification(ev, root)
	if v != lineage.ValidAtSigningRevokedNow {
		return v
	}
	if _, reason, ok := root.Revocation(ev.Current().Signer); ok && reason == trust.Rotated && p.AcceptSignedBeforeRevocation {
		if root.EvidenceScope(ev) != "" {
			return lineage.OutOfScope
		}
		return lineage.SignatureValid
	}
	return lineage.RevokedKey
}

// verdict decides how policy p crosses edge e.
//
// Evidence whose signature check failed (invalid_signature) never counts, for
// any evidence type and whether or not the policy sets require_verified: its
// content may have been altered after signing.
func verdict(ix *lineage.Index, e lineage.Edge, p lineage.Policy, opt Options) (Status, string) {
	if opt.Mode == ModeAncestry {
		return Affected, "ancestry baseline: every derivation propagates"
	}
	all := e.Evidence
	kept, invalid := dropInvalid(e.Evidence)
	e.Evidence = kept
	counted := countedEvidence(ix, e, p, opt)
	byName := onlyByName(kept, counted)
	outcomes := notComplete(kept, counted)
	twoVersions := runTwoVersions(ix, e, kept, counted)
	// A record with an invalid signature never counts, but one that names
	// the input without a digest still keeps a measurement from clearing:
	// a record that was replaced or altered (impact -reverify marks it
	// invalid) must not turn needs_review into cleared. It never blocks
	// affected and never lifts a cap (final review of #78). An invalid
	// record is never stronger than it would be if valid, so an outcome
	// record, which does not block cleared when valid, adds nothing.
	invalidByName := onlyByName(all, counted) && !byName
	s, note := decide(ix, e, p, opt)
	if s == Cleared {
		// Every measurement on the edge has a say in a clear, counted or
		// not; none of them can make the edge affected.
		if why, isInvalid := doubt(all, p, opt); why != "" {
			s = NeedsReview
			note += ", but " + why
			if isInvalid { // the note says what it does
				invalid = slices.DeleteFunc(invalid, func(t string) bool { return t == string(lineage.Influence) })
			}
		}
	}
	if len(invalid) > 0 {
		note = fmt.Sprintf("%s; evidence with invalid signature ignored [%s]", note, strings.Join(uniq(invalid), ","))
	}
	if byName {
		// The records name the input without a digest: it may be the same
		// location or table with other content. Never affected, and never
		// cleared: a measurement on an input known only by name does not
		// say which content was measured.
		s = NeedsReview
		note += "; input named without a digest (by table name or uri), so needs_review at most and never cleared"
	}
	if invalidByName && s == Cleared {
		s = NeedsReview
		note += "; a record with an invalid signature names the input without a digest, so never cleared"
	}
	if s == Cleared {
		// Not in doubt, but it may be about something else.
		if ends := severalKeys(ix, e); ends != "" {
			s = NeedsReview
			note += "; " + ends + ", and the measurement does not say which it was of, so never cleared"
		} else if opt.notCleared != "" {
			s = NeedsReview
			note += "; " + opt.notCleared
		}
	}
	if len(outcomes) > 0 && s != Cleared {
		// Only runs that did not complete record the edge: the input was
		// read, the output may hold none, part or all of what was written.
		s = NeedsReview
		note += fmt.Sprintf("; recorded only by runs that did not complete (outcome %s), so needs_review at most", strings.Join(outcomes, ","))
	}
	if len(twoVersions) > 0 && s != Cleared {
		// A run that names two versions of one dataset: one of its records
		// is wrong, or it wrote (read) several; this edge may not be real.
		s = NeedsReview
		note += "; " + twoVersionsNote(twoVersions) + ", so needs_review at most"
	}
	return s, note
}

// doubt says why the measurements evs of an edge keep it from clearing under
// p, or "". An edge clears only when both hold:
//
//   - they agree: every measurement by a method the policy accepts, whether
//     or not it counts, is below the threshold with its margin;
//   - none is in doubt: no measurement, by any method, was checked and did
//     not verify as valid (invalid_signature, unknown_key, revoked_key,
//     out_of_scope, identity_mismatch), or the last check could not confirm
//     it (lineage.Evidence.Unconfirmed). One that is not signed, or was never
//     checked, is not in doubt: whether it counts is for require_verified.
//
// Which record came first, or states the later time, never matters: import
// keeps every measurement (lineage.AddEvidence), and choosing one of them
// could clear an edge that another keeps. invalid reports whether the
// measurement named has an invalid signature.
func doubt(evs []lineage.Evidence, p lineage.Policy, opt Options) (why string, invalid bool) {
	var high, bad *lineage.Evidence // the highest that does not agree; the highest in doubt
	for i := range evs {
		ev := &evs[i]
		if ev.Type != lineage.Influence || ev.Score == nil {
			continue
		}
		if p.AcceptsMethod(ev.Method) && *ev.Score+clearMargin(*ev, p) >= p.Threshold && (high == nil || *ev.Score > *high.Score) {
			high = ev
		}
		doubted := ev.Unconfirmed()
		switch effective(*ev, opt.Trust, p) {
		case lineage.SignatureValid, lineage.Unsigned, lineage.Unverified:
		default:
			doubted = true
		}
		if doubted && (bad == nil || *ev.Score > *bad.Score) {
			bad = ev
		}
	}
	ev, end := high, "keeps it from clearing"
	if ev == nil {
		if ev = bad; ev == nil {
			return "", false
		}
		end = "leaves it in doubt"
	}
	v := effective(*ev, opt.Trust, p)
	return fmt.Sprintf("a measurement of %.3g %s %s", *ev.Score, statusClause(*ev, v, opt.Trust), end), v == lineage.InvalidSignature
}

// statusClause describes a measurement by its status v.
func statusClause(ev lineage.Evidence, v lineage.Verification, root *trust.Root) string {
	if ev.Unconfirmed() {
		return "(" + string(v) + ": the last check did not confirm it)"
	}
	ev = ev.Current()
	switch v {
	case lineage.OutOfScope:
		if n := outOfScopeNote(ev, root); n != "" {
			return "out of its signer's scope (" + n + ")"
		}
		return "out of its signer's scope"
	case lineage.RevokedKey:
		if ev.Signer != "" {
			return "signed by " + ev.Signer + ", revoked"
		}
		return "signed by a revoked key or identity"
	}
	return "(" + string(v) + ")"
}

// runTwoVersions returns the conflicts (lineage.RunTwoVersions) that the
// two_versions cap rests on: kept evidence on e (all but invalid
// signatures) is the OpenLineage record of a run that names e's output, or
// input, as one of two or more versions of a dataset (#126). Whether a
// record contradicts itself does not depend on the policy, so any kept
// record sets the cap. It is lifted, as the by_name cap is, only by a
// counted execution or integrity record of a completed run that is not
// itself such a record: an attestation of the run that lists the version,
// say. It never blocks cleared: a measurement below the threshold holds
// whether or not the run wrote the version.
func runTwoVersions(ix *lineage.Index, e lineage.Edge, kept, counted []lineage.Evidence) []lineage.RunVersions {
	var out []lineage.RunVersions
	for _, ev := range kept {
		for _, c := range ix.TwoVersions(e, ev) {
			if !slices.ContainsFunc(out, func(x lineage.RunVersions) bool { return x.Run == c.Run && x.Side == c.Side && x.Dataset == c.Dataset }) {
				out = append(out, c)
			}
		}
	}
	if len(out) == 0 || slices.ContainsFunc(counted, func(ev lineage.Evidence) bool {
		return recordsRun(ev) && ev.Outcome == "" && len(ix.TwoVersions(e, ev)) == 0
	}) {
		return nil
	}
	return out
}

// twoVersionsNote names the runs and the versions of the two_versions cap.
func twoVersionsNote(cs []lineage.RunVersions) string {
	var parts []string
	for _, c := range cs {
		verb := "wrote"
		if c.Side == lineage.SideInput {
			verb = "read"
		}
		vs := make([]string, len(c.Versions))
		for i, v := range c.Versions {
			vs[i] = v
			if slices.Contains(c.NotRecorded, v) {
				vs[i] += " (dataset not recorded)"
			}
		}
		parts = append(parts, fmt.Sprintf("run %s names %d versions of %s as %s (%s): it %s one, or its records are wrong", c.Run, len(c.Versions), c.Dataset, c.Side, strings.Join(vs, ", "), verb))
	}
	return strings.Join(parts, "; ")
}

// countedEvidence returns the evidence decide counts on e: valid for the
// edge (Index.ValidEvidence), of a type the policy accepts, and verified
// when the policy requires it. Only this evidence can lift a cap below: a
// record the decision ignores must not make the edge count as usual again.
func countedEvidence(ix *lineage.Index, e lineage.Edge, p lineage.Policy, opt Options) []lineage.Evidence {
	var out []lineage.Evidence
	for _, ev := range e.Evidence {
		if !ix.ValidEvidence(e, ev) || !p.Accepts(ev.Type) {
			continue
		}
		if p.RequireVerified && effective(ev, opt.Trust, p) != lineage.SignatureValid {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// recordsRun reports whether ev is a record of the step itself (execution
// or integrity), the only evidence that can say how the input was named
// or whether the run completed. declared and influence cannot.
func recordsRun(ev lineage.Evidence) bool {
	return ev.Type == lineage.Execution || ev.Type == lineage.Integrity
}

// onlyByName reports whether the by_name cap applies. It is set by any
// kept evidence (all but invalid signatures) that names the input without
// a digest (Evidence.ByName), whether or not the policy counts it: what a
// record says about the input does not depend on the policy, and a
// measurement that cannot say which content it measured must not clear.
// It is lifted only by a counted execution or integrity record of a
// completed run that binds the input by digest: a run that did not
// complete says nothing about which content its output holds, so it would
// let a measurement clear an input known by name only. A record of the
// same type and ref as one that names the input by name does not lift it
// either: one attestation that names its input both ways, or was imported
// before v0.20.0 without by_name and again since. The rule depends on the
// evidence only, never on the edge's relation.
func onlyByName(kept, counted []lineage.Evidence) bool {
	if !slices.ContainsFunc(kept, func(ev lineage.Evidence) bool { return ev.ByName }) {
		return false
	}
	return !slices.ContainsFunc(counted, func(ev lineage.Evidence) bool {
		return recordsRun(ev) && !ev.ByName && ev.Outcome == "" &&
			!slices.ContainsFunc(kept, func(x lineage.Evidence) bool { return x.ByName && x.Type == ev.Type && x.Ref == ev.Ref })
	})
}

// notComplete returns the outcomes, sorted, when kept evidence includes
// records of runs that did not complete and no counted execution or
// integrity record is of a run that completed; otherwise nil. declared
// evidence does not lift it. Influence evidence measures the data, not the
// run, and may still clear the edge.
func notComplete(kept, counted []lineage.Evidence) []string {
	var out []string
	for _, ev := range kept {
		if ev.Outcome != "" && !slices.Contains(out, string(ev.Outcome)) {
			out = append(out, string(ev.Outcome))
		}
	}
	if len(out) == 0 || slices.ContainsFunc(counted, func(ev lineage.Evidence) bool { return recordsRun(ev) && ev.Outcome == "" }) {
		return nil
	}
	slices.Sort(out)
	return out
}

// dropInvalid splits evidence into what may count and the types of evidence
// whose recorded verification is invalid_signature.
func dropInvalid(evs []lineage.Evidence) (kept []lineage.Evidence, invalid []string) {
	for _, ev := range evs {
		if ev.Current().Verification == lineage.InvalidSignature {
			invalid = append(invalid, string(ev.Type))
			continue
		}
		kept = append(kept, ev)
	}
	return kept, invalid
}

// decide is verdict for evidence that may count; doubt can still keep an
// edge it clears at needs_review.
func decide(ix *lineage.Index, e lineage.Edge, p lineage.Policy, opt Options) (Status, string) {
	var have, accepted, notVerified, otherMethods []string
	var best *float64
	var bestVerified bool // the decisive (highest-score) influence evidence is valid
	// upper is the largest score + safety margin over accepted measurements;
	// an edge is cleared only when it is below the threshold.
	var upper *float64
	var upperScore, upperMargin float64
	// noMargin: an accepted measurement has no margin (clearMargin 0). If
	// the edge clears, that measurement passed with no margin, even when
	// another one, with a margin, gives upper (#116).
	noMargin := false
	for _, ev := range e.Evidence {
		if !ix.ValidEvidence(e, ev) {
			continue
		}
		have = append(have, string(ev.Type))
		if !p.Accepts(ev.Type) {
			continue
		}
		if ev.Type == lineage.Influence && !p.AcceptsMethod(ev.Method) {
			// Scores from different methods are not comparable with this threshold.
			m := ev.Method
			if m == "" {
				m = "(no method)"
			}
			otherMethods = append(otherMethods, m)
			continue
		}
		if p.RequireVerified {
			if v := effective(ev, opt.Trust, p); v != lineage.SignatureValid {
				nv := fmt.Sprintf("%s:%s", ev.Type, v)
				if v == lineage.OutOfScope {
					if n := outOfScopeNote(ev, opt.Trust); n != "" {
						nv += " (" + n + ")"
					}
				}
				notVerified = append(notVerified, nv)
				continue
			}
		}
		accepted = append(accepted, string(ev.Type))
		if ev.Type == lineage.Influence && ev.Score != nil {
			valid := effective(ev, opt.Trust, p) == lineage.SignatureValid
			// Highest score decides; on a tie, a valid measurement is preferred.
			if best == nil || *ev.Score > *best || (*ev.Score == *best && valid && !bestVerified) {
				s := *ev.Score
				best, bestVerified = &s, valid
			}
			m := clearMargin(ev, p)
			noMargin = noMargin || m == 0
			if upper == nil || *ev.Score+m > *upper {
				u := *ev.Score + m
				upper, upperScore, upperMargin = &u, *ev.Score, m
			}
		}
	}
	if len(accepted) == 0 {
		if len(have) == 0 {
			return NeedsReview, "no valid evidence"
		}
		if len(notVerified) > 0 {
			return NeedsReview, fmt.Sprintf("policy requires verified evidence; [%s] not valid", strings.Join(uniq(notVerified), ","))
		}
		if len(otherMethods) > 0 {
			return NeedsReview, methodNote(otherMethods, p)
		}
		return NeedsReview, fmt.Sprintf("evidence [%s] not accepted by policy", strings.Join(uniq(have), ","))
	}
	if p.Trigger == lineage.TriggerUse {
		return Affected, fmt.Sprintf("use trigger; backed by [%s]", strings.Join(uniq(accepted), ","))
	}
	if best == nil {
		if len(otherMethods) > 0 {
			return NeedsReview, methodNote(otherMethods, p)
		}
		return NeedsReview, fmt.Sprintf("influence trigger but no influence measurement (have [%s])", strings.Join(uniq(have), ","))
	}
	if *best >= p.Threshold {
		return Affected, fmt.Sprintf("influence %.3g >= threshold %.3g", *best, p.Threshold)
	}
	if *upper >= p.Threshold {
		return NeedsReview, fmt.Sprintf("influence %.3g + margin %.3g >= threshold %.3g: too close to clear",
			upperScore, upperMargin, p.Threshold)
	}
	if opt.unmargined && noMargin {
		return NeedsReview, "cleared with no margin"
	}
	note := fmt.Sprintf("influence %.3g < threshold %.3g", *best, p.Threshold)
	if upperMargin > 0 {
		note = fmt.Sprintf("influence %.3g + margin %.3g < threshold %.3g", upperScore, upperMargin, p.Threshold)
	}
	if !bestVerified {
		// Clearing rests on a measurement nobody verified: say so.
		note += " (unverified)"
	}
	return Cleared, note
}

// clearMargin is the safety margin a measurement needs below the threshold to
// clear an edge: max(policy clear_margin, 2 × the measurement's stderr).
func clearMargin(ev lineage.Evidence, p lineage.Policy) float64 {
	m := p.ClearMargin
	if ev.StdErr != nil {
		// Explicit conversion: no fused multiply-add, so results are the
		// same on every platform.
		m = max(m, float64(2**ev.StdErr))
	}
	return m
}

func methodNote(other []string, p lineage.Policy) string {
	return fmt.Sprintf("influence measured only by [%s], not in influence_methods [%s]",
		strings.Join(uniq(other), ","), strings.Join(p.InfluenceMethods, ","))
}

// tableRoots returns, for the versions among srcs, the artifact of their
// table without a version (Index.Tables) when the graph has one and it is
// not in in, the sources at which scope stops, with the versions that name it.
// An in-toto dependency without an originTrace_datasetVersion annotation is joined to
// that artifact: what derives from it may have used any version.
func tableRoots(ix *lineage.Index, srcs []string, in map[string]bool) map[string][]string {
	var roots map[string][]string
	for _, s := range srcs {
		a, _ := ix.Artifact(s)
		for _, table := range ix.Tables(a) {
			if in[table] {
				continue
			}
			if roots == nil {
				roots = map[string][]string{}
			}
			roots[table] = append(roots[table], s)
		}
	}
	return roots
}

// seriesOf returns the series a is a version of, each once, in order.
func seriesOf(a lineage.Artifact) []string {
	var out []string
	for _, m := range a.Series {
		if !slices.Contains(out, m.Series) {
			out = append(out, m.Series)
		}
	}
	return out
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// scopeRoot is where table scope starts: an artifact whose descendants are
// needs_review at least, because which version of a table the event
// concerns, or which one a descendant used, is not known.
type scopeRoot struct {
	kind scopeKind
	// table is the table in the graph without a version.
	table string
	// on: for scopeEventOnVersion, the versions the event is on; for
	// scopeReachedVersion, the reached versions of table.
	on []string
}

type scopeKind int

const (
	// scopeEventOnVersion: the event is on a version of table, and table is
	// in the graph without a version; the root is table (Phase 14).
	scopeEventOnVersion scopeKind = iota
	// scopeReachedVersion: a path reaches a version of table, and table is
	// in the graph without a version; the root is table.
	scopeReachedVersion
	// scopeReachedTable: a path reaches table, in the graph without a
	// version, and table has versions; each version is a root.
	scopeReachedTable
)

// propagate computes the status of every artifact the event reaches. Table
// scope can add roots as paths reach versions and tables (scopeReached*),
// and a root can lift what a later pass reaches: the passes repeat until
// the roots no longer change. Roots only grow and statuses only rise, so
// this ends; each pass is a function of the roots alone, so the result does
// not depend on how many passes it took.
func propagate(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) PolicyResult {
	isSrc, roots, status, nodes := propagateFixed(ix, srcs, p, opt)
	res := propagateResult(ix, isSrc, roots, status, nodes, p)
	if fs := sourceFindings(ix, srcs, isSrc, roots, status, nodes, opt); len(fs) > 0 {
		res.Findings = append(res.Findings, fs...)
		sortFindings(res.Findings)
	}
	return res
}

// propagateStatuses is propagate without the report: only the status of
// each artifact reached (sources included), no paths sorted and no
// caveats. The gap ranking uses it on copies of the graph.
func propagateStatuses(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) map[string]Status {
	_, _, status, _ := propagateFixed(ix, srcs, p, opt)
	return status
}

// propagateFixed runs propagation passes until the table-scope roots no
// longer change.
func propagateFixed(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) (map[string]bool, map[string]scopeRoot, map[string]Status, map[string]*pathNode) {
	isSrc := map[string]bool{}
	for _, s := range srcs {
		isSrc[s] = true
	}
	sure := sureSources(ix, srcs, opt)
	roots := map[string]scopeRoot{}
	for table, on := range tableRoots(ix, srcs, sure) {
		roots[table] = scopeRoot{kind: scopeEventOnVersion, table: table, on: on}
	}
	if len(ix.Graph.LeftOutEdges) > 0 {
		return propagateCyclic(ix, srcs, isSrc, sure, roots, p, opt)
	}
	for {
		status, nodes := propagatePass(ix, srcs, isSrc, sure, roots, p, opt)
		next := reachedRoots(ix, isSrc, sure, roots, status)
		if sameRoots(next, roots) {
			return isSrc, roots, status, nodes
		}
		roots = next
	}
}

// reachedRoots returns roots plus the roots that the reached artifacts
// (needs_review or affected, and the sources that are findings,
// reachedSources) bring in: the table of a reached version, when the table is
// in the graph without a version, and the versions of a reached table without
// a version; never a sure source (sureSources). A root that is already there
// keeps its kind; on lists the reached versions, in graph order.
func reachedRoots(ix *lineage.Index, isSrc, sure map[string]bool, roots map[string]scopeRoot, status map[string]Status) map[string]scopeRoot {
	found := reachedSources(ix, isSrc, sure, roots, status)
	next := make(map[string]scopeRoot, len(roots))
	for id, r := range roots {
		if r.kind != scopeReachedVersion {
			next[id] = r
		}
	}
	for _, id := range ix.Order() {
		if s, ok := status[id]; !ok || s < NeedsReview || isSrc[id] && found[id] == 0 {
			continue
		}
		// An artifact is a version or a table; both only when a record
		// joined a table to a version of another.
		a, _ := ix.Artifact(id)
		for _, table := range ix.Tables(a) {
			if sure[table] {
				continue
			}
			r, ok := next[table]
			if ok && r.kind != scopeReachedVersion {
				continue
			}
			r.kind, r.table, r.on = scopeReachedVersion, table, append(r.on, id)
			next[table] = r
		}
		for _, v := range ix.Versions(id) {
			if _, ok := next[v]; ok || sure[v] {
				continue
			}
			next[v] = scopeRoot{kind: scopeReachedTable, table: id}
		}
	}
	return next
}

func sameRoots(a, b map[string]scopeRoot) bool {
	if len(a) != len(b) {
		return false
	}
	for id, r := range a {
		o, ok := b[id]
		if !ok || o.kind != r.kind || o.table != r.table || !slices.Equal(o.on, r.on) {
			return false
		}
	}
	return true
}

// propagatePass is one pass over the graph in topological order, with the
// given scope roots.
func propagatePass(ix *lineage.Index, srcs []string, isSrc, sure map[string]bool, roots map[string]scopeRoot, p lineage.Policy, opt Options) (map[string]Status, map[string]*pathNode) {
	const unreached Status = -1
	status := map[string]Status{}
	for _, s := range srcs {
		status[s] = Affected
	}
	nodes := map[string]*pathNode{}
	// Table scope: everything derived from a root needs review at least,
	// whatever the evidence says. root[id] is the root id derives from (only
	// for ids in scope); byScope[id]: id's status comes from the scope, not
	// from the evidence.
	var root map[string]string
	var byScope map[string]bool
	if len(roots) > 0 {
		root, byScope = map[string]string{}, map[string]bool{}
		for r := range roots {
			root[r] = r
		}
	}

	for _, id := range ix.Order() {
		if isSrc[id] {
			if len(root) > 0 && !sure[id] {
				scopeThrough(ix, id, root)
			}
			continue
		}
		best := unreached
		var via *lineage.Edge
		var hop Hop
		scope, scopeEdge, scopeRank := "", -1, 0
		for _, j := range ix.InEdgeIndices(id) {
			e := &ix.Graph.Edges[j]
			if r, ok := root[e.From]; ok {
				// Prefer an edge from the root, then one from an artifact
				// whose own status comes from the scope: the path then
				// starts at the root, and its first hop says why.
				rank := 2
				switch {
				case e.From == r:
					rank = 0
				case byScope[e.From]:
					rank = 1
				}
				if scopeEdge < 0 || rank < scopeRank {
					scope, scopeEdge, scopeRank = r, j, rank
				}
			}
			ps, ok := status[e.From]
			if !ok {
				continue
			}
			v, note := verdict(ix, *e, p, opt)
			s := min(ps, v)
			if s > best {
				best, via = s, e
				hop = Hop{Edge: e.Key(), Verdict: v, Note: note, edge: j + 1}
			}
		}
		if scopeEdge >= 0 {
			root[id] = scope
			if best < NeedsReview {
				e := &ix.Graph.Edges[scopeEdge]
				note := scopeNote(roots[scope], scope, e.From)
				status[id], byScope[id] = NeedsReview, true
				nodes[id] = newNode(Hop{Edge: e.Key(), Verdict: NeedsReview, Note: note, edge: scopeEdge + 1}, e.From, id, nodes[e.From])
				continue
			}
		}
		if best != unreached {
			status[id] = best
			nodes[id] = newNode(hop, via.From, id, nodes[via.From]) // nil parent: via leaves a source
		}
	}
	return status, nodes
}

// scopeThrough puts source id, not a sure one, in table scope when it derives
// from an artifact in it and is no root itself.
func scopeThrough(ix *lineage.Index, id string, root map[string]string) {
	if _, ok := root[id]; ok {
		return
	}
	for _, j := range ix.InEdgeIndices(id) {
		if r, ok := root[ix.Graph.Edges[j].From]; ok {
			root[id] = r
			return
		}
	}
}

// scopeNote is the note of a hop that table scope decides: from the root
// itself, or from an artifact derived from it.
func scopeNote(r scopeRoot, root, from string) string {
	switch r.kind {
	case scopeReachedVersion:
		if from == root {
			return fmt.Sprintf("%s has no version: which version was used is not known (the event reaches %s)", root, strings.Join(r.on, ", "))
		}
	case scopeReachedTable:
		if from == root {
			return fmt.Sprintf("%s is a version of %s, which the event reaches without a version: which version the event concerns is not known", root, r.table)
		}
		return fmt.Sprintf("derived from %s, which depends on %s, a version of %s that the event reaches without a version", from, root, r.table)
	default:
		if from == root {
			return fmt.Sprintf("%s has no version: which version was used is not known (the event is on %s)", root, strings.Join(r.on, ", "))
		}
	}
	return fmt.Sprintf("derived from %s, which depends on %s without a version", from, root)
}

// propagateResult turns the statuses of the last pass into findings, and
// notes the roots that paths brought in.
func propagateResult(ix *lineage.Index, isSrc map[string]bool, roots map[string]scopeRoot, status map[string]Status, nodes map[string]*pathNode, p lineage.Policy) PolicyResult {
	res := PolicyResult{Policy: p}
	var cleared []int
	for _, id := range ix.Order() {
		s, ok := status[id]
		if !ok || isSrc[id] {
			continue
		}
		if s == Cleared {
			cleared = append(cleared, len(res.Findings))
		}
		res.Findings = append(res.Findings, Finding{Artifact: id, Status: s, last: nodes[id]})
	}
	caveats(ix, res.Findings, cleared)
	leftOutCaveats(ix, isSrc, status, res.Findings, cleared)
	sortFindings(res.Findings)

	versions := map[string][]string{} // table -> its versions that are roots
	for id, r := range roots {
		switch r.kind {
		case scopeReachedVersion:
			res.scopeNotes = append(res.scopeNotes, fmt.Sprintf("%s is in the graph without a version, and the event reaches its version %s; what was derived from %s is marked needs_review at least, since which version it used is not known",
				id, strings.Join(r.on, ", "), id))
		case scopeReachedTable:
			versions[r.table] = append(versions[r.table], id)
		}
	}
	for table, vs := range versions {
		sort.Strings(vs)
		res.scopeNotes = append(res.scopeNotes, fmt.Sprintf("the event reaches %s, which is in the graph without a version; what was derived from its versions (%s) is marked needs_review at least, since which version the event concerns is not known",
			table, shortList(vs, 10)))
	}
	sort.Strings(res.scopeNotes)
	return res
}

// caveatBranch, when set (tests only), forces how caveats are computed:
// "each" with clearedCaveat per finding, "bitset" with bitsetCaveats.
// onCaveatBranch, when set (tests only), is told which one ran and how
// many gaps of each kind (declared-only edges, artifacts without digest)
// lie after the source.
var (
	caveatBranch   string
	onCaveatBranch func(bitset bool, gaps [2]int)
)

// caveats sets the caveat of the cleared findings fs[i], i in cleared. For
// each source, it takes the cheaper way: one walk over the graph per
// cleared finding (clearedCaveat), or one per 64 gaps of either kind
// (bitsetCaveats): bitsetCaveats when ⌈G/64⌉ < C, for G gaps after the
// source and C cleared findings from it. Both give the same text.
func caveats(ix *lineage.Index, fs []Finding, cleared []int) {
	if len(cleared) == 0 {
		return
	}
	bySrc := map[string][]int{}
	var srcs []string
	for _, i := range cleared {
		s := fs[i].Source()
		if _, ok := bySrc[s]; !ok {
			srcs = append(srcs, s)
		}
		bySrc[s] = append(bySrc[s], i)
	}
	order := ix.Order()
	pos := make(map[string]int, len(order))
	for i, id := range order {
		pos[id] = i
	}
	for _, src := range srcs {
		group := bySrc[src]
		from := make([]bool, len(order)) // reachable from src
		from[pos[src]] = true
		gaps := [2]int{} // declared-only edges, artifacts without digest
		for i, id := range order {
			if !from[i] {
				continue
			}
			if a, _ := ix.Artifact(id); a.Digest() == "" {
				gaps[1]++
			}
			for e := range ix.OutEdges(id) {
				from[pos[e.To]] = true
				if e.DeclaredOnly() {
					gaps[0]++
				}
			}
		}
		walks := (gaps[0] + gaps[1] + 63) / 64
		each := caveatBranch == "each" || caveatBranch == "" && walks >= len(group)
		if onCaveatBranch != nil {
			onCaveatBranch(!each, gaps)
		}
		if each {
			for _, i := range group {
				fs[i].Caveat = clearedCaveat(ix, src, fs[i].Artifact)
			}
			continue
		}
		bitsetCaveats(ix, order, pos, from, fs, group)
	}
}

// bitsetCaveats computes clearedCaveat(src, dst) for every cleared finding
// fs[i], i in group, whose path starts at src; from marks what src reaches.
//
// A gap (a declared-only edge u -> v, or an artifact w without digest)
// belongs to dst's caveat when it lies on a path from src to dst: u, or w,
// is reachable from src, and v, or w, is dst or an ancestor of dst. So one
// pass in graph order, where each artifact takes the gaps of its reachable
// parents, the gaps of the edges from them, and its own, gives every
// artifact its set. Gaps are numbered in the order clearedCaveat lists
// them, the declared-only edges first, then the artifacts without digest,
// and handled 64 at a time whatever their kind, one bit each, so a pass
// needs one word per artifact and there are ⌈G/64⌉ passes.
func bitsetCaveats(ix *lineage.Index, order []string, pos map[string]int, from []bool, fs []Finding, group []int) {
	declared := map[*lineage.Edge]int{}
	var declaredKeys []string
	noDigest := map[string]int{}
	var noDigestIDs []string
	for i, id := range order {
		if !from[i] {
			continue
		}
		if a, _ := ix.Artifact(id); a.Digest() == "" {
			noDigest[id] = len(noDigestIDs)
			noDigestIDs = append(noDigestIDs, id)
		}
		for e := range ix.OutEdges(id) {
			if e.DeclaredOnly() {
				declared[e] = len(declaredKeys)
				declaredKeys = append(declaredKeys, e.Key())
			}
		}
	}
	type found struct {
		n     int
		names []string
	}
	results := make([][2]found, len(group))
	words := make([]uint64, len(order))
	nd := len(declaredKeys) // gap k < nd is declaredKeys[k], else noDigestIDs[k-nd]
	pass := func(lo int) {
		in := func(k int, ok bool) uint64 {
			if ok && k >= lo && k < lo+64 {
				return 1 << (k - lo)
			}
			return 0
		}
		for i, id := range order {
			if !from[i] {
				continue
			}
			k, ok := noDigest[id]
			b := in(nd+k, ok)
			for e := range ix.InEdges(id) {
				j := pos[e.From]
				if !from[j] {
					continue
				}
				k, ok := declared[e]
				b |= words[j] | in(k, ok)
			}
			words[i] = b
		}
		// Bits below dmask are declared-only edges, the rest artifacts.
		var dmask uint64
		switch {
		case nd-lo >= 64:
			dmask = ^uint64(0)
		case nd > lo:
			dmask = 1<<(nd-lo) - 1
		}
		for g, fi := range group {
			x := words[pos[fs[fi].Artifact]]
			for kind, part := range [2]uint64{x & dmask, x &^ dmask} {
				r := &results[g][kind]
				r.n += bits.OnesCount64(part)
				for ; part != 0 && len(r.names) < 3; part &= part - 1 {
					k := lo + bits.TrailingZeros64(part)
					if kind == 0 {
						r.names = append(r.names, declaredKeys[k])
					} else {
						r.names = append(r.names, noDigestIDs[k-nd])
					}
				}
			}
		}
	}
	for lo := 0; lo < nd+len(noDigestIDs); lo += 64 {
		pass(lo)
	}
	for g, fi := range group {
		r := results[g]
		fs[fi].Caveat = caveatText(r[0].n, r[0].names, r[1].n, r[1].names)
	}
}

// How a piece of evidence relates to a key (#33). What the import stored
// names as signer the key that verified the signature only when the
// verification says so; otherwise it is the key ID the record claims.
const (
	keyNone        = iota // does not name the key
	keyVerified           // the key verified a signature of the record
	keyClaimed            // unverified: claimed, never checked
	keyUnconfirmed        // verified or claimed at the import, and the last check did not find that the key signed it
	keyFailed             // invalid_signature, unknown_key, unsigned at the import: checked, and the key did not verify it
)

// uncheckedHint ends the note on unverified claims: how to check them, or,
// after -reverify, that they could not be checked.
func uncheckedHint(reverified bool) string {
	if reverified {
		return "no source record to check"
	}
	return "re-run with -trust <trust.json> -reverify to check these signatures"
}

// keyClass classifies evidence for the revocation of key. Every key that a
// check found to have verified the record counts, not only the one that
// decides its status (lineage.Recheck.Signers), and a later check takes no
// key out. After -reverify, a revoked_key with no source
// record was not checked (reverify skipped it), so it is a claim, like
// unverified evidence.
func keyClass(ev lineage.Evidence, key string, root *trust.Root, reverified bool) int {
	now := ev.Current()
	verified := func(v lineage.Verification) bool {
		switch v {
		case lineage.SignatureValid, lineage.RevokedKey, lineage.ValidAtSigningRevokedNow, lineage.OutOfScope:
			return true
		}
		return false
	}
	v := verification(ev, root)
	if ev.Recheck != nil && slices.Contains(ev.Recheck.Signers, key) {
		if verified(v) {
			return keyVerified
		}
		return keyUnconfirmed
	}
	if now.Signer == key && verified(v) {
		if reverified && v == lineage.RevokedKey && ev.RecordPath() == "" {
			return keyClaimed
		}
		return keyVerified
	}
	if ev.Signer != key {
		if now.Signer == key {
			return keyFailed // a later check read the claim, and it does not verify
		}
		return keyNone
	}
	switch stored := ev.Verification; {
	case stored == "" || stored == lineage.Unverified:
		if v == lineage.Unverified {
			return keyClaimed
		}
		return keyUnconfirmed
	case verified(stored):
		return keyUnconfirmed
	}
	return keyFailed
}

// unconfirmedStatuses says what the last check of evidence found instead of
// the key's signature.
func unconfirmedStatuses(evs []lineage.Evidence, root *trust.Root) string {
	var s []string
	for _, ev := range evs {
		x := string(verification(ev, root))
		if now := ev.Current(); now.Signer != "" && trust.Rank(now.Verification) >= trust.Rank(lineage.OutOfScope) {
			x += ", signed by " + now.Signer
		}
		s = append(s, x)
	}
	return strings.Join(uniq(s), "; ")
}

// claimedStatuses names the statuses of claimed evidence for the note:
// "unverified", or "revoked_key" for one -reverify could not check.
func claimedStatuses(evs []lineage.Evidence, root *trust.Root) string {
	var s []string
	for _, ev := range evs {
		s = append(s, string(verification(ev, root)))
	}
	return strings.Join(uniq(s), ",")
}

// keyRevocation marks every artifact with evidence signed by key as
// needs_review. Evidence counts when the key verified its signature, or when
// its signature was not checked at the import (unverified: noted as a claim,
// with how to check it), also when a later check did not confirm the key,
// which the note then says (keyClass). Evidence whose check failed at the
// import only names the key and is left out, with a count in the report note
// (#33). When the trust root gives the key's
// revoked_at, each piece of evidence is described as claimed before or after
// revocation by its claimed_at; evidence without claimed_at is assumed to be
// after. claimed_at is self-reported (a holder of the key can backdate it),
// so the status is needs_review either way; only the note differs.
func keyRevocation(ix *lineage.Index, key string, root *trust.Root, reverified bool) (PolicyResult, []string) {
	res := PolicyResult{Policy: lineage.Policy{ID: "builtin:key-revoked", Trigger: lineage.TriggerUse}}
	var revokedAt time.Time
	var hasTime bool
	var notes []string
	if root != nil {
		revokedAt, _, hasTime = root.Revocation(key)
		if hasTime {
			notes = append(notes, fmt.Sprintf("trust root: %s revoked_at %s; claimed_at is self-reported and unverified, missing claimed_at is assumed after revocation",
				key, revokedAt.Format(time.RFC3339)))
		} else {
			notes = append(notes, fmt.Sprintf("trust root does not list %s as revoked; no revocation time used", key))
		}
	}

	seen := map[string]int{}
	failed := map[lineage.Verification]int{}
	failedEdges := 0
	for j, ep := range ix.Graph.RecordedEdges() {
		e := *ep
		var dropped, claimedOnly, kept, before, after, assumed, signedBeforeRev, signedAfterRev []string
		var claimedEvs, unconfirmedEvs []lineage.Evidence
		var unconfirmed []string
		edgeFailed := false
		for _, ev := range e.Evidence {
			class := keyClass(ev, key, root, reverified)
			if class == keyNone || class == keyFailed {
				if class == keyFailed {
					failed[verification(ev, root)]++
					edgeFailed = true
				}
				if ix.ValidEvidence(e, ev) && ev.Current().Verification != lineage.InvalidSignature {
					kept = append(kept, string(ev.Type))
				}
				continue
			}
			switch class {
			case keyClaimed:
				claimedOnly = append(claimedOnly, string(ev.Type))
				claimedEvs = append(claimedEvs, ev)
			case keyUnconfirmed:
				unconfirmed = append(unconfirmed, string(ev.Type))
				unconfirmedEvs = append(unconfirmedEvs, ev)
			default:
				dropped = append(dropped, string(ev.Type))
			}
			if !hasTime {
				continue
			}
			claimed, err := time.Parse(time.RFC3339, ev.ClaimedAt)
			isClaim := class != keyVerified
			signedAt := ev.Current().SignedAt
			switch {
			case isClaim && err != nil: // none, or not a time
				// A claim's signed_at was not checked: it says nothing.
				assumed = append(assumed, string(ev.Type))
			case isClaim && claimed.Before(revokedAt):
				before = append(before, string(ev.Type))
			case isClaim:
				after = append(after, string(ev.Type))
			case signedAt != "" && signedBefore(signedAt, revokedAt):
				signedBeforeRev = append(signedBeforeRev, string(ev.Type))
			case signedAt != "":
				signedAfterRev = append(signedAfterRev, string(ev.Type))
			case ev.ClaimedAt == "" || err != nil:
				assumed = append(assumed, string(ev.Type))
			case claimed.Before(revokedAt):
				before = append(before, string(ev.Type))
			default:
				after = append(after, string(ev.Type))
			}
		}
		if edgeFailed {
			failedEdges++
		}
		if len(dropped)+len(claimedOnly)+len(unconfirmed) == 0 {
			continue
		}
		var sentences []string
		if len(dropped) > 0 {
			sentences = append(sentences, fmt.Sprintf("evidence [%s] signed by revoked key %s", strings.Join(uniq(dropped), ","), key))
		}
		if len(claimedOnly) > 0 {
			sentences = append(sentences, fmt.Sprintf("evidence [%s] claims revoked key %s, signature not checked (%s)", strings.Join(uniq(claimedOnly), ","), key, claimedStatuses(claimedEvs, root)))
		}
		if len(unconfirmed) > 0 {
			sentences = append(sentences, fmt.Sprintf("evidence [%s] names revoked key %s, which the last check did not confirm (%s)", strings.Join(uniq(unconfirmed), ","), key, unconfirmedStatuses(unconfirmedEvs, root)))
		}
		note := strings.Join(sentences, "; ")
		if hasTime {
			var parts []string
			if len(signedBeforeRev) > 0 {
				parts = append(parts, fmt.Sprintf("[%s] signed before revocation (verified timestamp)", strings.Join(uniq(signedBeforeRev), ",")))
			}
			if len(signedAfterRev) > 0 {
				parts = append(parts, fmt.Sprintf("[%s] signed at or after revocation (verified timestamp)", strings.Join(uniq(signedAfterRev), ",")))
			}
			if len(before) > 0 {
				parts = append(parts, fmt.Sprintf("[%s] claimed before revocation", strings.Join(uniq(before), ",")))
			}
			if len(after) > 0 {
				parts = append(parts, fmt.Sprintf("[%s] claimed after revocation", strings.Join(uniq(after), ",")))
			}
			if len(assumed) > 0 {
				parts = append(parts, fmt.Sprintf("[%s] no claimed_at, assumed after revocation", strings.Join(uniq(assumed), ",")))
			}
			note += " (" + strings.Join(parts, "; ") + ")"
		}
		note += fmt.Sprintf("; remaining [%s] — re-verify", strings.Join(uniq(kept), ","))
		if len(claimedOnly) > 0 {
			note += "; " + uncheckedHint(reverified)
		}
		if j >= len(ix.Graph.Edges) {
			note += "; " + leftOutOrJoined(e) + leftOutCap
		}
		hop := Hop{Edge: e.Key(), Verdict: NeedsReview, Note: note, edge: j + 1}
		if i, ok := seen[e.To]; ok {
			res.Findings[i].last = newNode(hop, e.From, e.To, res.Findings[i].last)
			continue
		}
		seen[e.To] = len(res.Findings)
		res.Findings = append(res.Findings, Finding{Artifact: e.To, Status: NeedsReview, last: newNode(hop, e.From, e.To, nil)})
	}
	sortFindings(res.Findings)
	if failedEdges > 0 {
		var parts []string
		for _, v := range []lineage.Verification{lineage.InvalidSignature, lineage.UnknownKey, lineage.Unsigned} {
			if failed[v] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", v, failed[v]))
			}
		}
		n := 0
		for _, c := range failed {
			n += c
		}
		edges := "edges"
		if failedEdges == 1 {
			edges = "edge"
		}
		notes = append(notes, fmt.Sprintf("%d evidence on %d %s name %s as signer but failed signature verification (%s); not counted",
			n, failedEdges, edges, key, strings.Join(parts, ", ")))
	}
	return res, notes
}

// clearedCaveat describes the gaps in evidence on every path from src to dst:
// declared-only edges and artifacts without a digest. "" when there are none.
// A cleared artifact is cleared only within what the graph records; these
// gaps make that weaker.
func clearedCaveat(ix *lineage.Index, src, dst string) string {
	from := map[string]bool{src: true} // reachable from src
	for _, id := range ix.Order() {
		if from[id] {
			for e := range ix.OutEdges(id) {
				from[e.To] = true
			}
		}
	}
	to := map[string]bool{dst: true} // reaches dst
	order := ix.Order()
	for i := len(order) - 1; i >= 0; i-- {
		if to[order[i]] {
			for e := range ix.InEdges(order[i]) {
				to[e.From] = true
			}
		}
	}
	var declared, noDigest []string
	for _, id := range order {
		if !from[id] || !to[id] {
			continue
		}
		if a, _ := ix.Artifact(id); a.Digest() == "" {
			noDigest = append(noDigest, id)
		}
		for e := range ix.OutEdges(id) {
			if from[e.To] && to[e.To] && e.DeclaredOnly() {
				declared = append(declared, e.Key())
			}
		}
	}
	return caveatText(len(declared), declared[:min(3, len(declared))], len(noDigest), noDigest[:min(3, len(noDigest))])
}

// caveatText is the caveat for n declared-only edges and m artifacts
// without digest, of which the first (at most 3, in graph order) are named.
func caveatText(n int, declared []string, m int, noDigest []string) string {
	var parts []string
	if n > 0 {
		parts = append(parts, fmt.Sprintf("%d declared-only %s (%s)", n, plural(n, "edge", "edges"), named(declared, n)))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%d %s without digest (%s)", m, plural(m, "artifact", "artifacts"), named(noDigest, m)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "cleared within an incompletely evidenced graph: " + strings.Join(parts, ", ")
}

// named is shortList(items, 3) for a list of n items of which the first
// (up to 3) are given.
func named(first []string, n int) string {
	if n <= 3 {
		return strings.Join(first, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(first, ", "), n-3)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// shortList joins at most limit items and says how many more there are.
func shortList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}

// sortFindings sorts by status, the most severe first, then by artifact,
// keeping the order of findings that tie. It sorts positions and moves each
// finding once: a stable sort of the findings themselves merges in
// O(n log² n) moves, which at a million findings took seconds.
func sortFindings(fs []Finding) {
	ord := make([]int, len(fs))
	for i := range ord {
		ord[i] = i
	}
	slices.SortFunc(ord, func(i, j int) int {
		if fs[i].Status != fs[j].Status {
			return cmp.Compare(fs[j].Status, fs[i].Status)
		}
		if c := strings.Compare(fs[i].Artifact, fs[j].Artifact); c != 0 {
			return c
		}
		return cmp.Compare(i, j)
	})
	sorted := make([]Finding, len(fs))
	for k, i := range ord {
		sorted[k] = fs[i]
	}
	copy(fs, sorted)
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// outOfScopeNote explains out_of_scope evidence: why the graph shows it is out of
// its signer's scope, or, when the import found that in the signed record,
// who signed it.
func outOfScopeNote(ev lineage.Evidence, root *trust.Root) string {
	if why := root.EvidenceScope(ev); why != "" {
		return why
	}
	if ev = ev.Current(); ev.Signer != "" {
		return "signed by " + ev.Signer + " outside its scope in the trust root"
	}
	return ""
}
