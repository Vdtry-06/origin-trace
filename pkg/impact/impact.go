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
	"fmt"
	"sort"
	"strings"
	"time"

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
}

// Finding is the outcome for one artifact.
type Finding struct {
	Artifact string `json:"artifact"`
	Status   Status `json:"status"`
	Path     []Hop  `json:"path,omitempty"`
	// Caveat qualifies a cleared finding when some path from the source to
	// the artifact crosses a declared-only edge or an artifact without a
	// digest. It never changes Status.
	Caveat string `json:"caveat,omitempty"`
}

// Reason returns the note of the decisive hop: the first hop where the path
// drops to its final status, or the last hop if the path never drops.
func (f Finding) Reason() string {
	if f.Status == Affected && len(f.Path) > 0 {
		return f.Path[len(f.Path)-1].Note
	}
	for _, h := range f.Path {
		if h.Verdict == f.Status {
			return h.Note
		}
	}
	if len(f.Path) > 0 {
		return f.Path[len(f.Path)-1].Note
	}
	return ""
}

// PolicyResult groups findings under one policy.
type PolicyResult struct {
	Policy   lineage.Policy `json:"policy"`
	Findings []Finding      `json:"findings"`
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
	Event lineage.Event `json:"event"`
	// Sources are the artifacts the event's target names, when it names
	// more than the one artifact with that ID: a dataset series and all its
	// versions. Empty when the target is a single artifact.
	Sources []string       `json:"sources,omitempty"`
	Mode    Mode           `json:"mode"`
	Results []PolicyResult `json:"results"`
	Notes   []string       `json:"notes,omitempty"`
}

// Options tune Analyze.
type Options struct {
	Mode Mode
	// PolicyID restricts analysis to one attached policy (rights events only).
	PolicyID string
	// Trust, if set, is the current trust root. It can only downgrade the
	// verification stored in the graph: valid evidence whose signer is now
	// revoked counts as revoked_key. It never upgrades; re-import to do that.
	// It also supplies revoked_at for key_revoked events.
	Trust *trust.Root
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
	rep := &Report{Event: ev, Mode: opt.Mode}
	if orphans := ix.ModelsWithoutInputs(); len(orphans) > 0 {
		verb := "models have"
		if len(orphans) == 1 {
			verb = "model has"
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d %s no recorded inputs and cannot be evaluated: %s",
			len(orphans), verb, shortList(orphans, 5)))
	}
	if opt.Trust != nil {
		rep.Notes = append(rep.Notes,
			"trust root applied: valid evidence signed by a key now revoked counts as revoked_key (downgrade only; re-import to upgrade)")
	}

	if ev.Type == lineage.KeyRevoked {
		res, note := keyRevocation(ix, ev.Target, opt.Trust)
		rep.Results = []PolicyResult{res}
		rep.Notes = append(rep.Notes,
			"key revocation invalidates evidence signed by the key; it does not by itself revoke any usage right")
		if note != "" {
			rep.Notes = append(rep.Notes, note)
		}
		if len(rep.Results[0].Findings) == 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("no evidence in the graph is signed by %q", ev.Target))
		}
		return rep, nil
	}

	sources := ix.Resolve(ev.Target)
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

	var policies []lineage.Policy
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
		if len(policies) == 0 {
			policies = []lineage.Policy{{ID: "builtin:default-use", Source: ev.Target, Trigger: lineage.TriggerUse}}
			rep.Notes = append(rep.Notes, fmt.Sprintf("no policy attached to %s; defaulting to use trigger", ev.Target))
		}
	}

	for _, p := range policies {
		rep.Results = append(rep.Results, propagate(ix, policySources(ix, p, ev.Target, sources), p, opt))
	}
	return rep, nil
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
// duplicates, in graph order.
func policiesFor(ix *lineage.Index, target string, sources []string) []lineage.Policy {
	names := map[string]bool{target: true}
	for _, s := range sources {
		names[s] = true
		if a, ok := ix.Artifact(s); ok && a.Series != "" {
			names[a.Series] = true // the table's policies apply to each of its versions
		}
	}
	var out []lineage.Policy
	for _, p := range ix.Graph.Policies {
		if names[p.Source] {
			out = append(out, p)
		}
	}
	return out
}

// policySources returns where a policy's propagation starts: every source
// of the event, unless the policy is attached to one version only.
func policySources(ix *lineage.Index, p lineage.Policy, target string, sources []string) []string {
	if p.Source == target {
		return sources
	}
	for _, s := range sources {
		if s == p.Source {
			return []string{s}
		}
	}
	return sources // attached to the series of a targeted version
}

func filterPolicy(ps []lineage.Policy, id string) []lineage.Policy {
	for _, p := range ps {
		if p.ID == id {
			return []lineage.Policy{p}
		}
	}
	return nil
}

// verification returns the status of ev for analysis: the stored result,
// downgraded from valid to revoked_key when the trust root now lists the
// signer as revoked. Evidence with no recorded result counts as unverified.
func verification(ev lineage.Evidence, root *trust.Root) lineage.Verification {
	v := ev.Verification
	if v == "" {
		return lineage.Unverified
	}
	if v == lineage.SignatureValid {
		if k, ok := root.Key(ev.Signer); ok && k.Status == trust.Revoked {
			return lineage.RevokedKey
		}
	}
	return v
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
	kept, invalid := dropInvalid(e.Evidence)
	if len(invalid) == 0 {
		return decide(ix, e, p, opt)
	}
	e.Evidence = kept
	s, note := decide(ix, e, p, opt)
	return s, fmt.Sprintf("%s; evidence with invalid signature ignored [%s]", note, strings.Join(uniq(invalid), ","))
}

// dropInvalid splits evidence into what may count and the types of evidence
// whose recorded verification is invalid_signature.
func dropInvalid(evs []lineage.Evidence) (kept []lineage.Evidence, invalid []string) {
	for _, ev := range evs {
		if ev.Verification == lineage.InvalidSignature {
			invalid = append(invalid, string(ev.Type))
			continue
		}
		kept = append(kept, ev)
	}
	return kept, invalid
}

// decide is verdict for evidence that may count.
func decide(ix *lineage.Index, e lineage.Edge, p lineage.Policy, opt Options) (Status, string) {
	var have, accepted, notVerified, otherMethods []string
	var best *float64
	var bestVerified bool // the decisive (highest-score) influence evidence is valid
	// upper is the largest score + safety margin over accepted measurements;
	// an edge is cleared only when it is below the threshold.
	var upper *float64
	var upperScore, upperMargin float64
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
			if v := verification(ev, opt.Trust); v != lineage.SignatureValid {
				notVerified = append(notVerified, fmt.Sprintf("%s:%s", ev.Type, v))
				continue
			}
		}
		accepted = append(accepted, string(ev.Type))
		if ev.Type == lineage.Influence && ev.Score != nil {
			valid := verification(ev, opt.Trust) == lineage.SignatureValid
			// Highest score decides; on a tie, a valid measurement is preferred.
			if best == nil || *ev.Score > *best || (*ev.Score == *best && valid && !bestVerified) {
				s := *ev.Score
				best, bestVerified = &s, valid
			}
			if m := clearMargin(ev, p); upper == nil || *ev.Score+m > *upper {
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

func propagate(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) PolicyResult {
	const unreached Status = -1
	status := map[string]Status{}
	isSrc := map[string]bool{}
	for _, s := range srcs {
		status[s], isSrc[s] = Affected, true
	}
	via := map[string]lineage.Edge{}
	notes := map[string]Hop{}

	for _, id := range ix.Order() {
		if isSrc[id] {
			continue
		}
		best := unreached
		for _, e := range ix.In(id) {
			ps, ok := status[e.From]
			if !ok {
				continue
			}
			v, note := verdict(ix, e, p, opt)
			s := min(ps, v)
			if s > best {
				best = s
				via[id] = e
				notes[id] = Hop{Edge: e.Key(), Verdict: v, Note: note}
			}
		}
		if best != unreached {
			status[id] = best
		}
	}

	res := PolicyResult{Policy: p}
	for _, id := range ix.Order() {
		s, ok := status[id]
		if !ok || isSrc[id] {
			continue
		}
		var path []Hop
		cur := id
		for ; !isSrc[cur]; cur = via[cur].From {
			path = append(path, notes[cur])
		}
		src := cur // the source this path starts from
		for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
			path[i], path[j] = path[j], path[i]
		}
		f := Finding{Artifact: id, Status: s, Path: path}
		if s == Cleared {
			f.Caveat = clearedCaveat(ix, src, id)
		}
		res.Findings = append(res.Findings, f)
	}
	sortFindings(res.Findings)
	return res
}

// keyRevocation marks every artifact with evidence signed by key as
// needs_review. When the trust root gives the key's revoked_at, each piece of
// evidence is described as claimed before or after revocation by its
// claimed_at; evidence without claimed_at is assumed to be after. claimed_at is
// self-reported (a holder of the key can backdate it), so the status is
// needs_review either way; only the note differs.
func keyRevocation(ix *lineage.Index, key string, root *trust.Root) (PolicyResult, string) {
	res := PolicyResult{Policy: lineage.Policy{ID: "builtin:key-revoked", Trigger: lineage.TriggerUse}}
	var revokedAt time.Time
	var hasTime bool
	var reportNote string
	if root != nil {
		k, ok := root.Key(key)
		if ok {
			revokedAt, hasTime = k.RevocationTime()
		}
		if hasTime {
			reportNote = fmt.Sprintf("trust root: %s revoked_at %s; claimed_at is self-reported and unverified, missing claimed_at is assumed after revocation",
				key, revokedAt.Format(time.RFC3339))
		} else {
			reportNote = fmt.Sprintf("trust root does not list %s as revoked; no revocation time used", key)
		}
	}

	seen := map[string]int{}
	for _, e := range ix.Graph.Edges {
		var dropped, kept, before, after, assumed []string
		for _, ev := range e.Evidence {
			if ev.Signer != key {
				if ix.ValidEvidence(e, ev) && ev.Verification != lineage.InvalidSignature {
					kept = append(kept, string(ev.Type))
				}
				continue
			}
			dropped = append(dropped, string(ev.Type))
			if !hasTime {
				continue
			}
			claimed, err := time.Parse(time.RFC3339, ev.ClaimedAt)
			switch {
			case ev.ClaimedAt == "" || err != nil:
				assumed = append(assumed, string(ev.Type))
			case claimed.Before(revokedAt):
				before = append(before, string(ev.Type))
			default:
				after = append(after, string(ev.Type))
			}
		}
		if len(dropped) == 0 {
			continue
		}
		note := fmt.Sprintf("evidence [%s] signed by revoked key %s", strings.Join(uniq(dropped), ","), key)
		if hasTime {
			var parts []string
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
		hop := Hop{Edge: e.Key(), Verdict: NeedsReview, Note: note}
		if i, ok := seen[e.To]; ok {
			res.Findings[i].Path = append(res.Findings[i].Path, hop)
			continue
		}
		seen[e.To] = len(res.Findings)
		res.Findings = append(res.Findings, Finding{Artifact: e.To, Status: NeedsReview, Path: []Hop{hop}})
	}
	sortFindings(res.Findings)
	return res, reportNote
}

// clearedCaveat describes the gaps in evidence on every path from src to dst:
// declared-only edges and artifacts without a digest. "" when there are none.
// A cleared artifact is cleared only within what the graph records; these
// gaps make that weaker.
func clearedCaveat(ix *lineage.Index, src, dst string) string {
	from := map[string]bool{src: true} // reachable from src
	for _, id := range ix.Order() {
		if from[id] {
			for _, e := range ix.Out(id) {
				from[e.To] = true
			}
		}
	}
	to := map[string]bool{dst: true} // reaches dst
	order := ix.Order()
	for i := len(order) - 1; i >= 0; i-- {
		if to[order[i]] {
			for _, e := range ix.In(order[i]) {
				to[e.From] = true
			}
		}
	}
	var declared, noDigest []string
	for _, id := range order {
		if !from[id] || !to[id] {
			continue
		}
		if a, _ := ix.Artifact(id); a.Digest == "" {
			noDigest = append(noDigest, id)
		}
		for _, e := range ix.Out(id) {
			if from[e.To] && to[e.To] && e.DeclaredOnly() {
				declared = append(declared, e.Key())
			}
		}
	}
	var parts []string
	if n := len(declared); n > 0 {
		parts = append(parts, fmt.Sprintf("%d declared-only %s (%s)", n, plural(n, "edge", "edges"), shortList(declared, 3)))
	}
	if n := len(noDigest); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s without digest (%s)", n, plural(n, "artifact", "artifacts"), shortList(noDigest, 3)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "cleared within an incompletely evidenced graph: " + strings.Join(parts, ", ")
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

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Status != fs[j].Status {
			return fs[i].Status > fs[j].Status
		}
		return fs[i].Artifact < fs[j].Artifact
	})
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
