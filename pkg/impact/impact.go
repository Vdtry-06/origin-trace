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

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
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
	Event   lineage.Event  `json:"event"`
	Mode    Mode           `json:"mode"`
	Results []PolicyResult `json:"results"`
	Notes   []string       `json:"notes,omitempty"`
}

// Options tune Analyze.
type Options struct {
	Mode Mode
	// PolicyID restricts analysis to one attached policy (rights events only).
	PolicyID string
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

	if ev.Type == lineage.KeyRevoked {
		rep.Results = []PolicyResult{keyRevocation(ix, ev.Target)}
		rep.Notes = append(rep.Notes,
			"key revocation invalidates evidence signed by the key; it does not by itself revoke any usage right")
		if len(rep.Results[0].Findings) == 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("no evidence in the graph is signed by %q", ev.Target))
		}
		return rep, nil
	}

	if _, ok := ix.Artifact(ev.Target); !ok {
		return nil, fmt.Errorf("unknown artifact %q", ev.Target)
	}

	var policies []lineage.Policy
	switch ev.Type {
	case lineage.ArtifactRevoked:
		policies = []lineage.Policy{{ID: "builtin:artifact-revoked", Source: ev.Target, Trigger: lineage.TriggerUse}}
		rep.Notes = append(rep.Notes, "artifact withdrawal follows any derivation (use trigger); attached usage policies are not consulted")
	default: // dataset / derived rights
		policies = ix.PoliciesFor(ev.Target)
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
		rep.Results = append(rep.Results, propagate(ix, ev.Target, p, opt.Mode))
	}
	return rep, nil
}

func filterPolicy(ps []lineage.Policy, id string) []lineage.Policy {
	for _, p := range ps {
		if p.ID == id {
			return []lineage.Policy{p}
		}
	}
	return nil
}

// verdict decides how policy p crosses edge e.
func verdict(ix *lineage.Index, e lineage.Edge, p lineage.Policy, mode Mode) (Status, string) {
	if mode == ModeAncestry {
		return Affected, "ancestry baseline: every derivation propagates"
	}
	var have, accepted []string
	var best *float64
	for _, ev := range e.Evidence {
		if !ix.ValidEvidence(e, ev) {
			continue
		}
		have = append(have, string(ev.Type))
		if !p.Accepts(ev.Type) {
			continue
		}
		accepted = append(accepted, string(ev.Type))
		if ev.Type == lineage.Influence && ev.Score != nil && (best == nil || *ev.Score > *best) {
			s := *ev.Score
			best = &s
		}
	}
	if len(accepted) == 0 {
		if len(have) == 0 {
			return NeedsReview, "no valid evidence"
		}
		return NeedsReview, fmt.Sprintf("evidence [%s] not accepted by policy", strings.Join(uniq(have), ","))
	}
	if p.Trigger == lineage.TriggerUse {
		return Affected, fmt.Sprintf("use trigger; backed by [%s]", strings.Join(uniq(accepted), ","))
	}
	if best == nil {
		return NeedsReview, fmt.Sprintf("influence trigger but no influence measurement (have [%s])", strings.Join(uniq(have), ","))
	}
	if *best >= p.Threshold {
		return Affected, fmt.Sprintf("influence %.3g >= threshold %.3g", *best, p.Threshold)
	}
	return Cleared, fmt.Sprintf("influence %.3g < threshold %.3g", *best, p.Threshold)
}

func propagate(ix *lineage.Index, src string, p lineage.Policy, mode Mode) PolicyResult {
	const unreached Status = -1
	status := map[string]Status{src: Affected}
	via := map[string]lineage.Edge{}
	notes := map[string]Hop{}

	for _, id := range ix.Order() {
		if id == src {
			continue
		}
		best := unreached
		for _, e := range ix.In(id) {
			ps, ok := status[e.From]
			if !ok {
				continue
			}
			v, note := verdict(ix, e, p, mode)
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
		if !ok || id == src {
			continue
		}
		var path []Hop
		for cur := id; cur != src; cur = via[cur].From {
			path = append(path, notes[cur])
		}
		for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
			path[i], path[j] = path[j], path[i]
		}
		res.Findings = append(res.Findings, Finding{Artifact: id, Status: s, Path: path})
	}
	sortFindings(res.Findings)
	return res
}

func keyRevocation(ix *lineage.Index, key string) PolicyResult {
	res := PolicyResult{Policy: lineage.Policy{ID: "builtin:key-revoked", Trigger: lineage.TriggerUse}}
	seen := map[string]int{}
	for _, e := range ix.Graph.Edges {
		var dropped, kept []string
		for _, ev := range e.Evidence {
			if ev.Signer == key {
				dropped = append(dropped, string(ev.Type))
			} else if ix.ValidEvidence(e, ev) {
				kept = append(kept, string(ev.Type))
			}
		}
		if len(dropped) == 0 {
			continue
		}
		note := fmt.Sprintf("evidence [%s] signed by revoked key %s; remaining [%s] — re-verify",
			strings.Join(uniq(dropped), ","), key, strings.Join(uniq(kept), ","))
		hop := Hop{Edge: e.Key(), Verdict: NeedsReview, Note: note}
		if i, ok := seen[e.To]; ok {
			res.Findings[i].Path = append(res.Findings[i].Path, hop)
			continue
		}
		seen[e.To] = len(res.Findings)
		res.Findings = append(res.Findings, Finding{Artifact: e.To, Status: NeedsReview, Path: []Hop{hop}})
	}
	sortFindings(res.Findings)
	return res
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
