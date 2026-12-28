package impact

// The implementation of propagate, keyRevocation and clearedCaveat before
// issue #35, kept as the reference the new code must match exactly: every
// finding's artifact, status, path, reason and caveat, and the JSON bytes.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// refFinding is Finding as it was: the whole path stored in each finding.
type refFinding struct {
	Artifact string `json:"artifact"`
	Status   Status `json:"status"`
	// Basis is added to the old layout: "influence" on a cleared finding.
	Basis  string `json:"basis,omitempty"`
	Path   []Hop  `json:"path,omitempty"`
	Caveat string `json:"caveat,omitempty"`
	// NoMargin is added to the old layout (#116); refNoMargin computes it
	// its own way.
	NoMargin bool `json:"no_clear_margin,omitempty"`
}

// Reason is the old Finding.Reason.
func (f refFinding) Reason() string {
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

type refPolicyResult struct {
	Policy   lineage.Policy `json:"policy"`
	Findings []refFinding   `json:"findings"`
}

// refReport is Report as it was, for comparing JSON bytes.
type refReport struct {
	// Schema was added after #35; the reference copies it.
	Schema  string            `json:"schema"`
	Event   lineage.Event     `json:"event"`
	Sources []string          `json:"sources,omitempty"`
	Mode    Mode              `json:"mode"`
	Results []refPolicyResult `json:"results"`
	Notes   []string          `json:"notes,omitempty"`
}

func refSortFindings(fs []refFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Status != fs[j].Status {
			return fs[i].Status > fs[j].Status
		}
		return fs[i].Artifact < fs[j].Artifact
	})
}

func refPropagate(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) refPolicyResult {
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

	res := refPolicyResult{Policy: p}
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
		f := refFinding{Artifact: id, Status: s, Path: path}
		if s == Cleared {
			f.Basis = "influence"
		}
		if s == Cleared {
			f.Caveat = refClearedCaveat(ix, src, id)
		}
		res.Findings = append(res.Findings, f)
	}
	if p.ClearMargin == 0 {
		strict := refStrictStatuses(ix, srcs, p, opt)
		for i := range res.Findings {
			res.Findings[i].NoMargin = res.Findings[i].Status == Cleared && strict[res.Findings[i].Artifact] != Cleared
		}
	}
	refSortFindings(res.Findings)
	return res
}

// refStrictStatuses propagates as refPropagate does, but reads an edge
// cleared while one of its accepted measurements has no margin as
// needs_review. It is called only for a policy without clear_margin, so a
// measurement has no margin when it has no stderr, or stderr 0. Which
// measurements are accepted is worked out here from the evidence, not
// taken from decide's note.
func refStrictStatuses(ix *lineage.Index, srcs []string, p lineage.Policy, opt Options) map[string]Status {
	status := map[string]Status{}
	for _, s := range srcs {
		status[s] = Affected
	}
	unmargined := func(e lineage.Edge) bool {
		for _, ev := range e.Evidence {
			if ev.Type != lineage.Influence || ev.Score == nil || ev.Verification == lineage.InvalidSignature ||
				!ix.ValidEvidence(e, ev) || !p.Accepts(ev.Type) || !p.AcceptsMethod(ev.Method) {
				continue
			}
			if p.RequireVerified && effective(ev, opt.Trust, p) != lineage.SignatureValid {
				continue
			}
			if ev.StdErr == nil || *ev.StdErr == 0 {
				return true
			}
		}
		return false
	}
	for _, id := range ix.Order() {
		if _, src := status[id]; src {
			continue
		}
		best, reached := Cleared, false
		for _, e := range ix.In(id) {
			ps, ok := status[e.From]
			if !ok {
				continue
			}
			v, _ := verdict(ix, e, p, opt)
			if v == Cleared && unmargined(e) {
				v = NeedsReview
			}
			if s := min(ps, v); !reached || s > best {
				best, reached = s, true
			}
		}
		if reached {
			status[id] = best
		}
	}
	return status
}

// keyRevocation marks every artifact with evidence signed by key as
// needs_review. Updated for #33 (which evidence counts, and its note) with the
// same rule as the new code, so that this comparison keeps checking what #35
// changed: how paths are stored. When the trust root gives the key's revoked_at, each piece of
// evidence is described as claimed before or after revocation by its
// claimed_at; evidence without claimed_at is assumed to be after. claimed_at is
// self-reported (a holder of the key can backdate it), so the status is
// needs_review either way; only the note differs.
func refKeyRevocation(ix *lineage.Index, key string, root *trust.Root, reverified bool) (refPolicyResult, string) {
	res := refPolicyResult{Policy: lineage.Policy{ID: "builtin:key-revoked", Trigger: lineage.TriggerUse}}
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
		var dropped, claimedOnly, kept, before, after, assumed []string
		var claimedEvs []lineage.Evidence
		for _, ev := range e.Evidence {
			if class := keyClass(ev, key, root, reverified); class == keyNone || class == keyFailed {
				if ix.ValidEvidence(e, ev) && ev.Verification != lineage.InvalidSignature {
					kept = append(kept, string(ev.Type))
				}
				continue
			}
			if keyClass(ev, key, root, reverified) == keyClaimed {
				claimedOnly = append(claimedOnly, string(ev.Type))
				claimedEvs = append(claimedEvs, ev)
			} else {
				dropped = append(dropped, string(ev.Type))
			}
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
		if len(dropped)+len(claimedOnly) == 0 {
			continue
		}
		var sentences []string
		if len(dropped) > 0 {
			sentences = append(sentences, fmt.Sprintf("evidence [%s] signed by revoked key %s", strings.Join(uniq(dropped), ","), key))
		}
		if len(claimedOnly) > 0 {
			sentences = append(sentences, fmt.Sprintf("evidence [%s] claims revoked key %s, signature not checked (%s)", strings.Join(uniq(claimedOnly), ","), key, claimedStatuses(claimedEvs, root)))
		}
		note := strings.Join(sentences, "; ")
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
		if len(claimedOnly) > 0 {
			note += "; " + uncheckedHint(reverified)
		}
		hop := Hop{Edge: e.Key(), Verdict: NeedsReview, Note: note}
		if i, ok := seen[e.To]; ok {
			res.Findings[i].Path = append(res.Findings[i].Path, hop)
			continue
		}
		seen[e.To] = len(res.Findings)
		res.Findings = append(res.Findings, refFinding{Artifact: e.To, Status: NeedsReview, Path: []Hop{hop}})
	}
	refSortFindings(res.Findings)
	return res, reportNote
}

// clearedCaveat describes the gaps in evidence on every path from src to dst:
// declared-only edges and artifacts without a digest. "" when there are none.
// A cleared artifact is cleared only within what the graph records; these
// gaps make that weaker.
func refClearedCaveat(ix *lineage.Index, src, dst string) string {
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
		if a, _ := ix.Artifact(id); a.Digest() == "" {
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
