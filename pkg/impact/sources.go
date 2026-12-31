package impact

import (
	"fmt"
	"slices"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A source of the event is not a finding: the event is on it. But which
// artifacts are sources depends on the records that name them. A record can
// give two artifacts one digest or version, which joins them, or give an
// artifact the name the event uses. If that record is wrong, what it makes a
// source is something else, which may derive from what the event is on. So a
// source that is not surely what the event names (uncertainSource) is also a
// finding, needs_review, when the records have a step that would reach it.

// uncertainSource reports whether source id may be something else than what
// target names: it has more than one key (Artifact.KeyCount), or target
// names it only by a name, a uri, or a dataset it is no labelled version of,
// or an edge leads from it to itself, which only a join leaves.
func uncertainSource(ix *lineage.Index, target, id string) bool {
	a, _ := ix.Artifact(id)
	return a.KeyCount() > 1 || !namedByKey(a, target) || slices.ContainsFunc(ix.LeftOutInEdges(id), func(j int) bool {
		e, _ := ix.Graph.RecordedEdge(j)
		return lineage.SelfEdge(*e)
	})
}

// namedByKey reports whether target is one of a's keys, or a dataset that a
// is a labelled version of.
func namedByKey(a lineage.Artifact, target string) bool {
	return a.HasKey(target) || slices.ContainsFunc(a.Series, func(m lineage.Membership) bool {
		return m.Version != "" && m.Series == target
	})
}

// sourceStep is a way the event would reach an uncertain source: recorded
// edge edge (lineage.Graph.RecordedEdge) from artifact from; or, with edge
// -1, the table from, reached without a version, that the source is of.
type sourceStep struct {
	edge int
	from string
}

// sourceSteps yields the steps into source id, in order: its edges, those
// left out last, then its tables. Whether the event is at from is for
// the caller to say, with stepTaken.
func sourceSteps(ix *lineage.Index, id string, isSrc map[string]bool) []sourceStep {
	var out []sourceStep
	for _, js := range [][]int{ix.InEdgeIndices(id), ix.LeftOutInEdges(id)} {
		for _, j := range js {
			e, _ := ix.Graph.RecordedEdge(j)
			out = append(out, sourceStep{j, e.From})
		}
	}
	a, _ := ix.Artifact(id)
	for _, table := range ix.Tables(a) {
		if !isSrc[table] {
			out = append(out, sourceStep{-1, table})
		}
	}
	return out
}

// stepTaken reports whether the event is at the start of st: at a source, a
// root of table scope, or an artifact that is needs_review or affected. What
// the edge's evidence says does not matter: a source is never cleared.
func stepTaken(st sourceStep, isSrc map[string]bool, roots map[string]scopeRoot, status map[string]Status) bool {
	if s, ok := status[st.from]; ok && s >= NeedsReview {
		return true
	}
	if st.edge < 0 {
		return false
	}
	_, root := roots[st.from]
	return root || isSrc[st.from]
}

// sourceFindings returns the findings on the uncertain sources among srcs,
// from the final statuses. The path of each goes over its first step.
func sourceFindings(ix *lineage.Index, srcs []string, isSrc map[string]bool, roots map[string]scopeRoot, status map[string]Status, nodes map[string]*pathNode, opt Options) []Finding {
	var out []Finding
	for _, id := range srcs {
		if opt.looseSources == "" && !uncertainSource(ix, opt.target, id) {
			continue
		}
		steps := sourceSteps(ix, id, isSrc)
		i, s := -1, NeedsReview
		for k, st := range steps {
			if !stepTaken(st, isSrc, roots, status) {
				continue
			}
			if i < 0 {
				i = k
			}
			// In ancestry mode the step counts as any other edge does.
			if opt.Mode == ModeAncestry && st.edge >= 0 && status[st.from] == Affected {
				i, s = k, Affected
				break
			}
		}
		if i < 0 {
			continue
		}
		st, note := steps[i], uncertainSourceNote(ix, opt, id, s)
		parent := nodes[st.from]
		if st.edge < 0 {
			// No edge leads from a table to its versions: the path is the
			// one that reaches the table. A source has no path, but it is
			// not a step then.
			if parent == nil {
				continue
			}
			hop := parent.hop
			hop.Verdict, hop.Note = s, fmt.Sprintf("%s; so the event reaches %s without a version, and %s is a version of it; %s", hop.Note, st.from, id, note)
			out = append(out, sourceFinding(id, newNode(hop, parent.from, id, parent.parent)))
			continue
		}
		if parent != nil && (parent.src == st.from || status[st.from] < NeedsReview) {
			parent = nil // from a root of table scope, the path starts there
		}
		e, leftOut := ix.Graph.RecordedEdge(st.edge)
		if lineage.SelfEdge(*e) {
			note = "a step recorded from one thing to another, which records now say are one artifact; " + note
		} else if leftOut && opt.Mode != ModeAncestry {
			note += "; " + leftOutNote + leftOutCap
		}
		out = append(out, sourceFinding(id, newNode(Hop{Edge: e.Key(), Verdict: s, Note: note, edge: st.edge + 1}, e.From, id, parent)))
	}
	return out
}

// sourceFinding is the finding on source id with last hop n, whose note is
// its reason (Finding.Reason), wherever the path dropped before.
func sourceFinding(id string, n *pathNode) Finding {
	n.first[n.hop.Verdict] = n
	return Finding{Artifact: id, Status: n.hop.Verdict, last: n}
}

// uncertainSourceNote says why source id is a finding too.
func uncertainSourceNote(ix *lineage.Index, opt Options, id string, s Status) string {
	target := opt.target
	if !uncertainSource(ix, target, id) {
		return fmt.Sprintf("%s: if that record is wrong, only one of the sources has the policy, and %s derives from the other, so %s", opt.looseSources, id, s)
	}
	a, _ := ix.Artifact(id)
	why := "is not a key of it"
	if a.KeyCount() <= 1 && namedByKey(a, target) {
		why = "is the key of two things that records made one"
	} else if a.KeyCount() > 1 {
		why = "is one of its several digests, versions or earlier IDs"
		if !namedByKey(a, target) {
			why = "is not a key of it, and it has several"
		}
	}
	return fmt.Sprintf("the event names %s as %s, which %s: if a record that says so is wrong, %s is something else, derived from what the event is on, so %s", id, target, why, id, s)
}
