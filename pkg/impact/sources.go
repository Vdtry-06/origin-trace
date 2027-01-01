package impact

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A source of the event is not a finding: the event is on it. But which
// artifacts are sources depends on the records that name them. A record can
// give two artifacts one digest or version, which joins them, or give an
// artifact the name the event uses. If that record is wrong, what it makes a
// source is something else, which may derive from what the event is on. So a
// source that is not surely what the event names (uncertainSource) is also a
// finding, needs_review, when the records have a step that would reach it.
// Table scope passes through it as through any other artifact: what derives
// from it, and from the versions of a table it is, was needs_review at least
// before the record made it a source, and stays so.

// uncertainSource reports whether source id may be something else than what
// target names: it has more than one key (Artifact.KeyCount), or target
// names it only by a name, a uri, or a dataset it is no labelled version of,
// or it has a digest and an edge leads from it to itself: the two ends of that
// step can be different things with one content, such as a file and its copy.
// Without a digest the two ends are one by name: what was updated in place is
// what the event is on.
func uncertainSource(ix *lineage.Index, target, id string) bool {
	a, _ := ix.Artifact(id)
	return a.KeyCount() > 1 || !namedByKey(a, target) || len(a.Digests) > 0 && slices.ContainsFunc(ix.LeftOutInEdges(id), func(j int) bool {
		e, _ := ix.Graph.RecordedEdge(j)
		return lineage.SelfEdge(*e)
	})
}

// sureSources returns the sources among srcs that are what the event names
// whatever record is wrong: table scope stops at them.
func sureSources(ix *lineage.Index, srcs []string, opt Options) map[string]bool {
	sure := make(map[string]bool, len(srcs))
	for _, s := range srcs {
		if opt.looseSources == "" && !uncertainSource(ix, opt.target, s) {
			sure[s] = true
		}
	}
	return sure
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
// left out last, then its tables that are not sure sources. Whether the event
// is at from is for the caller to say, with stepTaken.
func sourceSteps(ix *lineage.Index, id string, sure map[string]bool) []sourceStep {
	var out []sourceStep
	for _, js := range [][]int{ix.InEdgeIndices(id), ix.LeftOutInEdges(id)} {
		for _, j := range js {
			e, _ := ix.Graph.RecordedEdge(j)
			out = append(out, sourceStep{j, e.From})
		}
	}
	a, _ := ix.Artifact(id)
	for _, table := range ix.Tables(a) {
		if !sure[table] {
			out = append(out, sourceStep{-1, table})
		}
	}
	return out
}

// stepTaken reports whether the event is at the start of st: at a source, a
// root of table scope, or an artifact that is needs_review or affected. What
// the edge's evidence says does not matter: a source is never cleared. A
// table that is a source counts as reached when it is a finding itself:
// found has those known so far.
func stepTaken[T any](st sourceStep, isSrc map[string]bool, found map[string]int, roots map[string]T, status map[string]Status) bool {
	if st.edge < 0 && isSrc[st.from] {
		return found[st.from] > 0
	}
	if s, ok := status[st.from]; ok && s >= NeedsReview {
		return true
	}
	if st.edge < 0 {
		return false
	}
	_, root := roots[st.from]
	return root || isSrc[st.from]
}

// reachedSources returns the sources, but the sure ones, that a step taken
// leads to, each with its rank from 1: a step from a table that is a source
// counts once the table has a rank.
func reachedSources[T any](ix *lineage.Index, isSrc, sure map[string]bool, roots map[string]T, status map[string]Status) map[string]int {
	found := map[string]int{}
	if len(isSrc) == len(sure) {
		return found
	}
	var open []string
	for id := range isSrc {
		if !sure[id] {
			open = append(open, id)
		}
	}
	slices.Sort(open)
	for n := -1; n != len(found); {
		n = len(found)
		open = slices.DeleteFunc(open, func(id string) bool {
			if !slices.ContainsFunc(sourceSteps(ix, id, sure), func(st sourceStep) bool { return stepTaken(st, isSrc, found, roots, status) }) {
				return false
			}
			found[id] = len(found) + 1
			return true
		})
	}
	return found
}

// sourceFindings returns the findings on the uncertain sources among srcs,
// from the final statuses. The path of each goes over its first step.
func sourceFindings(ix *lineage.Index, srcs []string, isSrc map[string]bool, roots map[string]scopeRoot, status map[string]Status, nodes map[string]*pathNode, opt Options) []Finding {
	sure := sureSources(ix, srcs, opt)
	found := reachedSources(ix, isSrc, sure, roots, status)
	reached := slices.DeleteFunc(slices.Clone(srcs), func(id string) bool { return found[id] == 0 })
	slices.SortFunc(reached, func(x, y string) int { return found[x] - found[y] })
	var out []Finding
	last := map[string]*pathNode{} // the path to each finding so far
	for _, id := range reached {
		steps := sourceSteps(ix, id, sure)
		i, s := -1, NeedsReview
		for k, st := range steps {
			if st.edge < 0 && isSrc[st.from] && last[st.from] == nil || !stepTaken(st, isSrc, found, roots, status) {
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
		st, note := steps[i], uncertainSourceNote(ix, opt, id, steps[i], s)
		parent := nodes[st.from]
		if st.edge < 0 {
			// No edge leads from a table to its versions: the path is the
			// one that reaches the table. A source has no path, but it is
			// not a step then.
			if isSrc[st.from] {
				parent = last[st.from]
			}
			if parent == nil {
				continue
			}
			hop := parent.hop
			hop.Verdict, hop.Note = s, fmt.Sprintf("%s; so the event reaches %s without a version, and %s is a version of it; %s", hop.Note, st.from, id, note)
			last[id] = newNode(hop, parent.from, id, parent.parent)
			out = append(out, sourceFinding(id, last[id]))
			continue
		}
		if parent != nil && (parent.src == st.from || status[st.from] < NeedsReview) {
			parent = nil // from a root of table scope, the path starts there
		}
		e, leftOut := ix.Graph.RecordedEdge(st.edge)
		if lineage.SelfEdge(*e) {
			note = "a step recorded from one thing to another" + writtenTo(*e) + ", which are one artifact here; " + note
		} else if leftOut && opt.Mode != ModeAncestry {
			note += "; " + leftOutNote + leftOutCap
		}
		last[id] = newNode(Hop{Edge: e.Key(), Verdict: s, Note: note, edge: st.edge + 1}, e.From, id, parent)
		out = append(out, sourceFinding(id, last[id]))
	}
	return out
}

// sourceFinding is the finding on source id with last hop n, whose note is
// its reason (Finding.Reason), wherever the path dropped before.
func sourceFinding(id string, n *pathNode) Finding {
	n.first[n.hop.Verdict] = n
	return Finding{Artifact: id, Status: n.hop.Verdict, last: n}
}

// uncertainSourceNote says why source id, reached by step st, is a finding too.
func uncertainSourceNote(ix *lineage.Index, opt Options, id string, st sourceStep, s Status) string {
	target := opt.target
	if !uncertainSource(ix, target, id) {
		if st.edge < 0 {
			return fmt.Sprintf("%s, and the event reaches the table of %s, so %s", opt.looseSources, id, s)
		}
		return fmt.Sprintf("%s, and %s derives from what the event reaches, so %s", opt.looseSources, id, s)
	}
	a, _ := ix.Artifact(id)
	self := false
	if st.edge >= 0 {
		e, _ := ix.Graph.RecordedEdge(st.edge)
		self = lineage.SelfEdge(*e)
	}
	if self && len(a.Digests) > 0 || a.KeyCount() <= 1 && namedByKey(a, target) {
		// No record has to be wrong for this.
		or := ""
		if a.KeyCount() > 1 {
			or = ", or two contents that a wrong record joined"
		}
		return fmt.Sprintf("the event names %s as %s, and a recorded step has %s at both ends: these can be two things with one content, such as a file and its copy%s, and then the second derives from what the event is on, so %s", id, target, id, or, s)
	}
	if self && a.KeyCount() <= 1 {
		return fmt.Sprintf("the event names %s as %s, which is not its key, and a recorded step has %s at both ends, without a digest: these can be two things that have one name here, and then one derives from the other, so %s", id, target, id, s)
	}
	why := "is not a key of it"
	if a.KeyCount() > 1 {
		why = "is one of its several digests, versions or earlier IDs"
		if !namedByKey(a, target) {
			why = "is not a key of it, and it has several"
		}
	}
	return fmt.Sprintf("the event names %s as %s, which %s: if a record that says so is wrong, %s is something else, derived from what the event is on, so %s", id, target, why, id, s)
}

// writtenTo names the datasets that the runs on self-edge e wrote, when its
// records say so (Evidence.ToDatasets): " (to a, b)", up to three.
func writtenTo(e lineage.Edge) string {
	var ds []string
	for _, ev := range e.Evidence {
		ds = append(ds, ev.ToDatasets...)
	}
	slices.Sort(ds)
	ds = slices.Compact(ds)
	if len(ds) == 0 {
		return ""
	}
	more := ""
	if n := len(ds) - 3; n > 0 {
		ds, more = ds[:3], fmt.Sprintf(" and %d more", n)
	}
	return " (to " + strings.Join(ds, ", ") + more + ")"
}
