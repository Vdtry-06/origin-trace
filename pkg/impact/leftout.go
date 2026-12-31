package impact

// Propagation over a graph with edges left out for a cycle
// (lineage.Graph.LeftOutEdges). Such edges are recorded lineage that import
// is not sure of, so they carry needs_review at most; with them the graph
// has cycles, and no topological pass exists. A self-edge (lineage.SelfEdge)
// is there too: it leads to nothing new, and matters only for a source
// (sourceFindings).

import (
	"slices"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// leftOutNote ends the note of a hop over an edge left out for a cycle.
const leftOutNote = "the edge is left out of edges for a cycle (left_out_edges)"

// selfEdgeNote is leftOutNote for an edge whose two ends became one artifact.
const selfEdgeNote = "records now say that its two ends are one artifact (left_out_edges)"

// leftOutOrJoined is the note on why e is in left_out_edges.
func leftOutOrJoined(e lineage.Edge) string {
	if lineage.SelfEdge(e) {
		return selfEdgeNote
	}
	return leftOutNote
}

// leftOutCap follows leftOutNote where the edge does not give cleared.
const leftOutCap = ", so needs_review at most"

// recordedVerdict is verdict for recorded edge j. In evidence mode an edge
// left out for a cycle gives needs_review at most, whatever its evidence: a
// rule of its own, since a by_name record with an invalid signature sets no
// cap in verdict.
func recordedVerdict(ix *lineage.Index, j int, p lineage.Policy, opt Options) (Status, string) {
	e, leftOut := ix.Graph.RecordedEdge(j)
	s, note := verdict(ix, *e, p, opt)
	if leftOut && opt.Mode != ModeAncestry {
		s = min(s, NeedsReview)
		note += "; " + leftOutNote
		if s != Cleared {
			note += leftOutCap
		}
	}
	return s, note
}

// via is how propagateCyclic first reached an artifact: over recorded edge
// edge from artifact from, by the edge's verdict, or by table scope from
// scope root root.
type via struct {
	edge    int
	from    string
	verdict Status
	note    string
	root    string // "" when not by scope
}

// propagateCyclic is propagateFixed for a graph with edges left out for a
// cycle. It gives the same statuses as the definition, over every recorded
// edge: the best path, each as strong as its weakest edge, with table scope.
//
// The three levels are worked out from the strongest down, each breadth
// first: what affected edges reach from the sources; then what needs_review
// edges and table scope reach from there; then what is left. An artifact
// gets its status once, from an artifact that has its own already, so a
// path never comes back to an artifact on it, except that one that starts
// at a scope root may end there. Every edge is followed a bounded number of
// times, so the work is linear.
func propagateCyclic(ix *lineage.Index, srcs []string, isSrc, sure map[string]bool, init map[string]scopeRoot, p lineage.Policy, opt Options) (map[string]bool, map[string]scopeRoot, map[string]Status, map[string]*pathNode) {
	status := map[string]Status{}
	for _, s := range srcs {
		status[s] = Affected
	}
	reached := map[string]via{}
	var order []string // the artifacts reached, in the order they were

	out := func(id string) []int {
		return slices.Concat(ix.OutEdgeIndices(id), ix.LeftOutOutEdges(id))
	}
	type decision struct {
		s    Status
		note string
	}
	verdicts := map[int]decision{}
	verdictOf := func(j int) decision {
		d, ok := verdicts[j]
		if !ok {
			d.s, d.note = recordedVerdict(ix, j, p, opt)
			verdicts[j] = d
		}
		return d
	}
	// follow reaches, at level s, what the edges out of id with verdict s or
	// more lead to, and returns the artifacts that are new.
	follow := func(id string, s Status) (found []string) {
		for _, j := range out(id) {
			e, _ := ix.Graph.RecordedEdge(j)
			if _, done := status[e.To]; done {
				continue
			}
			if d := verdictOf(j); d.s >= s {
				status[e.To] = s
				reached[e.To] = via{edge: j, from: id, verdict: d.s, note: d.note}
				order = append(order, e.To)
				found = append(found, e.To)
			}
		}
		return found
	}

	queue := slices.Clone(srcs)
	for i := 0; i < len(queue); i++ {
		queue = append(queue, follow(queue[i], Affected)...)
	}

	// needs_review. scope[id] is the scope root id is, or derives from.
	scope := map[string]string{}
	var scoped []string // artifacts in scope, their edges not followed yet
	enter := func(id, root string) {
		if _, in := scope[id]; !in && !sure[id] {
			scope[id] = root
			scoped = append(scoped, id)
		}
	}
	for _, id := range ix.Order() {
		if _, ok := init[id]; ok {
			enter(id, id)
		}
	}
	// raised: an artifact that is needs_review or affected can bring in
	// scope roots, as reachedRoots says.
	raised := func(id string) {
		a, _ := ix.Artifact(id)
		for _, v := range ix.Versions(id) {
			enter(v, v)
		}
		for _, table := range ix.Tables(a) {
			enter(table, table)
		}
	}
	inSources := 0 // how many sources are findings so far
	for i, si := 0, 0; ; {
		if i == len(queue) && si == len(scoped) {
			// Nothing left to follow: a source reached since is a finding.
			found := reachedSources(ix, isSrc, sure, scope, status)
			if len(found) == inSources {
				break
			}
			inSources = len(found)
			for _, id := range srcs {
				if found[id] > 0 {
					raised(id)
				}
			}
			continue
		}
		if i < len(queue) {
			if !isSrc[queue[i]] {
				raised(queue[i])
			}
			queue = append(queue, follow(queue[i], NeedsReview)...)
			i++
			continue
		}
		id := scoped[si]
		si++
		for _, j := range out(id) {
			e, _ := ix.Graph.RecordedEdge(j)
			enter(e.To, scope[id])
			if _, done := status[e.To]; !done {
				status[e.To] = NeedsReview
				reached[e.To] = via{edge: j, from: id, verdict: NeedsReview, root: scope[id]}
				order = append(order, e.To)
				queue = append(queue, e.To)
			}
		}
	}

	for i := 0; i < len(queue); i++ {
		queue = append(queue, follow(queue[i], Cleared)...)
	}

	// The roots, and what each is on, from the final statuses; then the
	// paths, whose notes name them.
	roots := reachedRoots(ix, isSrc, sure, init, status)
	for next := roots; ; roots = next { // a root can make a source a finding
		if next = reachedRoots(ix, isSrc, sure, roots, status); sameRoots(next, roots) {
			break
		}
	}
	nodes := map[string]*pathNode{}
	for _, id := range order {
		v := reached[id]
		e, leftOut := ix.Graph.RecordedEdge(v.edge)
		parent := nodes[v.from]
		if v.root != "" {
			v.note = scopeNote(roots[v.root], v.root, v.from)
			if leftOut && opt.Mode != ModeAncestry {
				v.note += "; " + leftOutNote + leftOutCap
			}
			// A hop out of the root starts the path there, unless the root
			// is itself needs_review or affected, over a path from
			// elsewhere, reached before.
			if v.from == v.root && (parent == nil || status[v.from] < NeedsReview || parent.src == v.from) {
				parent = nil
			}
		}
		nodes[id] = newNode(Hop{Edge: e.Key(), Verdict: v.verdict, Note: v.note, edge: v.edge + 1}, v.from, id, parent)
	}
	return isSrc, roots, status, nodes
}

// leftOutCaveat qualifies a cleared finding that an edge left out for a
// cycle leads to from the event.
const leftOutCaveat = "a path from the event to it crosses an edge left out of edges for a cycle (left_out_edges); gaps past that edge are not counted here"

// leftOutCaveats adds leftOutCaveat to the cleared findings fs[i], i in
// cleared, that a left-out edge out of a reached artifact leads to.
func leftOutCaveats(ix *lineage.Index, isSrc map[string]bool, status map[string]Status, fs []Finding, cleared []int) {
	if len(ix.Graph.LeftOutEdges) == 0 || len(cleared) == 0 {
		return
	}
	past := map[string]bool{}
	var queue []string
	enter := func(id string) {
		if !past[id] {
			past[id] = true
			queue = append(queue, id)
		}
	}
	for _, e := range ix.Graph.LeftOutEdges {
		if lineage.SelfEdge(e) {
			continue // it leads nowhere else
		}
		if _, ok := status[e.From]; ok || isSrc[e.From] {
			enter(e.To)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, js := range [][]int{ix.OutEdgeIndices(queue[i]), ix.LeftOutOutEdges(queue[i])} {
			for _, j := range js {
				e, _ := ix.Graph.RecordedEdge(j)
				enter(e.To)
			}
		}
	}
	for _, i := range cleared {
		switch {
		case !past[fs[i].Artifact]:
		case fs[i].Caveat == "":
			fs[i].Caveat = "cleared within an incompletely evidenced graph: " + leftOutCaveat
		default:
			fs[i].Caveat += "; " + leftOutCaveat
		}
	}
}
