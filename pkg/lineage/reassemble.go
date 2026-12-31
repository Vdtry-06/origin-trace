package lineage

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// SourceID is the source of a Name that was the ID of an artifact before
// Reassemble joined it to another one with an ID of its own.
const SourceID = "id"

// SourceName is the source of a Name that was the artifact's Name until
// Reassemble chose a smaller one, when nothing else keeps it.
const SourceName = "name"

// Reassemble joins the artifacts of g that are one thing, whatever order
// they were added in, and gives each the ID its keys give it. Importers add
// what each record says as an artifact of its own (a fragment) and call it
// once they are done; it is a function of the artifacts alone, so the
// graph it leaves does not depend on the order of the records.
//
// The keys of an artifact are its digests, the versions (series@version)
// it is, and, for an artifact with neither (a place: a dataset, a uri or a
// table named without content), its ID. Artifacts that share a key are one
// thing (Assemble). An artifact whose ID is not one its own keys give (a
// hand-written ID such as "M1", or one a graph in format v0 gave a dataset
// that had a digest) keeps it, and is also keyed by it.
//
// The ID of a joined artifact is the one Assemble gives (Cluster.ID),
// unless one of its artifacts kept its ID: then the smallest such ID, and
// the others stay names of it (source "id"). So does an ID made from a
// digest or a version when the graph already had both artifacts, with a key
// in common: only a hand-written or migrated graph has that. Every other
// field is the union
// or a fixed choice, never the first one seen:
//
//   - digests, names and series: the union;
//   - kind: a declared kind before an assumed one, an assumed one before
//     "artifact" or none; two declared kinds that differ: model, then
//     dataset, then the first in byte order, with a warning;
//   - name and uri: the smallest that is set. A name not chosen stays one
//     of the names (source "name"), so that it still names the artifact.
//
// Edges are rewritten to the new IDs. Two edges that become one (same ends
// and relation) keep the evidence of both, equal evidence once (AddEvidence).
// An edge whose ends become one artifact is kept as an edge from it to
// itself (SelfEdge): SplitUncertain leaves it out of Edges, not out of the
// graph.
//
// The artifacts from index fresh on are the ones this import added: kinds
// are warned about only for an artifact they are part of.
//
// It returns the ID each ID of g's artifacts now names, and the issues.
// Errors (two digests in one algorithm, two things with one ID) leave g
// unusable.
func Reassemble(g *Graph, fresh int) (map[string]string, []Issue) {
	rename, _, issues := ReassembleIndexed(g, fresh)
	return rename, issues
}

// EdgeKey identifies an edge by its ends and relation. It is not
// Edge.Key(), whose text can be the same for two different edges.
type EdgeKey struct{ From, To, Relation string }

// ReassembleIndexed is Reassemble, and also returns the index in g.Edges
// of each edge, by EdgeKey, so that a caller that adds to the edges next
// does not index them again.
func ReassembleIndexed(g *Graph, fresh int) (map[string]string, map[EdgeKey]int, []Issue) {
	// Before anything is joined: the datasets each OpenLineage record named
	// its ends as, while each end still has the series it had then.
	fillDatasets(g, fresh)
	defer NormalizeDatasets(g)
	var issues []Issue
	errf := func(code IssueCode, f string, a ...any) {
		issues = append(issues, Issue{Severity: "error", Where: "graph", Message: fmt.Sprintf(f, a...), Code: code})
	}
	claims := make([]Claim, len(g.Artifacts))
	kept := make([]bool, len(g.Artifacts))
	for i, a := range g.Artifacts {
		c := Claim{}
		for _, alg := range sortedKeys(a.Digests) {
			c.Digests = append(c.Digests, joinDigest(alg, a.Digests[alg]))
		}
		for _, m := range a.Series {
			if m.Version != "" {
				c.Versions = append(c.Versions, VersionRef{Series: m.Series, Version: m.Version})
			}
		}
		kept[i] = !derivedID(a)
		if kept[i] || len(c.Digests) == 0 && len(c.Versions) == 0 {
			c.Names = []string{a.ID}
		}
		claims[i] = c
	}
	asm, err := Assemble(claims)
	if err != nil {
		errf(CodeInvalidArtifact, "%v", err)
		return nil, nil, issues
	}
	members := make([][]int, len(asm.Clusters))
	var order []int // clusters in the order of their first artifact
	for i := range g.Artifacts {
		k := asm.Cluster(claims[i])
		if len(members[k]) == 0 {
			order = append(order, k)
		}
		members[k] = append(members[k], i)
	}

	rename := make(map[string]string, len(g.Artifacts))
	owner := make(map[string]int, len(order)) // new ID -> cluster
	renamed := false
	artifacts := make([]Artifact, 0, len(order))
	for _, k := range order {
		a, warn, code := mergeArtifacts(g.Artifacts, members[k], kept, asm.Clusters[k].ID, fresh)
		if warn != "" {
			issues = append(issues, Issue{Severity: "warning", Where: "artifact " + a.ID, Message: warn, Code: code})
		}
		if j, dup := owner[a.ID]; dup {
			errf(CodeInvalidArtifact, "ID %q names two things: %s and %s", a.ID, describeCluster(asm.Clusters[j]), describeCluster(asm.Clusters[k]))
			continue
		}
		owner[a.ID] = k
		for _, i := range members[k] {
			old := g.Artifacts[i].ID
			if prev, seen := rename[old]; seen && prev != a.ID {
				errf(CodeInvalidArtifact, "ID %q names two things, now %s and %s", old, prev, a.ID)
			}
			rename[old] = a.ID
			renamed = renamed || old != a.ID
		}
		artifacts = append(artifacts, a)
	}
	if HasErrors(issues) {
		return nil, nil, issues
	}
	g.Artifacts = artifacts

	// No ID changed: the edges stay as they are, unless two of them are
	// one edge already.
	if !renamed {
		at := make(map[EdgeKey]int, len(g.Edges))
		dup := false
		for i, e := range g.Edges {
			k := EdgeKey{e.From, e.To, e.Relation}
			if _, seen := at[k]; seen {
				dup = true
				break
			}
			at[k] = i
		}
		if !dup {
			return rename, at, issues
		}
	}
	at := make(map[EdgeKey]int, len(g.Edges))
	edges := make([]Edge, 0, len(g.Edges))
	for _, e := range g.Edges {
		from, to := cmp.Or(rename[e.From], e.From), cmp.Or(rename[e.To], e.To)
		// An edge whose two ends are one artifact now stays: the record that
		// joined them may be wrong. SplitUncertain leaves it out of edges.
		e.From, e.To = from, to
		k := EdgeKey{from, to, e.Relation}
		j, seen := at[k]
		if !seen {
			at[k] = len(edges)
			edges = append(edges, e)
			continue
		}
		dst := &edges[j]
		dst.Evidence = slices.Clone(dst.Evidence)
		for _, ev := range e.Evidence {
			AddEvidence(dst, ev)
		}
	}
	g.Edges = edges
	return rename, at, issues
}

// derivedID reports whether a's ID is one its own keys give: the ID of one
// of its digests, one of its versions, or, for an artifact with neither,
// any ID (a place is named by its ID).
func derivedID(a Artifact) bool {
	if len(a.Digests) == 0 && !a.HasVersion() {
		return true
	}
	for alg, hex := range a.Digests {
		if a.ID == DigestID(joinDigest(alg, hex)) {
			return true
		}
	}
	for _, m := range a.Series {
		if m.Version != "" && a.ID == m.Ref() {
			return true
		}
	}
	return false
}

// mergeArtifacts is the artifact the artifacts at idx of as are together
// (see Reassemble), with a warning and its code when an artifact from
// index fresh on declares a kind and another declared kind differs, or it
// replaces a kind an earlier import assumed.
func mergeArtifacts(as []Artifact, idx []int, kept []bool, id string, fresh int) (Artifact, string, IssueCode) {
	var ids []string
	for _, i := range idx {
		if kept[i] && !slices.Contains(ids, as[i].ID) {
			ids = append(ids, as[i].ID)
		}
	}
	slices.Sort(ids)
	if len(ids) > 0 {
		id = ids[0]
	}
	// Two artifacts of the graph that share a key were not joined by an
	// earlier import: whoever wrote the graph held them for two. Both IDs
	// stay, also one that a digest or a version gives.
	for _, i := range idx {
		if !kept[i] && i < fresh && slices.ContainsFunc(idx, func(j int) bool {
			return kept[j] && j < fresh && as[j].ID != as[i].ID && shareKey(as[i], as[j])
		}) && !slices.Contains(ids, as[i].ID) {
			ids = append(ids, as[i].ID)
		}
	}
	out := Artifact{ID: id}
	rank := -1
	var declared, assumed, declaredNow []string
	for _, i := range idx {
		a := as[i]
		for alg, hex := range a.Digests {
			if out.Digests == nil {
				out.Digests = map[string]string{}
			}
			if v, ok := out.Digests[alg]; !ok || hex < v {
				out.Digests[alg] = hex
			}
		}
		for _, n := range a.Names {
			out.AddName(n)
		}
		for _, m := range a.Series {
			out.AddVersion(m)
		}
		out.Name = minSet(out.Name, a.Name)
		out.URI = minSet(out.URI, a.URI)
		r := kindRank(a)
		if r == 3 && !slices.Contains(declared, a.Kind) {
			declared = append(declared, a.Kind)
		}
		if r == 3 && i >= fresh && !slices.Contains(declaredNow, a.Kind) {
			declaredNow = append(declaredNow, a.Kind)
		}
		if r == 2 && i < fresh && !slices.Contains(assumed, a.Kind) {
			assumed = append(assumed, a.Kind)
		}
		if r > rank || r == rank && preferKind(a.Kind, out.Kind) {
			rank, out.Kind = r, a.Kind
		}
	}
	// An artifact is not a version of itself: neither of its ID nor of one
	// that its digests give, which is its ID in another order of the records.
	out.Series = slices.DeleteFunc(out.Series, func(m Membership) bool {
		if m.Version != "" {
			return false
		}
		for alg, hex := range out.Digests {
			if m.Series == DigestID(joinDigest(alg, hex)) {
				return true
			}
		}
		return m.Series == id
	})
	if len(out.Series) == 0 {
		out.Series = nil
	}
	out.KindAssumed = rank == 2
	for _, i := range idx {
		if n := as[i].Name; n != "" && n != out.Name {
			out.AddName(Name{Name: n, Basis: BasisName, Source: SourceName})
		}
	}
	// A name that a record gave, or that is a series, needs no second entry,
	// whichever came first.
	out.Names = slices.DeleteFunc(out.Names, func(n Name) bool {
		return n.Source == SourceName && (out.InSeries(n.Name) || slices.ContainsFunc(out.Names, func(x Name) bool {
			return x.Source != SourceName && x.Name == n.Name
		}))
	})
	if len(out.Names) == 0 {
		out.Names = nil
	}
	for _, old := range ids[min(1, len(ids)):] {
		out.AddName(Name{Name: old, Basis: BasisName, Source: SourceID})
	}
	if len(declared) > 1 && len(declaredNow) > 0 {
		slices.SortFunc(declared, func(x, y string) int {
			if preferKind(x, y) {
				return -1
			}
			return 1
		})
		return out, fmt.Sprintf("records declare kinds %s for one artifact; kept %q", quoteAll(declared), out.Kind), CodeKindKept
	}
	if len(declared) == 1 && len(declaredNow) == 1 && slices.ContainsFunc(assumed, func(k string) bool { return k != declared[0] }) {
		slices.Sort(assumed)
		return out, fmt.Sprintf("kind %s, assumed on import, changed to declared kind %q", quoteAll(assumed), declared[0]), CodeKindChanged
	}
	return out, "", ""
}

// shareKey reports whether a and b have a digest or a version in common.
func shareKey(a, b Artifact) bool {
	for alg, hex := range a.Digests {
		if b.Digests[alg] == hex {
			return true
		}
	}
	return slices.ContainsFunc(a.Series, func(m Membership) bool {
		return m.Version != "" && slices.ContainsFunc(b.Series, func(x Membership) bool { return x.Series == m.Series && x.Version == m.Version })
	})
}

// kindRank orders kinds: 0 none, 1 "artifact" (says nothing), 2 assumed,
// 3 declared.
func kindRank(a Artifact) int {
	switch {
	case a.Kind == "":
		return 0
	case a.Kind == KindArtifact:
		return 1
	case a.KindAssumed:
		return 2
	}
	return 3
}

// preferKind reports whether kind x goes before y among kinds of one rank:
// model, then dataset, then byte order.
func preferKind(x, y string) bool {
	order := func(k string) int {
		switch k {
		case KindModel:
			return 0
		case KindDataset:
			return 1
		}
		return 2
	}
	return cmp.Or(cmp.Compare(order(x), order(y)), cmp.Compare(x, y)) < 0
}

// minSet returns the smaller of a and b that is not empty.
func minSet(a, b string) string {
	if a == "" || b != "" && b < a {
		return b
	}
	return a
}

func quoteAll(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

// describeCluster names what a cluster is, for an error.
func describeCluster(c Cluster) string {
	var parts []string
	parts = append(parts, c.Digests...)
	for _, v := range c.Versions {
		parts = append(parts, "version "+v.String())
	}
	parts = append(parts, c.Names...)
	return "{" + strings.Join(parts, ", ") + "}"
}
