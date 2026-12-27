package lineage

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
)

// Canonicalize puts g in the canonical order that every graph is written
// in (docs/graph-format.md, "Canonical order"):
//
//   - artifacts by id, and in each artifact its names and series;
//   - edges by (from, relation, to), and the evidence on each edge by
//     (type, ref, source_digest, from_digest, to_digest, method);
//   - the edges left out for a cycle in the same way;
//   - policies by id.
//
// Artifact and policy IDs are unique in a graph that validates (Build), so
// they are sorted by ID alone; Marshal refuses a graph where they are not.
// Edge and evidence keys may repeat: only when two keys are equal are the
// two ordered by their JSON encoding, so the order depends only on what g
// holds, never on the order it was built in. Fields keep the order of the Go
// structs. A policy's own lists are left as written.
func Canonicalize(g *Graph) {
	for i := range g.Artifacts {
		a := &g.Artifacts[i]
		sortFunc(a.Names, compareName)
		sortFunc(a.Series, compareMembership)
	}
	sortFunc(g.Artifacts, func(x, y Artifact) int { return cmp.Compare(x.ID, y.ID) })
	canonicalizeEdges(g.Edges)
	canonicalizeEdges(g.LeftOutEdges)
	sortFunc(g.Policies, func(x, y Policy) int { return cmp.Compare(x.ID, y.ID) })
}

// canonicalizeEdges puts es, and the evidence on each, in canonical order.
func canonicalizeEdges(es []Edge) {
	for i := range es {
		sortFunc(es[i].Evidence, func(x, y Evidence) int {
			// cmp.Or evaluates every argument: the JSON tie-break, which
			// encodes both values, must not be one of them.
			if c := cmp.Or(cmp.Compare(x.Type, y.Type), cmp.Compare(x.Ref, y.Ref), cmp.Compare(x.SourceDigest, y.SourceDigest),
				cmp.Compare(x.FromDigest, y.FromDigest), cmp.Compare(x.ToDigest, y.ToDigest), cmp.Compare(x.Method, y.Method)); c != 0 {
				return c
			}
			return compareJSON(x, y)
		})
	}
	sortFunc(es, func(x, y Edge) int {
		if c := cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.Relation, y.Relation), cmp.Compare(x.To, y.To)); c != 0 {
			return c
		}
		return compareJSON(x, y)
	})
}

// sortFunc sorts s by c, unless it is already sorted: a graph read from a
// file is, so writing it again costs one pass. The sort need not be stable:
// IDs are unique, and entries with equal keys are ordered by their JSON
// encoding, so two entries that compare equal encode to the same bytes.
func sortFunc[T any](s []T, c func(x, y T) int) {
	if slices.IsSortedFunc(s, c) {
		return
	}
	sorted()
	slices.SortFunc(s, c)
}

// sorted is called before each sort that changes the order. A variable so
// that a test can count the sorts.
var sorted = func() {}

// compareJSON orders two values by their JSON encoding: the tie-break of
// Canonicalize for equal keys. Values of these types always encode. A
// variable so that a test can count its calls.
var compareJSON = func(x, y any) int {
	a, _ := json.Marshal(x)
	b, _ := json.Marshal(y)
	return bytes.Compare(a, b)
}

// Marshal puts g in canonical order (see Canonicalize) and returns it as it
// is written to a file: indented by two spaces, with a final newline. It
// sorts g in place rather than copy it, since a graph can be large. Two
// artifacts or two policies with the same ID are an error: their order
// would depend on how g was built.
func Marshal(g *Graph) ([]byte, error) {
	Canonicalize(g)
	for i := 1; i < len(g.Artifacts); i++ {
		if g.Artifacts[i].ID == g.Artifacts[i-1].ID {
			return nil, fmt.Errorf("graph has two artifacts with id %q", g.Artifacts[i].ID)
		}
	}
	for i := 1; i < len(g.Policies); i++ {
		if g.Policies[i].ID == g.Policies[i-1].ID {
			return nil, fmt.Errorf("graph has two policies with id %q", g.Policies[i].ID)
		}
	}
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
