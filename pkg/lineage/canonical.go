package lineage

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
)

// Canonicalize puts g in the canonical order that every graph is written
// in (docs/graph-format.md, "Canonical order"):
//
//   - artifacts by id, and in each artifact its aliases and name_joins;
//   - edges by (from, relation, to), and the evidence on each edge by
//     (type, ref, source_digest, from_digest, to_digest, method);
//   - policies by id.
//
// Ties (two evidence records with the same key, for example) are ordered by
// their JSON encoding, so the order depends only on what g holds, never on
// the order it was built in. Fields keep the order of the Go structs. A
// policy's own lists are left as written.
func Canonicalize(g *Graph) {
	for i := range g.Artifacts {
		a := &g.Artifacts[i]
		slices.Sort(a.Aliases)
		slices.SortStableFunc(a.NameJoins, func(x, y NameJoin) int {
			return cmp.Or(cmp.Compare(x.Source, y.Source), cmp.Compare(x.Dataset, y.Dataset), cmp.Compare(x.URI, y.URI))
		})
	}
	slices.SortStableFunc(g.Artifacts, func(x, y Artifact) int {
		return cmp.Or(cmp.Compare(x.ID, y.ID), compareJSON(x, y))
	})
	for i := range g.Edges {
		slices.SortStableFunc(g.Edges[i].Evidence, func(x, y Evidence) int {
			return cmp.Or(cmp.Compare(x.Type, y.Type), cmp.Compare(x.Ref, y.Ref), cmp.Compare(x.SourceDigest, y.SourceDigest),
				cmp.Compare(x.FromDigest, y.FromDigest), cmp.Compare(x.ToDigest, y.ToDigest), cmp.Compare(x.Method, y.Method),
				compareJSON(x, y))
		})
	}
	slices.SortStableFunc(g.Edges, func(x, y Edge) int {
		return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.Relation, y.Relation), cmp.Compare(x.To, y.To), compareJSON(x, y))
	})
	slices.SortStableFunc(g.Policies, func(x, y Policy) int {
		return cmp.Or(cmp.Compare(x.ID, y.ID), compareJSON(x, y))
	})
}

// compareJSON orders two values by their JSON encoding: the last tie-break
// of Canonicalize. Values of these types always encode.
func compareJSON(x, y any) int {
	a, _ := json.Marshal(x)
	b, _ := json.Marshal(y)
	return bytes.Compare(a, b)
}

// Marshal puts g in canonical order (see Canonicalize) and returns it as it
// is written to a file: indented by two spaces, with a final newline. It
// sorts g in place rather than copy it, since a graph can be large.
func Marshal(g *Graph) ([]byte, error) {
	Canonicalize(g)
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
