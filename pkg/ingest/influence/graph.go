package influence

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// ToGraph adds the reports' measurements to a copy of existing and returns it
// with the issues found. existing is not modified. If any issue is an error
// the graph must not be used.
//
// A result names each end by ID or full digest (any digest of the
// artifact), or by a version or an earlier ID the artifact keeps (see
// merger.resolve). Each result becomes influence evidence on the existing
// edge from -> to:
// score, method, claimed_at = measured_at (self-reported), ref = the result's
// ref or the report file, signer and verification from Verify. A missing edge
// is an error: influence is evidence for an existing derivation, not a new
// one. A measurement never replaces another: importing the same report again
// changes nothing, and a report that gives another value for the same method
// and ref adds it next to the first, with a warning.
func ToGraph(reports []Report, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue) {
	g, issues, _ := toGraph(reports, existing)
	return g, issues
}

// toGraph is ToGraph; it also returns how many edges and artifacts the
// import examined (merger.examined), for tests.
func toGraph(reports []Report, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue, int) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error(), Code: lineage.CodeExistingGraphInvalid}}, 0
	}
	// A measurement of an edge left out for a cycle is evidence on it too.
	lineage.RestoreLeftOut(g)
	m := &merger{g: g, byID: map[string]int{}, byDigest: map[string]int{}, byName: map[string][]int{},
		seen: map[measurement]string{}, between: map[pair][]int{}}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		dgs, _ := lineage.AcceptedDigests(a.Digests)
		for _, d := range dgs {
			m.byDigest[d] = i
		}
		for _, ms := range a.Series {
			if ms.Version != "" && ms.Ref() != a.ID {
				m.addName(ms.Ref(), i)
			}
		}
		for _, n := range a.Names {
			m.addName(n.Name, i)
		}
	}
	for i, e := range g.Edges {
		p := pair{e.From, e.To}
		m.between[p] = append(m.between[p], i)
	}
	m.examined = len(g.Artifacts) + len(g.Edges)
	for _, rep := range reports {
		m.add(rep)
	}
	lineage.SplitUncertain(g) // as it was: a measurement makes no edge sure
	return g, m.issues, m.examined
}

type merger struct {
	g        *lineage.Graph
	byID     map[string]int
	byDigest map[string]int
	// byName holds the other names of an artifact: a version
	// (series@version) that is not its ID, and every name it keeps (a
	// record's name for it, such as an OpenLineage namespace/name, or an
	// ID it had before), so that a report written against an earlier
	// graph, or by name, still finds it.
	byName map[string][]int
	seen   map[measurement]string // -> where, to catch duplicates
	issues []lineage.Issue
	// between holds the edges from one artifact to another, every relation,
	// in graph order, so that a result does not scan every edge (#34). An
	// import adds no edge, so it is built once.
	between map[pair][]int
	// examined counts the edges and artifacts this import looked at, in
	// indexes and lookups, for the tests.
	examined int
}

// pair is the two ends of an edge. Not part of Edge.Key(), whose text can
// be the same for two different edges (#43).
type pair struct{ from, to string }

// measurement identifies one measurement: the edge by its parts, not by
// Edge.Key() (#43), then method and ref. Two edges with the same parts never
// get here: edge() refuses them as ambiguous.
type measurement struct{ from, relation, to, method, ref string }

func (m *merger) addName(n string, i int) {
	if l := m.byName[n]; len(l) == 0 || l[len(l)-1] != i {
		m.byName[n] = append(l, i)
	}
}

func (m *merger) issue(code lineage.IssueCode, sev, where, f string, a ...any) {
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...), Code: code})
}

func (m *merger) add(rep Report) {
	if rep.Verification == lineage.InvalidSignature {
		m.issue(lineage.CodeInvalidSignature, "warning", rep.Source, "INVALID SIGNATURE (key %q): the report may have been altered after signing; its scores are recorded as invalid_signature and never counted by impact",
			rep.Signer)
	}
	if rep.Verification == lineage.OutOfScope {
		m.issue(lineage.CodeSignerOutOfScope, "warning", rep.Source, "out of scope: %s; recorded as out_of_scope and counted as unverified", rep.ScopeReason)
	}
	subject := map[string]bool{}
	if rep.Statement != nil {
		for _, s := range rep.Statement.Subject {
			dgs, _ := lineage.AcceptedDigests(s.Digest)
			for _, d := range dgs {
				subject[d] = true
			}
		}
	}
	for i, r := range rep.Results {
		where := fmt.Sprintf("%s results[%d]", rep.Source, i)
		from, fromByDigest, err := m.resolve(r.From)
		if err != nil {
			m.issue(lineage.CodeInvalidArtifact, "error", where, "from: %v", err)
			continue
		}
		to, toDigest, err := m.resolve(r.To)
		if err != nil {
			m.issue(lineage.CodeInvalidArtifact, "error", where, "to: %v", err)
			continue
		}
		if rep.Signed() && (fromByDigest == "" || toDigest == "") {
			m.issue(lineage.CodeSignedNamesByID, "warning", where, "signed report refers to an artifact by ID; the signature binds that name, not the artifact's content")
		}
		if rep.Statement != nil && toDigest != "" && !subject[toDigest] {
			m.issue(lineage.CodeNotInSubject, "warning", where, "to %s is not in the statement subject", toDigest)
		}

		e, err := m.edge(from, to, r.Relation)
		if err != nil {
			m.issue(lineage.CodeInvalidEdge, "error", where, "%v", err)
			continue
		}
		ref := r.Ref
		if ref == "" {
			ref = rep.Source
		}
		key := measurement{e.From, e.Relation, e.To, rep.Method, ref}
		prev, dup := m.seen[key]
		if dup {
			m.issue(lineage.CodeDuplicateMeasurement, "warning", where, "same measurement (edge %s, method %s, ref %s) already given at %s; both are kept, unless they are equal", e.Key(), rep.Method, ref, prev)
		} else {
			m.seen[key] = where
		}
		score := *r.Score
		ev := lineage.Evidence{Type: lineage.Influence, Score: &score, Method: rep.Method, Ref: ref,
			Source: rep.SourceFile, SourceDigest: rep.Digest,
			Signer: rep.Signer, Verification: rep.Verification, ClaimedAt: rep.MeasuredAt}
		if r.StdErr != nil {
			se := *r.StdErr
			ev.StdErr = &se
		}
		if !dup && otherValue(e, ev) {
			m.issue(lineage.CodeDuplicateMeasurement, "warning", where, "the graph has another value for this measurement (edge %s, method %s, ref %s); both are kept, and the higher one decides: build a new graph to correct a measurement",
				e.Key(), rep.Method, ref)
		}
		lineage.AddEvidence(e, ev)
	}
}

// otherValue reports whether e has a measurement with ev's method and ref
// and another score or stderr.
func otherValue(e *lineage.Edge, ev lineage.Evidence) bool {
	return slices.ContainsFunc(e.Evidence, func(x lineage.Evidence) bool {
		return x.Type == lineage.Influence && x.Method == ev.Method && x.Ref == ev.Ref &&
			!(equalValue(x.Score, ev.Score) && equalValue(x.StdErr, ev.StdErr))
	})
}

func equalValue(a, b *float64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// resolve finds the artifact v names: by ID or by full digest (any of the
// artifact's digests), else by a version (series@version) or an ID the
// artifact had before artifacts were joined, so that a report written
// against an earlier graph still finds it. digest is the normalised
// digest when v matched by digest, "" otherwise.
func (m *merger) resolve(v string) (idx int, digest string, err error) {
	byID, okID := m.byID[v]
	if names := m.byName[v]; !okID && len(names) > 0 {
		if len(names) > 1 {
			var ids []string
			for _, i := range names {
				ids = append(ids, m.g.Artifacts[i].ID)
			}
			return 0, "", fmt.Errorf("%q names several artifacts (%s)", v, strings.Join(ids, ", "))
		}
		byID, okID = names[0], true
	}
	byDg, okDg := -1, false
	if alg, hex, ok := strings.Cut(v, ":"); ok {
		if dgs, err := lineage.AcceptedDigests(map[string]string{alg: hex}); err == nil && len(dgs) == 1 {
			digest = dgs[0]
			byDg, okDg = m.byDigest[digest]
		}
	}
	switch {
	case okID && okDg && byID != byDg:
		return 0, "", fmt.Errorf("%q is the ID of %s and the digest of %s", v, m.g.Artifacts[byID].ID, m.g.Artifacts[byDg].ID)
	case okDg:
		return byDg, digest, nil
	case okID:
		return byID, "", nil
	}
	return 0, "", fmt.Errorf("%q matches no artifact ID or digest", v)
}

// edge returns the edge from -> to, with the given relation when set.
func (m *merger) edge(from, to int, relation string) (*lineage.Edge, error) {
	f, t := m.g.Artifacts[from].ID, m.g.Artifacts[to].ID
	var found []int
	var relations []string
	for _, i := range m.between[pair{f, t}] {
		m.examined++
		e := m.g.Edges[i]
		relations = append(relations, e.Relation)
		if relation == "" || e.Relation == relation {
			found = append(found, i)
		}
	}
	switch {
	case len(found) == 1:
		return &m.g.Edges[found[0]], nil
	case len(found) > 1:
		return nil, fmt.Errorf("several edges %s -> %s (%s); set relation", f, t, strings.Join(relations, ", "))
	case len(relations) > 0:
		return nil, fmt.Errorf("no edge %s -[%s]-> %s (have %s)", f, relation, t, strings.Join(relations, ", "))
	}
	return nil, fmt.Errorf("no edge %s -> %s: influence is evidence for an existing derivation and does not create one", f, t)
}
