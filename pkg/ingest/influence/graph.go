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
// A result names each end by full digest (any digest of the artifact), by
// ID, or by a version or a name the artifact keeps (lineage.Resolver). Each
// result becomes influence evidence on the existing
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
	m := &merger{g: g, artifacts: lineage.NewResolver(g.Artifacts), seen: map[measurement]string{}, between: map[pair][]int{}}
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
	g         *lineage.Graph
	artifacts *lineage.Resolver
	seen      map[measurement]string // -> where, to catch duplicates
	issues    []lineage.Issue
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
		from, fromByDigest, err := m.artifacts.Find(r.From)
		if err != nil {
			m.issue(lineage.CodeInvalidArtifact, "error", where, "from: %v", err)
			continue
		}
		to, toDigest, err := m.artifacts.Find(r.To)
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
			m.issue(lineage.CodeDuplicateMeasurement, "warning", where, "the graph has another value for this measurement (edge %s, method %s, ref %s); both are kept, and both must be below the threshold for the edge to clear: build a new graph to correct a measurement",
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
