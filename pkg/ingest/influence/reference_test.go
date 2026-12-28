package influence

// The importer as it was at 38120b6, before issue #34: copied from graph.go
// with merger renamed refMerger. It is the reference the new code must match
// exactly (the same graph, byte for byte, and the same issues). Changed since:
// a measurement never replaces another (v0.27.2), written here on its own.
// The only addition is m.examined: each lookup counts the edges and artifacts it looks
// at, as the new code does, so a test can show that the old lookups grow
// with the square of the input.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// refToGraph adds the reports' measurements to a copy of existing and returns it
// with the issues found. existing is not modified. If any issue is an error
// the graph must not be used.
//
// Each result becomes influence evidence on the existing edge from -> to:
// score, method, claimed_at = measured_at (self-reported), ref = the result's
// ref or the report file, signer and verification from Verify. A missing edge
// is an error: influence is evidence for an existing derivation, not a new
// one. Equal evidence is kept once.
func refToGraph(reports []Report, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue, int) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}, 0
	}
	m := &refMerger{g: g, byID: map[string]int{}, byDigest: map[string]int{}, seen: map[string]string{}}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		if a.Digest() != "" {
			m.byDigest[strings.ToLower(a.Digest())] = i
		}
	}
	for _, rep := range reports {
		m.add(rep)
	}
	return g, m.issues, m.examined
}

type refMerger struct {
	g        *lineage.Graph
	byID     map[string]int
	byDigest map[string]int
	seen     map[string]string // edge|method|ref -> where, to catch duplicates
	issues   []lineage.Issue
	examined int // edges looked at by lookups
}

func (m *refMerger) issue(sev, where, f string, a ...any) {
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...)})
}

func (m *refMerger) add(rep Report) {
	if rep.Verification == lineage.InvalidSignature {
		m.issue("warning", rep.Source, "INVALID SIGNATURE (key %q): the report may have been altered after signing; its scores are recorded as invalid_signature and never counted by impact",
			rep.Signer)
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
			m.issue("error", where, "from: %v", err)
			continue
		}
		to, toDigest, err := m.resolve(r.To)
		if err != nil {
			m.issue("error", where, "to: %v", err)
			continue
		}
		if rep.Signed() && (fromByDigest == "" || toDigest == "") {
			m.issue("warning", where, "signed report refers to an artifact by ID; the signature binds that name, not the artifact's content")
		}
		if rep.Statement != nil && toDigest != "" && !subject[toDigest] {
			m.issue("warning", where, "to %s is not in the statement subject", toDigest)
		}

		e, err := m.edge(from, to, r.Relation)
		if err != nil {
			m.issue("error", where, "%v", err)
			continue
		}
		ref := r.Ref
		if ref == "" {
			ref = rep.Source
		}
		key := fmt.Sprintf("%s\x00%s\x00%s", e.Key(), rep.Method, ref)
		prev, dup := m.seen[key]
		if dup {
			m.issue("warning", where, "same measurement (edge %s, method %s, ref %s) already given at %s; both are kept, unless they are equal", e.Key(), rep.Method, ref, prev)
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
		found, other := false, false
		for _, x := range e.Evidence {
			if refJSON(x) == refJSON(ev) {
				found = true
			}
			if x.Type == lineage.Influence && x.Method == ev.Method && x.Ref == ev.Ref &&
				refJSON([]*float64{x.Score, x.StdErr}) != refJSON([]*float64{ev.Score, ev.StdErr}) {
				other = true
			}
		}
		if other && !dup {
			m.issue("warning", where, "the graph has another value for this measurement (edge %s, method %s, ref %s); both are kept, and the higher one decides: build a new graph to correct a measurement",
				e.Key(), rep.Method, ref)
		}
		if !found {
			e.Evidence = append(e.Evidence, ev)
		}
	}
}

func refJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// resolve finds the artifact v names, by ID or by full digest. digest is the
// normalised digest when v matched by digest, "" otherwise.
func (m *refMerger) resolve(v string) (idx int, digest string, err error) {
	byID, okID := m.byID[v]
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
func (m *refMerger) edge(from, to int, relation string) (*lineage.Edge, error) {
	f, t := m.g.Artifacts[from].ID, m.g.Artifacts[to].ID
	var found []int
	var relations []string
	for i, e := range m.g.Edges {
		m.examined++
		if e.From == f && e.To == t {
			relations = append(relations, e.Relation)
			if relation == "" || e.Relation == relation {
				found = append(found, i)
			}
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
