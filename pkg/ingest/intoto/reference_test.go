package intoto

// The importer as it was at 38120b6, before issue #34: copied from graph.go
// with merger renamed refMerger. It is the reference the new code must match
// exactly (the same graph, byte for byte, and the same issues). The only
// addition is m.examined: each lookup counts the edges and artifacts it looks
// at, as the new code does, so a test can show that the old lookups grow
// with the square of the input. Since #56, kinds follow lineage.ApplyKind in
// both, through the same applyKind.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// refToGraphWith is ToGraph with Options.
func refToGraphWith(stmts []Statement, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue, int) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}, 0
	}
	m := &refMerger{g: g, byID: map[string]int{}, byDigest: map[string]int{},
		subjectKind: kindOr(opt.SubjectKind), dependencyKind: kindOr(opt.DependencyKind), joinByURI: opt.JoinByURI}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		if a.Digest != "" {
			m.byDigest[a.Digest] = i
		}
	}
	for _, st := range stmts {
		m.add(st)
	}
	// An edge recorded only by name (or by a run that did not complete)
	// that closes a cycle yields, so that the import does not fail where
	// v0.19.1, which did not record it, succeeded (final review of #78).
	lineage.YieldUncertain(m.g, func(e lineage.Edge) { m.issue("warning", Statement{}, "%s", lineage.YieldMessage(e)) })
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
	return g, m.issues, m.examined
}

type refMerger struct {
	closesCycle                 func(i int) bool // merger.closesCycle
	g                           *lineage.Graph
	byID                        map[string]int
	byDigest                    map[string]int
	issues                      []lineage.Issue
	examined                    int // edges and artifacts looked at by lookups
	subjectKind, dependencyKind string
	joinByURI                   bool
}

func (m *refMerger) issue(sev string, st Statement, f string, a ...any) {
	where := st.Source
	if where == "" {
		where = "attestation"
	}
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...)})
}

func (m *refMerger) add(st Statement) {
	prov, err := ParseProvenance(st)
	if errors.Is(err, ErrNotProvenance) {
		m.issue("warning", st, "skipped: %v", err)
		return
	}
	if err != nil {
		m.issue("error", st, "%v", err)
		return
	}

	// A join by URI must not close a cycle with this record's own edges
	// (dependency -> subject): a subject must not take a location that
	// reaches one of its dependencies, nor a dependency one that a subject
	// reaches (review of #78, final review). Only dependencies already in
	// the graph by digest can have edges yet.
	var deps []int
	for _, d := range prov.ResolvedDependencies {
		if dgs, err := lineage.AcceptedDigests(d.Digest); err == nil {
			for _, dg := range dgs {
				if j, ok := m.byDigest[dg]; ok {
					deps = append(deps, j)
					break
				}
			}
		}
	}
	m.closesCycle = func(i int) bool { return reachesAny(m.g, []int{i}, deps) }
	defer func() { m.closesCycle = nil }()
	subjects := make([]int, 0, len(st.Subject))
	for i, s := range st.Subject {
		idx, err := m.resolve(s, m.subjectKind, st)
		if err != nil {
			m.issue("error", st, "subject[%d] %q: %v", i, s.Name, err)
			return
		}
		subjects = append(subjects, idx)
	}
	if len(prov.ResolvedDependencies) == 0 {
		m.issue("warning", st, "provenance lists no resolvedDependencies; no edges added")
	}
	claimedAt := prov.FinishedOn
	if claimedAt != "" {
		if _, err := time.Parse(time.RFC3339, claimedAt); err != nil {
			m.issue("warning", st, "runDetails.metadata.finishedOn %q is not RFC 3339; claimed_at not recorded", claimedAt)
			claimedAt = ""
		}
	}
	m.closesCycle = func(i int) bool { return reachesAny(m.g, subjects, []int{i}) }
	for i, d := range prov.ResolvedDependencies {
		from, err := m.resolve(d, m.dependencyKind, st)
		byName := false
		if errors.Is(err, errNoDigest) && m.joinByURI && d.URI != "" {
			from, err = m.joinLocation(i, d, st)
			byName = err == nil
		}
		if err != nil {
			m.issue("warning", st, "resolvedDependencies[%d] %s skipped: %v", i, label(d), err)
			continue
		}
		for _, to := range subjects {
			if from == to {
				m.issue("warning", st, "resolvedDependencies[%d] is also a subject; ignored", i)
				continue
			}
			m.attach(from, to, st, prov.BuilderID, claimedAt, byName)
		}
	}
}

// resolve returns the index of the artifact d refers to, creating it with
// the given kind if needed, or upgrading an existing artifact of the default kind.
func (m *refMerger) resolve(d ResourceDescriptor, kind string, st Statement) (int, error) {
	digests, err := lineage.AcceptedDigests(d.Digest)
	if err != nil {
		return 0, err
	}
	uri := ""
	if d.URI != "" {
		if u, err := lineage.NormalizeURI(d.URI); err == nil {
			uri = u
		} else {
			m.issue("warning", st, "uri %s not recorded: %v", lineage.RedactURI(d.URI), err)
		}
	}
	for _, dg := range digests {
		if i, ok := m.byDigest[dg]; ok {
			a := &m.g.Artifacts[i]
			if a.URI == "" && uri != "" {
				a.URI = uri
			}
			m.applyKind(a, kind, st)
			return i, nil
		}
	}
	if len(digests) == 0 {
		return 0, errNoDigest
	}
	first := digests[0]
	if i, ok := m.joinDatasetByURI(uri, first, kind, st); ok {
		return i, nil
	}
	alg, hex, _ := strings.Cut(first, ":")
	id := alg + ":" + hex[:min(idHexLen, len(hex))]
	if _, taken := m.byID[id]; taken {
		return 0, fmt.Errorf("generated id %q is already used by an artifact with a different digest", id)
	}
	name := d.Name
	if name == "" {
		name = lineage.RedactURI(d.URI) // a URI may carry a credential
	}
	m.g.Artifacts = append(m.g.Artifacts, lineage.Artifact{ID: id, Kind: kind, Name: name, Digest: first, URI: uri})
	i := len(m.g.Artifacts) - 1
	m.byID[id] = i
	m.byDigest[first] = i
	return i, nil
}

// joinLocation is merger.joinLocation for a file or object, with linear
// scans (the generator names no warehouse table).
func (m *refMerger) joinLocation(i int, d ResourceDescriptor, st Statement) (int, error) {
	uri, err := lineage.NormalizeURI(d.URI)
	if err != nil {
		return 0, fmt.Errorf("%w; its uri cannot be recorded: %v", errNoDigest, err)
	}
	var cands []int
	for j, a := range m.g.Artifacts {
		if a.URI == uri && a.Digest == "" && a.Series == "" && a.Version == "" {
			cands = append(cands, j)
		}
	}
	if j, ok := m.byID[uri]; ok && !slices.Contains(cands, j) {
		a := m.g.Artifacts[j]
		if len(cands) > 0 || a.URI != uri || a.Series != "" || a.Version != "" {
			return 0, fmt.Errorf("ID %s is already an artifact that is not this location (digest %q, series %q, version %q, uri %q); not joined by name",
				uri, a.Digest, a.Series, a.Version, a.URI)
		}
		cands = append(cands, j)
	}
	switch len(cands) {
	case 0:
		name := d.Name
		if name == "" {
			name = lineage.RedactURI(uri)
		}
		m.g.Artifacts = append(m.g.Artifacts, lineage.Artifact{ID: uri, Kind: m.dependencyKind, Name: name, URI: uri})
		m.byID[uri] = len(m.g.Artifacts) - 1
		m.issue("warning", st, "resolvedDependencies[%d] %s has no digest; recorded as %s, by uri only: what it held is not known", i, label(d), uri)
		return len(m.g.Artifacts) - 1, nil
	case 1:
	default:
		var ids []string
		for _, j := range cands {
			ids = append(ids, m.g.Artifacts[j].ID)
		}
		return 0, fmt.Errorf("%w; uri %s matches %d artifacts (%s); not joined by name", errNoDigest, uri, len(cands), strings.Join(ids, ", "))
	}
	j := cands[0]
	a := &m.g.Artifacts[j]
	m.applyKind(a, m.dependencyKind, st)
	if a.Name == "" {
		j2 := lineage.NameJoin{Source: "openlineage", Dataset: a.ID, URI: uri}
		if !slices.Contains(a.NameJoins, j2) {
			a.NameJoins = append(a.NameJoins, j2)
		}
		m.issue("warning", st, "resolvedDependencies[%d] %s has no digest; joined to %s by uri %s only (a name, not a digest)", i, label(d), a.ID, uri)
	}
	return j, nil
}

// joinDatasetByURI looks for the one artifact with no digest, no version and this
// normalized uri, and makes it this descriptor's artifact: it takes the
// digest, keeps its ID, and records the join by name.
func (m *refMerger) joinDatasetByURI(uri, digest, kind string, st Statement) (int, bool) {
	if !m.joinByURI || uri == "" {
		return 0, false
	}
	var cands []int
	for i, a := range m.g.Artifacts {
		m.examined++
		if a.URI == uri && a.Digest == "" && a.Version == "" {
			cands = append(cands, i)
		}
	}
	if len(cands) != 1 {
		if len(cands) > 1 {
			var ids []string
			for _, i := range cands {
				ids = append(ids, m.g.Artifacts[i].ID)
			}
			m.issue("warning", st, "uri %s matches %d artifacts (%s); not joined by name", uri, len(cands), strings.Join(ids, ", "))
		}
		return 0, false
	}
	i := cands[0]
	if m.closesCycle != nil && m.closesCycle(i) {
		m.issue("warning", st, "%s not joined to %s by uri %s: with this record's edges the join would close a cycle; recorded as an artifact of its own",
			digest, m.g.Artifacts[i].ID, uri)
		return 0, false
	}
	a := &m.g.Artifacts[i]
	a.Digest = digest
	m.applyKind(a, kind, st)
	// The record joined by name: an OpenLineage dataset, or, for a location
	// import intoto made (it has a name), the entry that named it.
	source := "openlineage"
	if a.Name != "" {
		source = "in-toto"
	}
	a.NameJoins = appendJoin(a.NameJoins, lineage.NameJoin{Source: source, Dataset: a.ID, URI: uri})
	m.byDigest[digest] = i
	m.issue("warning", st, "%s joined to %s by uri %s only (a name, not a digest)", digest, a.ID, uri)
	return i, true
}

// attach adds execution and integrity evidence to the built_from edge
// from -> to, creating the edge if needed. Evidence from the same attestation
// is updated in place rather than repeated.
func (m *refMerger) attach(from, to int, st Statement, builder, claimedAt string, byName bool) {
	f, t := m.g.Artifacts[from], m.g.Artifacts[to]
	fromDigest := f.Digest
	if byName {
		fromDigest = "" // the entry binds no digest for its input
	}
	evs := []lineage.Evidence{
		{Type: lineage.Execution, Ref: st.Source, Signer: st.Signer, Builder: builder,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
		{Type: lineage.Integrity, Ref: st.Source, Signer: st.Signer, FromDigest: fromDigest, ToDigest: t.Digest,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
	}
	idx := -1
	for i, e := range m.g.Edges {
		m.examined++
		if e.From == f.ID && e.To == t.ID && e.Relation == Relation {
			idx = i
			break
		}
	}
	if idx == -1 {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: f.ID, To: t.ID, Relation: Relation})
		idx = len(m.g.Edges) - 1
	}
	e := &m.g.Edges[idx]
	for _, ev := range evs {
		i := sameRecord(e.Evidence, ev)
		switch {
		case i < 0:
			e.Evidence = append(e.Evidence, ev)
		case e.Evidence[i].Verification == lineage.SignatureValid && ev.Verification != lineage.SignatureValid:
			// A record that no longer verifies (altered, unknown key, or simply
			// imported without -trust) never replaces a verified one. by_name
			// is added to it all the same: it only caps the edge, so it is
			// safe from any record, and a graph imported before v0.20.0 gets
			// it without -trust (review of #78, F6).
			e.Evidence[i].ByName = e.Evidence[i].ByName || ev.ByName
			m.issue("warning", st, "kept the valid %s evidence on %s: this import is %s and does not replace it",
				ev.Type, e.Key(), ev.Verification)
		default:
			e.Evidence[i] = ev
		}
	}
}

func (m *refMerger) applyKind(a *lineage.Artifact, kind string, st Statement) {
	mm := merger{}
	mm.applyKind(a, kind, st)
	m.issues = append(m.issues, mm.issues...)
}
