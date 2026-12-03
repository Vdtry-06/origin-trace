package intoto

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Relation names every edge the import creates.
const Relation = "built_from"

// idHexLen is how many hex characters of the digest a generated artifact ID keeps.
const idHexLen = 12

// DefaultKind is the kind given to imported artifacts unless Options say otherwise.
const DefaultKind = "artifact"

// Options control how statements become artifacts.
type Options struct {
	// SubjectKind and DependencyKind are the kinds of artifacts that appear as
	// a subject or as a resolvedDependencies entry. Empty means DefaultKind.
	// A kind other than DefaultKind also upgrades an existing artifact whose
	// kind is empty or DefaultKind; it never overwrites another kind (that is
	// reported as a warning and the existing kind is kept).
	SubjectKind, DependencyKind string
	// JoinByURI joins a descriptor that matches no digest to an artifact
	// that has no digest and no version but the same normalized uri (for
	// example an OpenLineage dataset imported earlier): the artifact takes
	// the digest, and the join is recorded in its name_joins as a join by
	// name, weaker than one by digest. Several candidates: no join, a warning.
	JoinByURI bool
}

// ToGraph merges stmts into a copy of existing (nil starts an empty graph) and
// returns it with the issues found. existing is not modified. If any issue is
// an error the returned graph must not be used.
//
// Mapping:
//   - every subject becomes an artifact, matched to an existing artifact by
//     digest only (sha256 preferred), never by name;
//   - every resolvedDependencies entry becomes an artifact and an edge
//     dependency -> subject with relation "built_from";
//   - the edge gets execution evidence (ref = Source, signer = Signer,
//     builder = runDetails.builder.id) and integrity evidence binding both
//     digests; both carry the statement's Verification and, when present,
//     claimed_at = runDetails.metadata.finishedOn (self-reported, unverified).
//
// New artifacts get the ID "<alg>:<first 12 hex chars>". Merging is
// idempotent: the same statements merged twice give the same graph. Evidence
// from the same attestation (same type, ref and digests) is updated in place,
// so importing again with a trust root replaces an earlier verification result.
func ToGraph(stmts []Statement, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue) {
	return ToGraphWith(stmts, existing, Options{})
}

// ToGraphWith is ToGraph with Options.
func ToGraphWith(stmts []Statement, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue) {
	g, issues, _ := toGraph(stmts, existing, opt)
	return g, issues
}

// toGraph is ToGraphWith; it also returns how many edges and artifacts the
// import examined (merger.examined), for tests.
func toGraph(stmts []Statement, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue, int) {
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}, 0
	}
	m := &merger{g: g, byID: map[string]int{}, byDigest: map[string]int{}, edges: map[edgeKey]int{},
		subjectKind: kindOr(opt.SubjectKind), dependencyKind: kindOr(opt.DependencyKind), joinByURI: opt.JoinByURI}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		if a.Digest != "" {
			m.byDigest[a.Digest] = i
		}
	}
	for i, e := range g.Edges {
		k := edgeKey{e.From, e.To, e.Relation}
		if _, seen := m.edges[k]; !seen {
			m.edges[k] = i // the first, as a scan of the edges finds
		}
	}
	m.examined = len(g.Artifacts) + len(g.Edges)
	for _, st := range stmts {
		m.add(st)
	}
	return g, m.issues, m.examined
}

type merger struct {
	g                           *lineage.Graph
	byID                        map[string]int
	byDigest                    map[string]int
	issues                      []lineage.Issue
	subjectKind, dependencyKind string
	joinByURI                   bool

	// Indexes, so that an import does not scan the graph for each
	// descriptor or edge (#34). Each gives what the scan it replaces found
	// first.
	edges map[edgeKey]int // edge -> index in g.Edges
	// byURI holds, for each URI, the artifacts that have had it, in no
	// particular order; candidates are checked again when looked up. Built
	// the first time a URI join is tried.
	byURI map[string][]int
	// examined counts the edges and artifacts this import looked at, in
	// indexes and lookups, for the tests.
	examined int
}

// edgeKey identifies an edge. It is not Edge.Key(), whose text can be the
// same for two different edges (#43).
type edgeKey struct{ from, to, relation string }

// addURI records artifact i under its URI once byURI is built.
func (m *merger) addURI(i int) {
	if u := m.g.Artifacts[i].URI; m.byURI != nil && u != "" {
		m.byURI[u] = append(m.byURI[u], i)
	}
}

func kindOr(k string) string {
	if k == "" {
		return DefaultKind
	}
	return k
}

func (m *merger) issue(sev string, st Statement, f string, a ...any) {
	where := st.Source
	if where == "" {
		where = "attestation"
	}
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...)})
}

func (m *merger) add(st Statement) {
	prov, err := ParseProvenance(st)
	if errors.Is(err, ErrNotProvenance) {
		m.issue("warning", st, "skipped: %v", err)
		return
	}
	if err != nil {
		m.issue("error", st, "%v", err)
		return
	}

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
	for i, d := range prov.ResolvedDependencies {
		from, err := m.resolve(d, m.dependencyKind, st)
		if err != nil {
			m.issue("warning", st, "resolvedDependencies[%d] %s skipped: %v", i, label(d), err)
			continue
		}
		for _, to := range subjects {
			if from == to {
				m.issue("warning", st, "resolvedDependencies[%d] is also a subject; ignored", i)
				continue
			}
			m.attach(from, to, st, prov.BuilderID, claimedAt)
		}
	}
}

var errNoDigest = errors.New("no digest with an accepted algorithm")

// resolve returns the index of the artifact d refers to, creating it with
// the given kind if needed, or upgrading an existing artifact of the default kind.
func (m *merger) resolve(d ResourceDescriptor, kind string, st Statement) (int, error) {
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
				m.addURI(i)
			}
			switch {
			case kind == DefaultKind || a.Kind == kind:
			case a.Kind == "" || a.Kind == DefaultKind:
				a.Kind = kind
			default:
				m.issue("warning", st, "artifact %s is already of kind %q; kept, not changed to %q", a.ID, a.Kind, kind)
			}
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
	m.addURI(i)
	return i, nil
}

// joinDatasetByURI looks for the one artifact with no digest, no version and this
// normalized uri, and makes it this descriptor's artifact: it takes the
// digest, keeps its ID, and records the join by name.
func (m *merger) joinDatasetByURI(uri, digest, kind string, st Statement) (int, bool) {
	if !m.joinByURI || uri == "" {
		return 0, false
	}
	if m.byURI == nil {
		m.byURI = map[string][]int{}
		for i := range m.g.Artifacts {
			m.addURI(i)
		}
		m.examined += len(m.g.Artifacts)
	}
	var cands []int
	for _, i := range m.byURI[uri] {
		m.examined++
		if a := m.g.Artifacts[i]; a.URI == uri && a.Digest == "" && a.Version == "" {
			cands = append(cands, i)
		}
	}
	sort.Ints(cands) // graph order, as the warning lists them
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
	a := &m.g.Artifacts[i]
	a.Digest = digest
	if kind != DefaultKind && (a.Kind == "" || a.Kind == DefaultKind) {
		a.Kind = kind
	}
	a.NameJoins = appendJoin(a.NameJoins, lineage.NameJoin{Source: "openlineage", Dataset: a.ID, URI: uri})
	m.byDigest[digest] = i
	m.issue("warning", st, "%s joined to %s by uri %s only (a name, not a digest)", digest, a.ID, uri)
	return i, true
}

func appendJoin(js []lineage.NameJoin, j lineage.NameJoin) []lineage.NameJoin {
	for _, x := range js {
		if x == j {
			return js
		}
	}
	return append(js, j)
}

// attach adds execution and integrity evidence to the built_from edge
// from -> to, creating the edge if needed. Evidence from the same attestation
// is updated in place rather than repeated.
func (m *merger) attach(from, to int, st Statement, builder, claimedAt string) {
	f, t := m.g.Artifacts[from], m.g.Artifacts[to]
	evs := []lineage.Evidence{
		{Type: lineage.Execution, Ref: st.Source, Signer: st.Signer, Builder: builder,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest},
		{Type: lineage.Integrity, Ref: st.Source, Signer: st.Signer, FromDigest: f.Digest, ToDigest: t.Digest,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest},
	}
	m.examined++
	k := edgeKey{f.ID, t.ID, Relation}
	idx, ok := m.edges[k]
	if !ok {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: f.ID, To: t.ID, Relation: Relation})
		idx = len(m.g.Edges) - 1
		m.edges[k] = idx
	}
	e := &m.g.Edges[idx]
	for _, ev := range evs {
		i := sameRecord(e.Evidence, ev)
		switch {
		case i < 0:
			e.Evidence = append(e.Evidence, ev)
		case e.Evidence[i].Verification == lineage.SignatureValid && ev.Verification != lineage.SignatureValid:
			// A record that no longer verifies (altered, unknown key, or simply
			// imported without -trust) never replaces a verified one.
			m.issue("warning", st, "kept the valid %s evidence on %s: this import is %s and does not replace it",
				ev.Type, e.Key(), ev.Verification)
		default:
			e.Evidence[i] = ev
		}
	}
}

// sameRecord returns the index of the evidence that comes from the same
// attestation as ev (same type, ref and digests), or -1.
func sameRecord(evs []lineage.Evidence, ev lineage.Evidence) int {
	for i, x := range evs {
		if x.Type == ev.Type && x.Ref == ev.Ref && x.FromDigest == ev.FromDigest && x.ToDigest == ev.ToDigest {
			return i
		}
	}
	return -1
}

func label(d ResourceDescriptor) string {
	switch {
	case d.Name != "":
		return fmt.Sprintf("%q", d.Name)
	case d.URI != "":
		return fmt.Sprintf("%q", lineage.RedactURI(d.URI))
	}
	return "(unnamed)"
}
