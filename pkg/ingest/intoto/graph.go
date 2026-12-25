package intoto

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Relation names every edge the import creates.
const Relation = "built_from"

// DefaultKind is the kind given to imported artifacts unless Options say otherwise.
const DefaultKind = lineage.KindArtifact

// Options control how statements become artifacts.
type Options struct {
	// SubjectKind and DependencyKind are the kinds of artifacts that appear as
	// a subject or as a resolvedDependencies entry. Empty means DefaultKind.
	// A kind other than DefaultKind is declared. When records give one
	// artifact several kinds, a declared kind goes before an assumed one
	// (import openlineage's "dataset"), and that before DefaultKind; two
	// declared kinds that differ: model, then dataset, then byte order,
	// with a warning (lineage.Reassemble).
	SubjectKind, DependencyKind string
	// JoinByURI records a resolvedDependencies entry that has a uri but no
	// digest, by that name, with by_name evidence: a uri that names a
	// warehouse table exactly as the OpenLineage naming conventions do
	// (lineage.WarehouseTable) gives the version the
	// originTrace_datasetVersion annotation names, or else the table
	// itself, which names every version of it; any other uri (a file or
	// object) gives the place at that uri. Off, such an entry is skipped. A descriptor with a digest
	// is never joined by its uri, on or off.
	JoinByURI bool
}

// ToGraph merges stmts into a copy of existing (nil starts an empty graph) and
// returns it with the issues found. existing is not modified. If any issue is
// an error the returned graph must not be used.
//
// Mapping:
//   - every subject and every resolvedDependencies entry with a digest is
//     content, matched by any of its digests (accepted algorithms), never
//     by name; its uri makes it a version, without a label, of the place
//     at that uri (series uri). A descriptor's name is kept as a name of
//     the content;
//   - every resolvedDependencies entry gives an edge dependency -> subject
//     with relation "built_from";
//   - the edge gets execution evidence (ref = Source, signer = Signer,
//     builder = runDetails.builder.id) and integrity evidence binding both
//     digests; both carry the statement's Verification and, when present,
//     claimed_at = runDetails.metadata.finishedOn (self-reported, unverified).
//
// Content gets the ID "<alg>:<first 12 hex chars>" of its first digest in
// lineage.AcceptedDigestAlgorithms. lineage.Reassemble joins what is one
// thing, so the graph does not depend on the order of the imports. Merging
// is idempotent: the same statements merged twice give the same graph.
// Evidence from the same attestation (same type, ref and digests) is
// updated in place, so importing again with a trust root replaces an
// earlier verification result.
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
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error(), Code: lineage.CodeExistingGraphInvalid}}, 0
	}
	// The edges an earlier import left out for a cycle take part again; they
	// are split off again below, from every recorded edge.
	lineage.RestoreLeftOut(g)
	m := &merger{g: g, edges: map[edgeKey]int{}, fragments: map[string]int{},
		subjectKind: kindOr(opt.SubjectKind), dependencyKind: kindOr(opt.DependencyKind), joinByURI: opt.JoinByURI}
	for i, e := range g.Edges {
		k := edgeKey{e.From, e.To, e.Relation}
		if _, seen := m.edges[k]; !seen {
			m.edges[k] = i // the first, as a scan of the edges finds
		}
	}
	fresh := len(g.Artifacts)
	m.examined = len(g.Edges)
	for _, st := range stmts {
		m.add(st)
	}
	if lineage.HasErrors(m.issues) {
		return g, m.issues, m.examined
	}
	// Every record has added what it names; join what is one thing.
	rename, issues := lineage.Reassemble(g, fresh)
	m.issues = append(m.issues, issues...)
	m.examined += len(g.Artifacts) + len(g.Edges)
	if lineage.HasErrors(issues) {
		return g, m.issues, m.examined
	}
	// An edge recorded only by name (or by a run that did not complete)
	// that lies on a cycle is left out of edges and kept in left_out_edges,
	// so that the import does not fail where v0.19.1, which did not record
	// it, succeeded.
	for _, e := range lineage.NewlyLeftOut(lineage.SplitUncertain(g), existing, rename) {
		m.issue(lineage.CodeCycle, "warning", Statement{}, "%s", lineage.LeftOutMessage(e))
	}
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
	return g, m.issues, m.examined
}

// merger adds what statements say to a graph. Each descriptor becomes an
// artifact of its own (a fragment) with the ID its keys give it;
// lineage.Reassemble then joins the fragments with what the graph has, so
// that no join depends on which record came first.
type merger struct {
	g                           *lineage.Graph
	issues                      []lineage.Issue
	subjectKind, dependencyKind string
	joinByURI                   bool

	// edges finds an edge by its ends and relation (#34).
	edges map[edgeKey]int // edge -> index in g.Edges
	// fragments: the fragments this import added, by ID, so that a
	// descriptor named again adds nothing new.
	fragments map[string]int
	// examined counts the edges and artifacts this import looked at, for
	// the tests.
	examined int
}

// edgeKey identifies an edge. It is not Edge.Key(), whose text can be the
// same for two different edges (#43).
type edgeKey struct{ from, to, relation string }

func kindOr(k string) string {
	if k == "" {
		return DefaultKind
	}
	return k
}

func (m *merger) issue(code lineage.IssueCode, sev string, st Statement, f string, a ...any) {
	where := st.Source
	if where == "" {
		where = "attestation"
	}
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...), Code: code})
}

func (m *merger) add(st Statement) {
	prov, err := ParseProvenance(st)
	if errors.Is(err, ErrNotProvenance) {
		m.issue(lineage.CodeNotProvenance, "warning", st, "skipped: %v", err)
		return
	}
	if err != nil {
		m.issue(lineage.CodeProvenanceInvalid, "error", st, "%v", err)
		return
	}
	if st.Verification == lineage.OutOfScope {
		m.issue(lineage.CodeSignerOutOfScope, "warning", st, "out of scope: %s; recorded as out_of_scope and counted as unverified", st.ScopeReason)
	}

	subjects := make([]node, 0, len(st.Subject))
	for i, s := range st.Subject {
		n, err := m.content(s, m.subjectKind, st)
		if err != nil {
			m.issue(lineage.CodeInvalidArtifact, "error", st, "subject[%d] %q: %v", i, s.Name, err)
			return
		}
		subjects = append(subjects, n)
	}
	if len(prov.ResolvedDependencies) == 0 {
		m.issue(lineage.CodeNoResolvedDependencies, "warning", st, "provenance lists no resolvedDependencies; no edges added")
	}
	claimedAt := prov.FinishedOn
	if claimedAt != "" {
		if _, err := time.Parse(time.RFC3339, claimedAt); err != nil {
			m.issue(lineage.CodeClaimedAtNotRFC3339, "warning", st, "runDetails.metadata.finishedOn %q is not RFC 3339; claimed_at not recorded", claimedAt)
			claimedAt = ""
		}
	}
	for i, d := range prov.ResolvedDependencies {
		from, err := m.dependency(i, d, st)
		if err != nil {
			m.issue(lineage.CodeDependencySkipped, "warning", st, "resolvedDependencies[%d] %s skipped: %v", i, label(d), err)
			continue
		}
		for _, to := range subjects {
			if from.id == to.id {
				m.issue(lineage.CodeDependencyIsSubject, "warning", st, "resolvedDependencies[%d] is also a subject; ignored", i)
				continue
			}
			m.attach(from, to, st, prov.BuilderID, claimedAt)
		}
	}
}

// node is an artifact a descriptor names: its ID, the digest the evidence
// binds ("" for one named without a digest), and whether it is named by
// name only.
type node struct {
	id, digest string
	byName     bool
}

// dependency adds the artifact a resolvedDependencies entry names: by
// digest, as content does, or, for an entry without a digest that names a
// warehouse table, by that name (see Options.JoinByURI).
func (m *merger) dependency(i int, d ResourceDescriptor, st Statement) (node, error) {
	n, err := m.content(d, m.dependencyKind, st)
	if !errors.Is(err, errNoDigest) || !m.joinByURI || d.URI == "" {
		return n, err
	}
	table, terr := lineage.WarehouseTable(d.URI)
	switch {
	case errors.Is(terr, lineage.ErrNotWarehouse):
		return m.location(i, d, st)
	case terr != nil:
		return node{}, fmt.Errorf("%w; its uri is not a table named as OpenLineage names it: %v", errNoDigest, terr)
	}
	version, verr := datasetVersion(d)
	if verr != nil {
		m.issue(lineage.CodeVersionAnnotation, "warning", st, "resolvedDependencies[%d] %s: annotation %s %v; treated as no version", i, label(d), DatasetVersionAnnotation, verr)
	}
	return m.table(i, d, table, version, st), nil
}

// datasetVersion returns the originTrace_datasetVersion annotation: "" when
// absent, an error when it is not a non-empty string.
func datasetVersion(d ResourceDescriptor) (string, error) {
	raw, ok := d.Annotations[DatasetVersionAnnotation]
	if !ok {
		return "", nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", errors.New("is not a string")
	}
	if v == "" {
		return "", errors.New("is empty")
	}
	return v, nil
}

// table adds warehouse table (canonical, see lineage.WarehouseTable) at
// version, "" for the table itself: a version of the table, ID
// table@version, or the table, ID table, which names every version of it.
// Neither takes a digest from this record: what was read is not known.
// The record's name for it is kept with basis uri, a join by name.
func (m *merger) table(i int, d ResourceDescriptor, table, version string, st Statement) node {
	id := table
	if version != "" {
		id = table + "@" + version
	}
	// A table is a dataset, whatever -dependency-kind says; the kind is
	// declared only when -dependency-kind says dataset.
	a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, KindAssumed: m.dependencyKind != lineage.KindDataset,
		Names: []lineage.Name{{Name: cmp.Or(d.Name, id), Basis: lineage.BasisURI, Source: lineage.SourceInToto, URI: table}}}
	if version != "" {
		a.Series = []lineage.Membership{{Series: table, Version: version, Basis: lineage.BasisName, Source: lineage.SourceInToto}}
	} else {
		a.URI = table
	}
	m.addFragment(a)
	var none string
	if version == "" {
		none = fmt.Sprintf("; no %s annotation, so which version of the table was used is not known", DatasetVersionAnnotation)
	}
	m.issue(lineage.CodeRecordedAsTable, "warning", st, "resolvedDependencies[%d] %s has no digest; recorded as table %s, by name only%s", i, label(d), id, none)
	return node{id: id, byName: true}
}

// location adds the place a file or object without a digest names: ID and
// uri its normalized uri, the same artifact as an OpenLineage dataset at
// that uri. It never takes a digest from this record: what was there when
// it was read is not known, so the edge from it is by name and impact
// counts it needs_review at most. The record's name for it is kept with
// basis uri. A uri that cannot be normalized: skipped.
func (m *merger) location(i int, d ResourceDescriptor, st Statement) (node, error) {
	uri, err := lineage.NormalizeURI(d.URI)
	if err != nil {
		return node{}, fmt.Errorf("%w; its uri cannot be recorded: %v", errNoDigest, err)
	}
	a := lineage.Artifact{ID: uri, Kind: m.dependencyKind, URI: uri,
		Names: []lineage.Name{{Name: cmp.Or(d.Name, lineage.RedactURI(uri)), Basis: lineage.BasisURI, Source: lineage.SourceInToto, URI: uri}}}
	m.addFragment(a)
	m.issue(lineage.CodeRecordedByURI, "warning", st, "resolvedDependencies[%d] %s has no digest; recorded as %s, by uri only: what it held is not known", i, label(d), lineage.RedactURI(uri))
	return node{id: uri, byName: true}, nil
}

var errNoDigest = errors.New("no digest with an accepted algorithm")

// content adds the content d names, by its digests, with the given kind
// (declared unless it is DefaultKind). Its uri, when it has one, makes it a
// version of the place at that uri (series uri, no version).
func (m *merger) content(d ResourceDescriptor, kind string, st Statement) (node, error) {
	digests, err := lineage.AcceptedDigests(d.Digest)
	if err != nil {
		return node{}, err
	}
	if len(digests) == 0 {
		return node{}, errNoDigest
	}
	uri := ""
	if d.URI != "" {
		if u, err := lineage.NormalizeURI(d.URI); err == nil {
			uri = u
		} else {
			m.issue(lineage.CodeURINotRecorded, "warning", st, "uri %s not recorded: %v", lineage.RedactURI(d.URI), err)
		}
	}
	a := lineage.Artifact{ID: lineage.DigestID(digests[0]), Kind: kind, Name: d.Name}
	for _, dg := range digests {
		a.AddDigest(dg)
	}
	if a.Name == "" {
		a.Name = lineage.RedactURI(d.URI) // a URI may carry a credential
	} else {
		a.Names = []lineage.Name{{Name: d.Name, Basis: lineage.BasisDigest, Source: lineage.SourceInToto}}
	}
	if uri != "" {
		a.Series = []lineage.Membership{{Series: uri, Basis: lineage.BasisDigest, Source: lineage.SourceInToto}}
	}
	m.addFragment(a)
	return node{id: a.ID, digest: digests[0]}, nil
}

// addFragment adds a to the graph, unless this import added the same
// artifact already.
func (m *merger) addFragment(a lineage.Artifact) {
	if i, ok := m.fragments[a.ID]; ok && reflect.DeepEqual(m.g.Artifacts[i], a) {
		return
	}
	m.fragments[a.ID] = len(m.g.Artifacts)
	m.g.Artifacts = append(m.g.Artifacts, a)
}

// attach adds execution and integrity evidence to the built_from edge
// from -> to, creating the edge if needed. Evidence from the same
// attestation is updated in place rather than repeated. A dependency named
// without a digest gives integrity evidence that binds to_digest only.
func (m *merger) attach(from, to node, st Statement, builder, claimedAt string) {
	byName := from.byName
	evs := []lineage.Evidence{
		{Type: lineage.Execution, Ref: st.Source, Signer: st.Signer, Builder: builder,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
		{Type: lineage.Integrity, Ref: st.Source, Signer: st.Signer, FromDigest: from.digest, ToDigest: to.digest,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
	}
	m.examined++
	k := edgeKey{from.id, to.id, Relation}
	idx, ok := m.edges[k]
	if !ok {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: from.id, To: to.id, Relation: Relation})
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
			// imported without -trust) never replaces a verified one. by_name
			// is added to it all the same: it only caps the edge, so it is
			// safe from any record, and a graph imported before v0.20.0 gets
			// it without -trust (review of #78, F6).
			e.Evidence[i].ByName = e.Evidence[i].ByName || ev.ByName
			m.issue(lineage.CodeValidEvidenceKept, "warning", st, "kept the valid %s evidence on %s: this import is %s and does not replace it",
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
