package intoto

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
const DefaultKind = lineage.KindArtifact

// Options control how statements become artifacts.
type Options struct {
	// SubjectKind and DependencyKind are the kinds of artifacts that appear as
	// a subject or as a resolvedDependencies entry. Empty means DefaultKind.
	// A kind other than DefaultKind is declared: it also replaces an
	// existing artifact's kind when that is empty, DefaultKind, or a kind
	// another import assumed (import openlineage's "dataset"), with a
	// warning in the last case; it never overwrites another declared kind
	// (that is reported as a warning and the existing kind is kept). See
	// lineage.ApplyKind.
	SubjectKind, DependencyKind string
	// JoinByURI joins a descriptor that matches no digest to an artifact
	// that has no digest and no version but the same normalized uri (for
	// example an OpenLineage dataset imported earlier): the artifact takes
	// the digest, and the join is recorded in its name_joins as a join by
	// name, weaker than one by digest. Several candidates: no join, a warning.
	//
	// It also joins a resolvedDependencies entry that has no digest and
	// whose uri names a warehouse table exactly as the OpenLineage naming
	// conventions do (lineage.WarehouseTable): to the version given by the
	// originTrace_datasetVersion annotation, or else to the table-level
	// artifact, which names every version of the table. Off, such an entry
	// is skipped, as before.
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
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error(), Code: lineage.CodeExistingGraphInvalid}}, 0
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
	// An edge recorded only by name (or by a run that did not complete)
	// that closes a cycle yields, so that the import does not fail where
	// v0.19.1, which did not record it, succeeded (final review of #78).
	lineage.YieldUncertain(m.g, func(e lineage.Edge) {
		m.issue(lineage.CodeCycle, "warning", Statement{}, "%s", lineage.YieldMessage(e))
	})
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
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
	// closesCycle, while a statement is added, reports whether joining
	// artifact i by URI would close a cycle with the statement's edges.
	closesCycle func(i int) bool
	// byURI holds, for each URI, the artifacts that have had it, in no
	// particular order; candidates are checked again when looked up. Built
	// the first time a URI join is tried.
	byURI map[string][]int
	// bySeries and byAlias index versioned artifacts by series and by
	// alias, for joining warehouse tables. Built the first time one is
	// joined (tables is then true).
	bySeries map[string][]int
	byAlias  map[string]int
	tables   bool
	// examined counts the edges and artifacts this import looked at, in
	// indexes and lookups, for the tests.
	examined int
}

// edgeKey identifies an edge. It is not Edge.Key(), whose text can be the
// same for two different edges (#43).
type edgeKey struct{ from, to, relation string }

// applyKind gives a the kind of this import, if one was declared (see
// lineage.ApplyKind), and warns when that replaces an assumed kind or
// conflicts with a declared one.
func (m *merger) applyKind(a *lineage.Artifact, kind string, st Statement) {
	old := a.Kind
	switch lineage.ApplyKind(a, kind, kind != DefaultKind) {
	case lineage.KindReplaced:
		m.issue(lineage.CodeKindChanged, "warning", st, "artifact %s: kind %q, assumed on import, changed to declared kind %q", a.ID, old, kind)
	case lineage.KindConflict:
		hint := ""
		if old == lineage.KindDataset {
			hint = "; a graph written before kind_assumed existed does not say whether this kind was assumed by import openlineage: rebuild it so a declared kind can apply"
		}
		m.issue(lineage.CodeKindKept, "warning", st, "artifact %s is already of declared kind %q; kept, not changed to %q%s", a.ID, old, kind, hint)
	}
}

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
			m.issue(lineage.CodeInvalidArtifact, "error", st, "subject[%d] %q: %v", i, s.Name, err)
			return
		}
		subjects = append(subjects, idx)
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
	m.closesCycle = func(i int) bool { return reachesAny(m.g, subjects, []int{i}) }
	for i, d := range prov.ResolvedDependencies {
		from, byName, err := m.dependency(i, d, st)
		if err != nil {
			m.issue(lineage.CodeDependencySkipped, "warning", st, "resolvedDependencies[%d] %s skipped: %v", i, label(d), err)
			continue
		}
		for _, to := range subjects {
			if from == to {
				m.issue(lineage.CodeDependencyIsSubject, "warning", st, "resolvedDependencies[%d] is also a subject; ignored", i)
				continue
			}
			m.attach(from, to, st, prov.BuilderID, claimedAt, byName)
		}
	}
}

// dependency resolves a resolvedDependencies entry: by digest, as resolve
// does, or, for an entry without a digest that names a warehouse table,
// by that name (byName true; see Options.JoinByURI).
func (m *merger) dependency(i int, d ResourceDescriptor, st Statement) (idx int, byName bool, err error) {
	idx, err = m.resolve(d, m.dependencyKind, st)
	if !errors.Is(err, errNoDigest) || !m.joinByURI || d.URI == "" {
		return idx, false, err
	}
	table, terr := lineage.WarehouseTable(d.URI)
	switch {
	case errors.Is(terr, lineage.ErrNotWarehouse):
		idx, err = m.joinLocation(i, d, st)
		return idx, err == nil, err
	case terr != nil:
		return 0, false, fmt.Errorf("%w; its uri is not a table named as OpenLineage names it: %v", errNoDigest, terr)
	}
	version, verr := datasetVersion(d)
	if verr != nil {
		m.issue(lineage.CodeVersionAnnotation, "warning", st, "resolvedDependencies[%d] %s: annotation %s %v; treated as no version", i, label(d), DatasetVersionAnnotation, verr)
	}
	idx, err = m.joinTable(i, d, table, version, st)
	return idx, err == nil, err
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

// indexTables builds bySeries and byAlias, once.
func (m *merger) indexTables() {
	if m.tables {
		return
	}
	m.tables = true
	m.bySeries, m.byAlias = map[string][]int{}, map[string]int{}
	for i, a := range m.g.Artifacts {
		if a.Series != "" {
			m.bySeries[a.Series] = append(m.bySeries[a.Series], i)
		}
		for _, al := range a.Aliases {
			m.byAlias[al] = i
		}
	}
	m.examined += len(m.g.Artifacts)
	if m.byURI == nil {
		m.byURI = map[string][]int{}
		for i := range m.g.Artifacts {
			m.addURI(i)
		}
		m.examined += len(m.g.Artifacts)
	}
}

// joinTable returns the artifact for warehouse table (canonical, see
// lineage.WarehouseTable) at version, "" for the table itself:
//
//   - with a version, the artifact with that series and version;
//   - without, the table-level artifact: ID table, no version, no series.
//
// Candidates have no digest: a dependency without one is never joined to
// content. Exactly one candidate is joined; none: the artifact is created
// with ID table or table@version, kind dataset and uri table; several, or
// an ID or alias already given to something else: an error, and the entry
// is skipped. Joining an OpenLineage dataset (an artifact without uri)
// records it in name_joins.
func (m *merger) joinTable(i int, d ResourceDescriptor, table, version string, st Statement) (int, error) {
	m.indexTables()
	id := table
	if version != "" {
		id = table + "@" + version
	}
	if owner, ok := m.byAlias[id]; ok {
		return 0, fmt.Errorf("%s is an alias of %s (the same content as another version); a dependency without a digest is not joined to content", id, m.g.Artifacts[owner].ID)
	}
	seen := map[int]bool{}
	var cands []int
	consider := func(j int) {
		m.examined++
		if seen[j] {
			return
		}
		seen[j] = true
		a := m.g.Artifacts[j]
		var fits bool
		switch {
		case a.Digest != "" || a.URI != "" && a.URI != table:
		case version == "":
			// The table itself: by ID, or an artifact already joined to it.
			fits = a.Version == "" && a.Series == "" && (a.ID == table || a.URI == table)
		default:
			fits = a.Series == table && a.Version == version
		}
		if fits {
			cands = append(cands, j)
		}
	}
	if j, ok := m.byID[id]; ok {
		consider(j)
	}
	if version == "" {
		for _, j := range m.byURI[table] {
			consider(j)
		}
	} else {
		for _, j := range m.bySeries[table] {
			consider(j)
		}
	}
	sort.Ints(cands)
	var none string
	if version == "" {
		none = fmt.Sprintf("; no %s annotation, so which version of the table was used is not known", DatasetVersionAnnotation)
	}
	switch {
	case len(cands) > 1:
		var ids []string
		for _, j := range cands {
			ids = append(ids, m.g.Artifacts[j].ID)
		}
		return 0, fmt.Errorf("table %s matches %d artifacts (%s); not joined by name", id, len(cands), strings.Join(ids, ", "))
	case len(cands) == 0:
		if j, taken := m.byID[id]; taken {
			a := m.g.Artifacts[j]
			return 0, fmt.Errorf("ID %s is already an artifact that is not this table (digest %q, series %q, version %q, uri %q); not joined by name",
				id, a.Digest, a.Series, a.Version, a.URI)
		}
		// A table is a dataset, whatever -dependency-kind says; the kind is
		// declared only when -dependency-kind says dataset.
		a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, KindAssumed: m.dependencyKind != lineage.KindDataset, URI: table}
		if version != "" {
			a.Series, a.Version = table, version
		}
		m.g.Artifacts = append(m.g.Artifacts, a)
		j := len(m.g.Artifacts) - 1
		m.byID[id] = j
		m.addURI(j)
		if version != "" {
			m.bySeries[table] = append(m.bySeries[table], j)
		}
		m.issue(lineage.CodeRecordedAsTable, "warning", st, "resolvedDependencies[%d] %s has no digest; recorded as table %s, by name only%s", i, label(d), id, none)
		return j, nil
	}
	j := cands[0]
	a := &m.g.Artifacts[j]
	if m.dependencyKind == lineage.KindDataset {
		m.applyKind(a, lineage.KindDataset, st)
	}
	if a.URI == "" { // an OpenLineage dataset: record the join
		a.URI = table
		m.addURI(j)
		a.NameJoins = appendJoin(a.NameJoins, lineage.NameJoin{Source: "openlineage", Dataset: a.ID, URI: table})
	}
	m.issue(lineage.CodeJoinedByTableName, "warning", st, "resolvedDependencies[%d] %s has no digest; joined to %s by table name only%s", i, label(d), a.ID, none)
	return j, nil
}

// joinLocation returns the artifact for a resolvedDependencies entry that
// has a uri but no digest, and names a file or object rather than a
// warehouse table: the one artifact without a digest, series or version at
// the same normalized uri (an OpenLineage dataset, or an entry another
// statement named the same way), or else a new artifact with ID and uri
// the normalized uri. A join to an OpenLineage dataset is recorded in its
// name_joins. The entry is never joined to content, so the edge from it is
// by name: its integrity evidence binds no from_digest, and impact counts
// it as needs_review at most. Several candidates, or the ID already taken
// by something else: an error, and the entry is skipped.
func (m *merger) joinLocation(i int, d ResourceDescriptor, st Statement) (int, error) {
	uri, err := lineage.NormalizeURI(d.URI)
	if err != nil {
		return 0, fmt.Errorf("%w; its uri cannot be recorded: %v", errNoDigest, err)
	}
	m.indexTables()
	var cands []int
	for _, j := range m.byURI[uri] {
		m.examined++
		if a := m.g.Artifacts[j]; a.URI == uri && a.Digest == "" && a.Series == "" && a.Version == "" {
			cands = append(cands, j)
		}
	}
	if j, ok := m.byID[uri]; ok && !slices.Contains(cands, j) {
		// The artifact named by this location, an OpenLineage dataset that
		// a digest was later joined to: the entry names it, by name (review
		// of #78, F5). Anything else with that ID is not this location.
		a := m.g.Artifacts[j]
		if len(cands) > 0 || a.URI != uri || a.Series != "" || a.Version != "" {
			return 0, fmt.Errorf("ID %s is already an artifact that is not this location (digest %q, series %q, version %q, uri %q); not joined by name",
				uri, a.Digest, a.Series, a.Version, a.URI)
		}
		cands = append(cands, j)
	}
	sort.Ints(cands)
	switch len(cands) {
	case 0:
		name := d.Name
		if name == "" {
			name = lineage.RedactURI(uri)
		}
		a := lineage.Artifact{ID: uri, Kind: m.dependencyKind, Name: name, URI: uri}
		m.g.Artifacts = append(m.g.Artifacts, a)
		j := len(m.g.Artifacts) - 1
		m.byID[uri] = j
		m.addURI(j)
		m.issue(lineage.CodeRecordedByURI, "warning", st, "resolvedDependencies[%d] %s has no digest; recorded as %s, by uri only: what it held is not known", i, label(d), uri)
		return j, nil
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
		// An OpenLineage dataset (it records no name): record the join.
		a.NameJoins = appendJoin(a.NameJoins, lineage.NameJoin{Source: "openlineage", Dataset: a.ID, URI: uri})
		m.issue(lineage.CodeJoinedByURI, "warning", st, "resolvedDependencies[%d] %s has no digest; joined to %s by uri %s only (a name, not a digest)", i, label(d), a.ID, uri)
	}
	return j, nil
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
			m.issue(lineage.CodeURINotRecorded, "warning", st, "uri %s not recorded: %v", lineage.RedactURI(d.URI), err)
		}
	}
	for _, dg := range digests {
		if i, ok := m.byDigest[dg]; ok {
			a := &m.g.Artifacts[i]
			if a.URI == "" && uri != "" {
				a.URI = uri
				m.addURI(i)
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
	m.addURI(i)
	return i, nil
}

// joinDatasetByURI looks for the one artifact with no digest, no version and this
// normalized uri, and makes it this descriptor's artifact: it takes the
// digest, keeps its ID, and records the join by name. The candidate may
// be a location that an entry without a digest named (made by import
// intoto, or an OpenLineage dataset it joined): that entry's evidence is
// by_name, which keeps its cap, and verify reads by_name from the
// evidence. Refusing it made the graph miss lineage in some import orders
// (review of #78, round 3, P2): a missed path is worse than a graph whose
// shape depends on the order.
func (m *merger) joinDatasetByURI(uri, digest, kind string, st Statement) (int, bool) {
	if !m.joinByURI || uri == "" || lineage.IsWarehouseTable(uri) {
		// A warehouse table names every version of a table, not content:
		// it never takes a digest (see joinTable).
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
			m.issue(lineage.CodeURIAmbiguous, "warning", st, "uri %s matches %d artifacts (%s); not joined by name", uri, len(cands), strings.Join(ids, ", "))
		}
		return 0, false
	}
	i := cands[0]
	if m.closesCycle != nil && m.closesCycle(i) {
		m.issue(lineage.CodeCycle, "warning", st, "%s not joined to %s by uri %s: with this record's edges the join would close a cycle; recorded as an artifact of its own",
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
	m.issue(lineage.CodeJoinedByURI, "warning", st, "%s joined to %s by uri %s only (a name, not a digest)", digest, a.ID, uri)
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
// is updated in place rather than repeated. byName: the dependency was
// named without a digest, so the integrity evidence binds to_digest only.
func (m *merger) attach(from, to int, st Statement, builder, claimedAt string, byName bool) {
	f, t := m.g.Artifacts[from], m.g.Artifacts[to]
	fromDigest := f.Digest
	if byName {
		fromDigest = ""
	}
	evs := []lineage.Evidence{
		{Type: lineage.Execution, Ref: st.Source, Signer: st.Signer, Builder: builder,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
		{Type: lineage.Integrity, Ref: st.Source, Signer: st.Signer, FromDigest: fromDigest, ToDigest: t.Digest,
			Verification: st.Verification, ClaimedAt: claimedAt, Source: st.SourceFile, SourceDigest: st.Digest, ByName: byName},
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

// reachesAny reports whether a path in g leads from one of the artifacts
// from to one of to (indexes into g.Artifacts); an artifact reaches itself.
// It walks the graph, so it is called only for a join by URI.
func reachesAny(g *lineage.Graph, from, to []int) bool {
	if len(from) == 0 || len(to) == 0 {
		return false
	}
	want := map[string]bool{}
	for _, i := range to {
		want[g.Artifacts[i].ID] = true
	}
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	seen := map[string]bool{}
	var stack []string
	for _, i := range from {
		stack = append(stack, g.Artifacts[i].ID)
	}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if want[n] {
			return true
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		stack = append(stack, adj[n]...)
	}
	return false
}
