package openlineage

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Stats counts what an import did with the runs it saw.
type Stats struct {
	Runs     int // distinct runIds
	Complete int // runs that ended COMPLETE
	Failed   int // runs that ended FAIL or ABORT
	Skipped  int // runs without a usable terminal event, or streaming jobs
	// Since v0.20.0, Failed and Skipped runs with inputs and outputs still
	// give edges, with an outcome on the evidence.
	Static int // DatasetEvents and JobEvents
}

// run accumulates every event of one runId.
type run struct {
	id, where    string
	job          Job
	types        map[string]bool
	completeTime string
	streaming    bool
	inputs       []Dataset
	outputs      []Dataset
	conflicts    []string // datasets given two different versions in this run
}

// ToGraph merges events into a copy of existing (nil starts an empty graph).
// existing is not modified. If any issue is an error the graph must not be used.
//
// Mapping:
//   - events are grouped by run.runId; inputs and outputs are the union over
//     all events of the run (events are accumulative);
//   - every run with inputs and outputs produces edges. A run that did not
//     reach COMPLETE (FAIL / ABORT, no terminal event, conflicting terminal
//     events, a STREAMING / SERVICE job) gets a warning, and its execution
//     evidence an outcome; impact counts such edges needs_review at most;
//   - each dataset becomes an artifact with ID namespace/name and kind
//     dataset, or namespace/name@datasetVersion with version and series
//     (= namespace/name) when it carries a version facet
//     (DatasetVersionDatasetFacet), unless its originTrace_digest facet
//     matches the digest of an artifact already in the graph (e.g. one
//     imported from in-toto); versions of one table are grouped by series,
//     never linked by an edge;
//   - an ID already given to a different (namespace, name, version), in this
//     import or in the graph, is an error;
//   - every input × output pair of a run gets an edge with relation
//     job.namespace/job.name and execution evidence: ref = runId,
//     verification = unsigned (OpenLineage defines no signatures),
//     claimed_at = the COMPLETE event's eventTime.
//
// OpenLineage says a job read its inputs; it does not show that an input
// influenced an output, so no influence evidence is ever produced.
func ToGraph(events []Event, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue, Stats) {
	return ToGraphWith(events, existing, Options{})
}

// Options control ToGraphWith.
type Options struct {
	// JoinByURI joins an unversioned dataset without a digest facet to the
	// one artifact with no version and the same normalized URI (for example
	// one imported from in-toto with that descriptor uri). The join is
	// recorded in the artifact's name_joins: a join by name, weaker than one
	// by digest. Several candidates: no join, a warning.
	//
	// It also records the join of a warehouse table (lineage.WarehouseTable)
	// with an artifact an in-toto dependency created for it by name: the
	// IDs are the same, since both sides name the table as the OpenLineage
	// naming conventions do. A table named otherwise gets a warning.
	JoinByURI bool
}

// ToGraphWith is ToGraph with Options.
func ToGraphWith(events []Event, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue, Stats) {
	g, issues, st, _ := toGraph(events, existing, opt)
	return g, issues, st
}

// toGraph is ToGraphWith; it also returns how many edges and artifacts the
// import examined (merger.examined), for tests.
func toGraph(events []Event, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue, Stats, int) {
	var st Stats
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error(), Code: lineage.CodeExistingGraphInvalid}}, st, 0
	}
	m := &merger{g: g, byID: map[string]int{}, byDigest: map[string]int{}, byAlias: map[string]int{}, names: map[string]identity{}, versions: map[[2]string]int{},
		edges: map[edgeKey]int{}, joined: map[string]int{}, joinByURI: opt.JoinByURI}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		for _, al := range a.Aliases {
			m.byAlias[al] = i
		}
		if k := [2]string{a.Series, a.Version}; a.Version != "" {
			if _, seen := m.versions[k]; !seen {
				m.versions[k] = i
			}
		}
		if a.Digest != "" {
			m.byDigest[a.Digest] = i
		}
		for _, j := range a.NameJoins {
			if _, seen := m.joined[j.Dataset]; !seen && j.Source == "openlineage" {
				m.joined[j.Dataset] = i
			}
		}
	}
	hadOutcome := false // the graph already has evidence of a run that did not complete
	for i, e := range g.Edges {
		k := edgeKey{e.From, e.To, e.Relation}
		if _, seen := m.edges[k]; !seen {
			m.edges[k] = i // the first, as a scan of the edges finds
		}
		for _, ev := range e.Evidence {
			hadOutcome = hadOutcome || ev.Outcome != ""
		}
	}
	m.examined = len(g.Artifacts) + len(g.Edges)
	m.warnOldPostgresNames()

	runs := m.group(events, &st)
	imported := map[string]bool{}
	for _, r := range runs {
		if m.add(r, &st) {
			imported[r.id] = true
		}
	}
	edgeAt := func(k edgeKey) (int, bool) { i, ok := m.edges[k]; return i, ok }
	attachNotComplete(g, m.pending, edgeAt, func(p pendingEdge) { m.attach(p.from, p.to, p.relation, p.ev) },
		func(p pendingEdge, from, to string) {
			m.issue(lineage.CodeCycle, "warning", p.where, "edge %s -> %s (outcome %s) not recorded: it would close a cycle with lineage already in the graph. %s", from, to, p.ev.Outcome, versionHint)
		})
	// Only an edge with an outcome can yield: without one, in the graph or
	// in this import, the cycle search is left to checkCycle alone.
	if hadOutcome || len(m.pending) > 0 {
		yieldNotComplete(g, func(e lineage.Edge) {
			m.issue(lineage.CodeCycle, "warning", "openlineage", "edge %s -[%s]-> %s (outcome %s) removed: recorded only by runs that did not complete, it closes a cycle with lineage of completed runs. %s",
				e.From, e.Relation, e.To, strings.Join(edgeOutcomes(e), ","), versionHint)
		})
	}
	// m.edges is stale from here on; nothing below attaches edges.
	if len(imported) > 0 {
		m.checkCycle(imported)
	}
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
	return g, m.issues, st, m.examined
}

type merger struct {
	g        *lineage.Graph
	byID     map[string]int
	byDigest map[string]int
	byAlias  map[string]int      // alias -> artifact index (versions with the same content)
	versions map[[2]string]int   // (series, version) -> the first artifact in graph order that is that version
	names    map[string]identity // artifact ID or alias -> the dataset that produced it in this import
	issues   []lineage.Issue
	pending  []pendingEdge // edges of runs that did not complete
	// joinByURI: see Options.JoinByURI.
	joinByURI bool

	// Indexes, so that an import does not scan the graph for each dataset
	// or edge (#34). Each gives what the scan it replaces found first.
	edges  map[edgeKey]int // edge -> index in g.Edges
	joined map[string]int  // dataset ID -> artifact it was joined to by URI
	// byURI holds, for each URI, the artifacts that have had it, in no
	// particular order; candidates are checked again when looked up. Built
	// the first time a URI join is tried.
	byURI map[string][]int
	// examined counts the edges and artifacts this import looked at, in
	// indexes and lookups, for the tests.
	examined int
	// warnedTable: series already warned about as not joinable tables.
	warnedTable map[string]bool
}

// edgeKey identifies an edge. It is not Edge.Key(), whose text can be the
// same for two different edges (#43).
type edgeKey struct{ from, to, relation string }

// identity is what makes a dataset distinct: namespace, name and, when the
// version facet is present, its version.
type identity struct {
	namespace, name, version string
	versioned                bool
}

func (i identity) String() string {
	v := "none"
	if i.versioned {
		v = fmt.Sprintf("%q", i.version)
	}
	return fmt.Sprintf("(namespace %q, name %q, version %s)", i.namespace, i.name, v)
}

func (m *merger) issue(code lineage.IssueCode, sev, where, f string, a ...any) {
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...), Code: code})
}

var specVersion = regexp.MustCompile(`/spec/(\d+)-\d+-\d+/`)

// group collects run events by runId in order of first appearance.
func (m *merger) group(events []Event, st *Stats) []*run {
	byID := map[string]*run{}
	var order []*run
	warnedSchema := map[string]bool{}
	warnedUser := map[string]bool{}
	warnedHost := map[string]bool{}
	for _, ev := range events {
		ev = m.withoutUserInfo(ev, warnedUser)
		ev = m.postgresHostLower(ev, warnedHost)
		if v := specVersion.FindStringSubmatch(ev.SchemaURL); v != nil && v[1] != "1" && v[1] != "2" && !warnedSchema[v[1]] {
			warnedSchema[v[1]] = true
			m.issue(lineage.CodeOLUnknownSpecVersion, "warning", ev.Source, "schemaURL %q is spec major version %s; only 1 and 2 are known", ev.SchemaURL, v[1])
		}
		switch ev.Kind() {
		case "dataset":
			st.Static++
			m.issue(lineage.CodeOLStaticDatasetEvent, "warning", ev.Source, "skipped: DatasetEvent (static lineage, no run)")
			continue
		case "job":
			st.Static++
			m.issue(lineage.CodeOLStaticJobEvent, "warning", ev.Source, "skipped: JobEvent %s/%s (static lineage, no run)", ev.Job.Namespace, ev.Job.Name)
			continue
		}
		r := byID[ev.Run.RunID]
		if r == nil {
			r = &run{id: ev.Run.RunID, where: ev.Source + " run " + ev.Run.RunID, job: *ev.Job, types: map[string]bool{}}
			byID[r.id] = r
			order = append(order, r)
		} else if r.job.Namespace != ev.Job.Namespace || r.job.Name != ev.Job.Name {
			m.issue(lineage.CodeOLRunJobsDiffer, "warning", r.where, "events name different jobs (%s/%s and %s/%s); using the first",
				r.job.Namespace, r.job.Name, ev.Job.Namespace, ev.Job.Name)
		}
		r.types[ev.EventType] = true
		if ev.EventType == Complete && later(ev.EventTime, r.completeTime) {
			r.completeTime = ev.EventTime
		}
		if jt := ev.Job.Facets.JobType; jt != nil && (jt.ProcessingType == "STREAMING" || jt.ProcessingType == "SERVICE") {
			r.streaming = true
		}
		r.inputs = r.union(r.inputs, ev.Inputs)
		r.outputs = r.union(r.outputs, ev.Outputs)
	}
	st.Runs = len(order)
	return order
}

// withoutUserInfo returns ev with user information removed from its job and
// dataset namespaces (see StripUserInfo), before any ID, relation or message
// is built from them. ev's slices and job are copied, never modified. The
// warning names the cleaned namespace only.
func (m *merger) withoutUserInfo(ev Event, warned map[string]bool) Event {
	clean := func(ns string) string {
		c, changed := StripUserInfo(ns)
		if changed && !warned[c] {
			warned[c] = true
			m.issue(lineage.CodeURICredentialRemoved, "warning", ev.Source, "namespace %s: user information (possibly a credential) removed before building IDs", c)
		}
		return c
	}
	if ev.Job != nil {
		job := *ev.Job
		job.Namespace = clean(job.Namespace)
		ev.Job = &job
	}
	cleanAll := func(ds []Dataset) []Dataset {
		if ds == nil {
			return nil
		}
		out := make([]Dataset, len(ds))
		for i, d := range ds {
			d.Namespace = clean(d.Namespace)
			out[i] = d
		}
		return out
	}
	ev.Inputs, ev.Outputs = cleanAll(ev.Inputs), cleanAll(ev.Outputs)
	return ev
}

// postgresHostLower returns ev with the scheme and host of each Postgres
// dataset namespace in lowercase (lineage.PostgresHostLower), before any ID
// is built: integrations spell the host as configured (dbt-ol) or lowercase
// it (Airflow), and one table must not become two artifacts (#54). The port,
// database, schema and table are kept. ev's slices are copied, never
// modified. Job namespaces are not dataset names and are left alone. One
// warning per rewritten namespace and import.
func (m *merger) postgresHostLower(ev Event, warned map[string]bool) Event {
	lower := func(ds []Dataset) []Dataset {
		if ds == nil {
			return nil
		}
		out := make([]Dataset, len(ds))
		for i, d := range ds {
			if c, changed := lineage.PostgresHostLower(d.Namespace); changed {
				if !warned[d.Namespace] {
					warned[d.Namespace] = true
					m.issue(lineage.CodeURINormalized, "warning", ev.Source, "namespace %s normalized to %s (RFC 3986: scheme and host are case-insensitive)", d.Namespace, c)
				}
				d.Namespace = c
			}
			out[i] = d
		}
		return out
	}
	ev.Inputs, ev.Outputs = lower(ev.Inputs), lower(ev.Outputs)
	return ev
}

// warnOldPostgresNames warns, once per namespace, about Postgres datasets
// already in the graph whose scheme or host is not lowercase: an import
// before #54 wrote them as the events spelled them. Datasets imported now
// get the lowercase namespace, so the same table may be two artifacts.
// Nothing is merged: re-importing the events into a new graph is the fix.
func (m *merger) warnOldPostgresNames() {
	warned := map[string]bool{}
	for _, a := range m.g.Artifacts {
		series := a.Series
		if series == "" {
			series = a.ID
		}
		ns, _, ok := lineage.PostgresTableName(series)
		if !ok || warned[ns] {
			continue
		}
		if c, changed := lineage.PostgresHostLower(ns); changed {
			warned[ns] = true
			m.issue(lineage.CodeOLLegacyNamespace, "warning", "graph", "the graph has datasets under namespace %s, written by an older release; datasets imported now are under %s, so one table may be two artifacts. Re-import the OpenLineage events into a new graph to merge them", ns, c)
		}
	}
}

// later reports whether eventTime a is after b, so a resent COMPLETE gives
// the same claimed_at whatever order the events are read in. Times that do
// not parse compare as strings.
func later(a, b string) bool {
	if b == "" {
		return a != ""
	}
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	if errA == nil && errB == nil {
		return ta.After(tb)
	}
	return a > b
}

// union adds the datasets of b missing from a (by namespace/name). For a
// dataset already in a, facets that only b carries are added, so a dataset
// seen first without and later with an originTrace_digest or version facet
// keeps the facet. Two different versions of one dataset in a run are
// recorded as a conflict.
func (r *run) union(a, b []Dataset) []Dataset {
	for _, d := range b {
		found := false
		for i := range a {
			if a[i].Namespace != d.Namespace || a[i].Name != d.Name {
				continue
			}
			found = true
			va, okA, errA := a[i].Version()
			vb, okB, errB := d.Version()
			if okA && okB && errA == nil && errB == nil && va != vb {
				r.conflicts = append(r.conflicts, fmt.Sprintf("%s has versions %q and %q", d.ID(), va, vb))
			}
			merged := map[string]json.RawMessage{}
			for k, v := range a[i].Facets {
				merged[k] = v
			}
			for k, v := range d.Facets {
				if _, has := merged[k]; !has {
					merged[k] = v
				}
			}
			a[i].Facets = merged
			break
		}
		if !found {
			a = append(a, d)
		}
	}
	return a
}

// add maps one run; it reports whether the run produced edges.
func (m *merger) add(r *run, st *Stats) bool {
	var terminal []string
	for _, t := range []string{Complete, Fail, Abort} {
		if r.types[t] {
			terminal = append(terminal, t)
		}
	}
	// A run that did not complete still read its inputs and may have
	// written its outputs: since v0.20.0 its edges are recorded, with the
	// outcome on the evidence, and impact counts them needs_review at most.
	var outcome lineage.Outcome
	var code lineage.IssueCode
	var why string
	switch {
	case r.streaming:
		st.Skipped++
		outcome, code = lineage.OutcomeStreaming, lineage.CodeOLRunStreaming
		why = fmt.Sprintf("job %s/%s is STREAMING or SERVICE; its terminal events are not reliable", r.job.Namespace, r.job.Name)
	case len(terminal) > 1:
		st.Skipped++
		outcome, code = lineage.OutcomeConflictingEnd, lineage.CodeOLRunConflictingEnd
		why = fmt.Sprintf("conflicting terminal events %v", terminal)
	case len(terminal) == 0:
		st.Skipped++
		outcome, code = lineage.OutcomeNoEnd, lineage.CodeOLRunNoEnd
		why = "no COMPLETE, FAIL or ABORT event; import all events of a run together"
	case terminal[0] != Complete:
		st.Failed++
		outcome, code = runOutcome(terminal[0]), runEndCode(terminal[0])
		why = "run ended " + terminal[0]
	}
	if outcome != "" {
		if len(r.conflicts) > 0 {
			why += "; a dataset has two versions in this run: " + strings.Join(r.conflicts, "; ")
		}
		if len(r.inputs) == 0 || len(r.outputs) == 0 || len(r.conflicts) > 0 {
			m.issue(code, "warning", r.where, "skipped: %s; no edges", why)
			return false
		}
		m.issue(lineage.CodeOLRunNotComplete, "warning", r.where, "%s: its edges are recorded with outcome %s, and impact counts them needs_review at most", why, outcome)
	}
	if len(r.conflicts) > 0 {
		m.issue(lineage.CodeOLRunTwoVersions, "error", r.where, "a dataset has two versions in one run: %s", strings.Join(r.conflicts, "; "))
		return false
	}
	if len(r.inputs) == 0 || len(r.outputs) == 0 {
		st.Complete++
		m.issue(lineage.CodeOLRunNoInputsOrOutputs, "warning", r.where, "run has %d inputs and %d outputs; no edges", len(r.inputs), len(r.outputs))
		return false
	}

	claimedAt := r.completeTime
	if outcome != "" {
		claimedAt = ""
	} else if _, err := time.Parse(time.RFC3339, claimedAt); err != nil {
		m.issue(lineage.CodeClaimedAtNotRFC3339, "warning", r.where, "COMPLETE eventTime %q is not RFC 3339; claimed_at not recorded", claimedAt)
		claimedAt = ""
	}
	resolve := func(ds []Dataset, side string) ([]int, bool) {
		var out []int
		for i, d := range ds {
			idx, err := m.resolve(d, r.where)
			if err != nil {
				m.issue(lineage.CodeInvalidArtifact, "error", r.where, "%s[%d] %s: %v", side, i, d.ID(), err)
				return nil, false
			}
			out = append(out, idx)
		}
		return out, true
	}
	ins, ok1 := resolve(r.inputs, "inputs")
	outs, ok2 := resolve(r.outputs, "outputs")
	if !ok1 || !ok2 {
		return false
	}
	if outcome == "" {
		st.Complete++
	}
	relation := r.job.Namespace + "/" + r.job.Name
	ev := lineage.Evidence{Type: lineage.Execution, Ref: r.id, Verification: lineage.Unsigned, ClaimedAt: claimedAt, Outcome: outcome}
	edges := false
	for _, in := range ins {
		for _, out := range outs {
			if in == out {
				m.issue(lineage.CodeSelfEdge, "warning", r.where, "%s is both input and output; self-edge ignored", m.g.Artifacts[in].ID)
				continue
			}
			if outcome != "" {
				m.pending = append(m.pending, pendingEdge{in, out, relation, ev, r.where})
			} else {
				m.attach(in, out, relation, ev)
			}
			edges = true
		}
	}
	return edges
}

// pendingEdge is an edge of a run that did not complete, added after the
// runs that did (attachNotComplete).
type pendingEdge struct {
	from, to int
	relation string
	ev       lineage.Evidence
	where    string
}

// attachNotComplete attaches the pending edges in order, except one that
// would close a cycle with the edges already in g: before v0.20.0 such a
// run gave no edge, so its edges must not turn an import that worked into
// a cycle error. warn is called for each edge left out. An edge that
// already holds the same run's evidence without an outcome (an earlier
// import saw it complete; this one only part of its events) is kept as is.
// edgeAt finds an edge by key, as attach does (merger.edges), so that each
// pending edge looks up one edge rather than scanning them all.
func attachNotComplete(g *lineage.Graph, pending []pendingEdge, edgeAt func(edgeKey) (int, bool), attach func(pendingEdge), warn func(p pendingEdge, from, to string)) {
	if len(pending) == 0 {
		return
	}
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	reaches := func(from, to string) bool {
		seen := map[string]bool{from: true}
		stack := []string{from}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n == to {
				return true
			}
			for _, x := range adj[n] {
				if !seen[x] {
					seen[x] = true
					stack = append(stack, x)
				}
			}
		}
		return false
	}
	completed := func(from, to string, p pendingEdge) bool {
		i, ok := edgeAt(edgeKey{from, to, p.relation})
		if !ok {
			return false
		}
		for _, ev := range g.Edges[i].Evidence {
			if ev.Type == p.ev.Type && ev.Ref == p.ev.Ref && ev.Outcome == "" {
				return true
			}
		}
		return false
	}
	for _, p := range pending {
		from, to := g.Artifacts[p.from].ID, g.Artifacts[p.to].ID
		if completed(from, to, p) {
			continue
		}
		if reaches(to, from) {
			warn(p, from, to)
			continue
		}
		attach(p)
		adj[from] = append(adj[from], to)
	}
}

// versionHint ends a warning about an edge left out for a cycle: such a
// cycle usually comes from a table rewritten over time, which is one
// artifact when the events give no version.
const versionHint = "Without a version facet a dataset is named by namespace/name only, so a table rewritten over time is a single artifact here; " +
	"emit DatasetVersionDatasetFacet (facet key \"version\") on these datasets so that each version gets its own ID"

// yieldNotComplete removes, while g has a cycle, an edge on it that only
// runs that did not complete record (every evidence has an outcome), and
// calls warn for each. attachNotComplete keeps a new such edge out of a
// cycle; this covers the other order: one from an earlier import that a
// completed run's edge now closes a cycle with (review of #78, F4). Before
// v0.20.0 such a run gave no edge, so it must not make a later import
// fail. A cycle with no such edge is left for checkCycle to report.
func yieldNotComplete(g *lineage.Graph, warn func(lineage.Edge)) {
	for {
		cycle := findCycle(g)
		if cycle == nil {
			return
		}
		drop := -1
		for _, ei := range cycle {
			if len(edgeOutcomes(g.Edges[ei])) > 0 {
				drop = ei
				break
			}
		}
		if drop < 0 {
			return
		}
		warn(g.Edges[drop])
		g.Edges = append(g.Edges[:drop], g.Edges[drop+1:]...)
	}
}

// edgeOutcomes returns the outcomes on e, sorted, when every evidence on it
// has one; otherwise nil.
func edgeOutcomes(e lineage.Edge) []string {
	var out []string
	for _, ev := range e.Evidence {
		if ev.Outcome == "" {
			return nil
		}
		if !slices.Contains(out, string(ev.Outcome)) {
			out = append(out, string(ev.Outcome))
		}
	}
	slices.Sort(out)
	return out
}

// resolve returns the artifact for d, creating it if needed.
func (m *merger) resolve(d Dataset, where string) (int, error) {
	version, versioned, err := d.Version()
	if err != nil {
		return 0, err
	}
	if versioned && version == "" {
		m.issue(lineage.CodeOLEmptyDatasetVersion, "warning", where, "%s: %s facet has an empty datasetVersion; treated as unversioned", d.ID(), VersionFacet)
		versioned = false
	}
	series := d.ID()
	ident := identity{namespace: d.Namespace, name: d.Name, version: version, versioned: versioned}
	wantSeries, wantVersion := "", ""
	if versioned {
		wantSeries, wantVersion = series, version
	}

	ds, hasFacet, err := d.Digest()
	if err != nil {
		return 0, err
	}
	var digests []string
	if hasFacet {
		if digests, err = lineage.AcceptedDigests(ds); err != nil {
			return 0, fmt.Errorf("%s facet: %w", DigestFacet, err)
		}
		if len(digests) == 0 {
			m.issue(lineage.CodeDigestFacetUnusable, "warning", where, "%s: %s facet has no accepted algorithm; matched by name", d.ID(), DigestFacet)
		}
	}
	for _, dg := range digests {
		if i, ok := m.byDigest[dg]; ok {
			// Matched by content: same content, same artifact. Record the
			// version on an artifact that has none; another version of the
			// same series becomes an alias, so it stays addressable; a
			// version of another series is a different table with the same
			// content, and only warned about.
			a := &m.g.Artifacts[i]
			lineage.ApplyKind(a, lineage.KindDataset, false) // "artifact" becomes an assumed dataset
			switch {
			case !versioned || (a.Series == wantSeries && a.Version == wantVersion):
			case a.Series == "" && a.Version == "":
				a.Series, a.Version = wantSeries, wantVersion
				m.noteVersion(i, where)
			case a.Series == wantSeries:
				if err := m.alias(i, wantSeries+"@"+wantVersion, ident); err != nil {
					return 0, err
				}
			default:
				m.issue(lineage.CodeDigestOtherVersion, "warning", where, "%s %s matches %s by digest, which is already version %q of %q; kept",
					d.ID(), ident, a.ID, a.Version, a.Series)
			}
			return i, nil
		}
	}

	id := series
	if versioned {
		id = series + "@" + version
	}
	if prev, seen := m.names[id]; seen && prev != ident {
		return 0, fmt.Errorf("ID %q comes from both %s and %s; rename one of the datasets", id, prev, ident)
	}
	m.names[id] = ident
	if i, ok := m.byAlias[id]; ok {
		// This version was recorded as having the same content as another.
		// A digest facet that says otherwise is refused, as for an ID
		// (review of #78, F1): it is never merged into that content.
		if err := m.checkFacet(id, m.g.Artifacts[i].Digest, digests, where); err != nil {
			return 0, fmt.Errorf("%s has the content of %s: %w", id, m.g.Artifacts[i].ID, err)
		}
		return i, nil
	}
	uri := ""
	if !versioned { // a version is not compared with a location
		var err error
		if uri, err = d.uri(); errors.Is(err, lineage.ErrURIUserInfo) {
			m.issue(lineage.CodeURICredentialDropped, "warning", where, "dataset at %s: its location has user information (possibly a credential); no uri recorded, not joined by URI",
				lineage.RedactURI(d.rawLocation()))
		}
	}
	if i, ok := m.joinedByURI(id, uri, len(digests) > 0, where); ok {
		return i, nil
	}
	if i, ok := m.byID[id]; ok {
		if m.g.Artifacts[i].URI == "" {
			m.g.Artifacts[i].URI = uri
			m.addURI(i)
		}
		a := m.g.Artifacts[i]
		if a.Series != wantSeries || a.Version != wantVersion {
			return 0, fmt.Errorf("ID %q is already in the graph with series %q and version %q; this dataset is %s, which would get the same ID",
				id, a.Series, a.Version, ident)
		}
		m.joinTable(i, id, series, where)
		m.joinLocation(i, id, uri, where)
		if len(digests) > 0 {
			if err := m.checkFacet(id, a.Digest, digests, where); err != nil {
				return 0, fmt.Errorf("%w; add a %s facet (DatasetVersionDatasetFacet) so each version gets its own ID", err, VersionFacet)
			}
			if a.Digest == "" {
				m.issue(lineage.CodeDigestNotRecorded, "warning", where, "%s: artifact has no digest; %s from the facet is not recorded", id, digests[0])
			}
		}
		return i, nil
	}
	m.checkTable(series, where)
	// OpenLineage has no notion of a model: "dataset" is assumed, and a kind
	// declared by import intoto replaces it.
	a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, KindAssumed: true, Version: wantVersion, Series: wantSeries, URI: uri}
	if len(digests) > 0 {
		a.Digest = digests[0]
	}
	m.g.Artifacts = append(m.g.Artifacts, a)
	i := len(m.g.Artifacts) - 1
	m.byID[id] = i
	if a.Digest != "" {
		m.byDigest[a.Digest] = i
	}
	m.addURI(i)
	if versioned {
		m.noteVersion(i, where)
	}
	return i, nil
}

// noteVersion records artifact i as its version of its series, and warns
// when another artifact already is that version: a dataset version joined
// by digest to an artifact named by its digest, and the same version named
// without the facet, in either order (review of #78, round 3, P4).
// Lineage through one does not reach the other.
func (m *merger) noteVersion(i int, where string) {
	a := m.g.Artifacts[i]
	k := [2]string{a.Series, a.Version}
	j, seen := m.versions[k]
	if !seen || i < j {
		m.versions[k] = i // the first in graph order, as the warning names it
	}
	if seen && j != i {
		m.issue(lineage.CodeVersionInTwoArtifacts, "warning", where, "%s and %s are both version %q of %q: one was joined by digest, the other by name, and lineage through one does not reach the other",
			m.g.Artifacts[j].ID, a.ID, a.Version, a.Series)
	}
}

// addURI records artifact i under its URI once byURI is built.
func (m *merger) addURI(i int) {
	if u := m.g.Artifacts[i].URI; m.byURI != nil && u != "" {
		m.byURI[u] = append(m.byURI[u], i)
	}
}

// joinedByURI returns the artifact this dataset is joined to by URI: one
// it was joined to before, or, when joining is on, the dataset has no
// digest facet and no artifact has its ID yet, the one artifact with no
// version and the same URI. The join is recorded on that artifact.
func (m *merger) joinedByURI(id, uri string, hasDigest bool, where string) (int, bool) {
	if uri == "" {
		return 0, false
	}
	m.examined++
	if i, ok := m.joined[id]; ok {
		return i, true
	}
	if !m.joinByURI || hasDigest {
		return 0, false
	}
	if _, exists := m.byID[id]; exists {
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
		if a := m.g.Artifacts[i]; a.URI == uri && a.Version == "" {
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
			m.issue(lineage.CodeURIAmbiguous, "warning", where, "%s: uri %s matches %d artifacts (%s); not joined by name", id, uri, len(cands), strings.Join(ids, ", "))
		}
		return 0, false
	}
	i := cands[0]
	a := &m.g.Artifacts[i]
	a.NameJoins = append(a.NameJoins, lineage.NameJoin{Source: "openlineage", Dataset: id, URI: uri})
	lineage.ApplyKind(a, lineage.KindDataset, false) // "artifact" becomes an assumed dataset
	m.joined[id] = i
	m.issue(lineage.CodeJoinedByURI, "warning", where, "%s joined to %s by uri %s only (a name, not a digest)", id, a.ID, uri)
	return i, true
}

// joinLocation records, on an artifact that an in-toto dependency named by
// uri without a digest (import intoto gives it a name; OpenLineage records
// none), the join of the OpenLineage dataset id that has the same ID and
// uri: the same name_joins entry, whichever import comes first.
func (m *merger) joinLocation(i int, id, uri, where string) {
	a := &m.g.Artifacts[i]
	if !m.joinByURI || uri == "" || a.URI != uri || a.Digest != "" || a.Name == "" || a.Series != "" || lineage.IsWarehouseTable(uri) {
		return
	}
	j := lineage.NameJoin{Source: "openlineage", Dataset: id, URI: uri}
	for _, x := range a.NameJoins {
		if x == j {
			return
		}
	}
	a.NameJoins = append(a.NameJoins, j)
	m.issue(lineage.CodeJoinedByURI, "warning", where, "%s joined to %s, which an in-toto dependency names by uri only (a name, not a digest)", id, a.ID)
}

// joinTable records, on artifact i, which an in-toto dependency created for
// warehouse table series by name (its uri is that table), the join with
// the OpenLineage dataset id. Idempotent; nothing for any other artifact.
func (m *merger) joinTable(i int, id, series, where string) {
	a := &m.g.Artifacts[i]
	if !m.joinByURI || a.URI != series || a.Digest != "" || !lineage.IsWarehouseTable(series) {
		return
	}
	j := lineage.NameJoin{Source: "openlineage", Dataset: id, URI: series}
	for _, x := range a.NameJoins {
		if x == j {
			return
		}
	}
	a.NameJoins = append(a.NameJoins, j)
	m.issue(lineage.CodeJoinedByTableName, "warning", where, "%s joined to the table an in-toto dependency names, %s, by table name only (a name, not a digest)", id, a.ID)
}

// checkTable warns, once per table, when series has the scheme of a
// supported warehouse but is not named exactly as the OpenLineage naming
// conventions name its tables: an in-toto dependency naming the table
// cannot be joined to it.
func (m *merger) checkTable(series, where string) {
	if !m.joinByURI || m.warnedTable[series] {
		return
	}
	c, err := lineage.WarehouseTable(series)
	switch {
	case errors.Is(err, lineage.ErrNotWarehouse) || err == nil && c == series:
		return
	case err == nil:
		err = fmt.Errorf("canonical form %s differs (scheme and host must be lowercase)", c)
	}
	if m.warnedTable == nil {
		m.warnedTable = map[string]bool{}
	}
	m.warnedTable[series] = true
	m.issue(lineage.CodeOLTableNameUnusable, "warning", where, "%s: not a table named as OpenLineage names it (%v); an in-toto dependency without a digest is not joined to it", series, err)
}

// alias records name as another version of artifact i with the same
// content. Idempotent; a name already used by another artifact or alias is
// an error.
func (m *merger) alias(i int, name string, ident identity) error {
	a := &m.g.Artifacts[i]
	if prev, seen := m.names[name]; seen && prev != ident {
		return fmt.Errorf("ID %q comes from both %s and %s; rename one of the datasets", name, prev, ident)
	}
	m.names[name] = ident
	if j, ok := m.byAlias[name]; ok {
		if j == i {
			return nil
		}
		return fmt.Errorf("%s has the same content as %s, but %q is already an alias of %s", name, a.ID, name, m.g.Artifacts[j].ID)
	}
	if j, ok := m.byID[name]; ok {
		return fmt.Errorf("%s has the same content (digest) as %s, but is already a separate artifact (digest %q); one ID cannot name two contents",
			name, a.ID, m.g.Artifacts[j].Digest)
	}
	a.Aliases = append(a.Aliases, name)
	m.byAlias[name] = i
	return nil
}

// attach adds ev to the edge from -> to with relation, creating the edge if
// needed. Evidence for the same run (type and ref) is updated in place.
func (m *merger) attach(from, to int, relation string, ev lineage.Evidence) {
	f, t := m.g.Artifacts[from].ID, m.g.Artifacts[to].ID
	m.examined++
	k := edgeKey{f, t, relation}
	idx, ok := m.edges[k]
	if !ok {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: f, To: t, Relation: relation})
		idx = len(m.g.Edges) - 1
		m.edges[k] = idx
	}
	e := &m.g.Edges[idx]
	for i, x := range e.Evidence {
		if x.Type == ev.Type && x.Ref == ev.Ref {
			e.Evidence[i] = ev
			return
		}
	}
	e.Evidence = append(e.Evidence, ev)
}

// checkCycle reports a cycle that involves edges from the imported runs,
// naming the runs and datasets and the likely cause.
func (m *merger) checkCycle(imported map[string]bool) {
	cycle := findCycle(m.g)
	if cycle == nil {
		return
	}
	var path, runs []string
	seenRun := map[string]bool{}
	for k, ei := range cycle {
		e := m.g.Edges[ei]
		if k == 0 {
			path = append(path, e.From)
		}
		path = append(path, fmt.Sprintf("-[%s]-> %s", e.Relation, e.To))
		for _, ev := range e.Evidence {
			if imported[ev.Ref] && !seenRun[ev.Ref] {
				seenRun[ev.Ref] = true
				runs = append(runs, fmt.Sprintf("%s (%s -> %s)", ev.Ref, e.From, e.To))
			}
		}
	}
	if len(runs) == 0 {
		return // a cycle that predates this import; validation reports it
	}
	m.issue(lineage.CodeCycle, "error", "openlineage",
		"cycle: %s; runs: %s. Without a version facet a dataset is named by namespace/name only, so a table rewritten over time is a single artifact here, and a run that writes a table an earlier run read closes a loop. Emit DatasetVersionDatasetFacet (facet key \"version\") on these datasets so that each version gets its own ID, or import such runs into separate graphs",
		strings.Join(path, " "), strings.Join(runs, ", "))
}

// findCycle returns the edge indices of one cycle, or nil. Deterministic:
// nodes and edges are visited in sorted order.
func findCycle(g *lineage.Graph) []int {
	out := map[string][]int{}
	nodes := map[string]bool{}
	for i, e := range g.Edges {
		out[e.From] = append(out[e.From], i)
		nodes[e.From], nodes[e.To] = true, true
	}
	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, es := range out {
		sort.Slice(es, func(a, b int) bool { return g.Edges[es[a]].To < g.Edges[es[b]].To })
	}

	const (
		white = iota
		grey
		black
	)
	state := map[string]int{}
	var stack []int
	var visit func(n string) []int
	visit = func(n string) []int {
		state[n] = grey
		for _, ei := range out[n] {
			to := g.Edges[ei].To
			switch state[to] {
			case grey:
				path := append(append([]int(nil), stack...), ei)
				for k := range path {
					if g.Edges[path[k]].From == to {
						return path[k:]
					}
				}
			case white:
				stack = append(stack, ei)
				if c := visit(to); c != nil {
					return c
				}
				stack = stack[:len(stack)-1]
			}
		}
		state[n] = black
		return nil
	}
	for _, id := range ids {
		if state[id] == white {
			if c := visit(id); c != nil {
				return c
			}
		}
	}
	return nil
}

// runOutcome is the outcome of a run that ended with terminal, FAIL or
// ABORT.
func runOutcome(terminal string) lineage.Outcome {
	if terminal == Abort {
		return lineage.OutcomeAborted
	}
	return lineage.OutcomeFailed
}

// runEndCode is the issue code for a run that ended with terminal, FAIL or
// ABORT.
func runEndCode(terminal string) lineage.IssueCode {
	if terminal == Abort {
		return lineage.CodeOLRunAborted
	}
	return lineage.CodeOLRunFailed
}

// checkFacet compares the digests of a dataset's facet with have, the
// digest of the artifact its ID already names. The same algorithm with
// another value is an error: the same ID names different content. No
// digest in have's algorithm: the two cannot be compared, so the facet is
// neither checked nor joined, with a digest_algorithm_unmatched warning
// (review of #78, round 3, P4c; docs/identity.md, one digest per
// artifact).
func (m *merger) checkFacet(id, have string, facet []string, where string) error {
	if have == "" || len(facet) == 0 {
		return nil
	}
	alg, _, _ := strings.Cut(have, ":")
	for _, dg := range facet {
		if a, _, _ := strings.Cut(dg, ":"); a == alg {
			if dg != have {
				return fmt.Errorf("artifact already has digest %s, facet says %s: the same ID names different content", have, dg)
			}
			return nil
		}
	}
	m.issue(lineage.CodeDigestAlgorithmUnmatched, "warning", where, "%s: the artifact has digest %s, the facet only %s; digests in different algorithms cannot be compared, so the facet is not checked and nothing is joined",
		id, have, strings.Join(facet, ", "))
	return nil
}
