package openlineage

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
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
	// inKeys, outKeys: the version each dataset of inputs, outputs names
	// (versionKey), "" for none.
	inKeys, outKeys []string
	// mentions: for each dataset of inputs and outputs that names a
	// version, the events that named it, for the warning about a run
	// that names two versions of one dataset.
	mentions map[mentionKey][]string
	// ids: the artifact each dataset of inputs and outputs resolved to,
	// set by add.
	inIDs, outIDs []string
}

// mentionKey is one dataset of a run, on one side, by its index.
type mentionKey struct {
	side  string
	index int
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
//   - a dataset names a place: its normalized uri when it is a file or
//     object, else namespace/name (a namespace/name that differs from the
//     uri stays a name of it). With an originTrace_digest facet, the
//     dataset is that content (ID "<alg>:<first 12 hex>"), a version of the
//     place: labelled with its datasetVersion when it has a version facet
//     (DatasetVersionDatasetFacet), else without a label. With a version
//     facet and no digest, it is that version, ID place@datasetVersion,
//     until a record gives its content. Without either, it is the place
//     itself, which never takes a digest. Versions of one place are grouped
//     by series, never linked by an edge;
//   - one ID for two things (a place and a version) and a version with two
//     contents are errors, in any order (lineage.Reassemble);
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
	// JoinByURI warns about a dataset named like a warehouse table but not
	// as the OpenLineage naming conventions name it (lineage.WarehouseTable):
	// an in-toto dependency naming the table cannot be the same artifact.
	// A dataset is the same artifact as an in-toto descriptor when they
	// name the same place, on or off.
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
	m := &merger{g: g, edges: map[edgeKey]int{}, fragments: map[string]int{}, joinByURI: opt.JoinByURI}
	for i, e := range g.Edges {
		k := edgeKey{From: e.From, To: e.To, Relation: e.Relation}
		if _, seen := m.edges[k]; !seen {
			m.edges[k] = i // the first, as a scan of the edges finds
		}
	}
	fresh := len(g.Artifacts)
	m.series = lineage.SeriesByID(g.Artifacts)
	m.examined = len(g.Artifacts) + len(g.Edges)
	m.warnOldPostgresNames()

	runs := m.group(events, &st)
	imported := map[string]bool{}
	for _, r := range runs {
		if m.add(r, &st) {
			imported[r.id] = true
		}
	}
	if lineage.HasErrors(m.issues) {
		return g, m.issues, st, m.examined
	}
	// Every run has added what it names; join what is one thing.
	rename, edges, issues := lineage.ReassembleIndexed(g, fresh)
	m.issues = append(m.issues, issues...)
	m.examined += len(g.Artifacts) + len(g.Edges)
	if lineage.HasErrors(issues) {
		return g, m.issues, st, m.examined
	}
	m.edges = edges
	m.series = lineage.SeriesByID(g.Artifacts)
	for i := range m.pending {
		p := &m.pending[i]
		p.from, p.to = cmp.Or(rename[p.from], p.from), cmp.Or(rename[p.to], p.to)
	}
	edgeAt := func(k edgeKey) (int, bool) { i, ok := m.edges[k]; return i, ok }
	attachNotComplete(g, m.pending, edgeAt, func(p pendingEdge) { m.attach(p.from, p.to, p.relation, p.ev) },
		func(kept *lineage.Evidence, p pendingEdge) { m.keepDatasets(kept, p.from, p.to, p.ev) },
		func(p pendingEdge, from, to string) {
			m.issue(lineage.CodeCycle, "warning", p.where, "edge %s -> %s (outcome %s) not recorded: it would close a cycle with lineage already in the graph. %s", from, to, p.ev.Outcome, versionHint)
		})
	lineage.NormalizeDatasets(g)
	// An uncertain edge (by_name or outcome only) on a cycle yields, from
	// this import or an earlier one, of either importer (review of #78, F4
	// and the final review). YieldUncertain searches for cycles only when
	// the graph has such an edge.
	lineage.YieldUncertain(g, func(e lineage.Edge) {
		m.issue(lineage.CodeCycle, "warning", "openlineage", "%s. %s", lineage.YieldMessage(e), versionHint)
	})
	// m.edges is stale from here on; nothing below attaches edges.
	m.warnTwoVersions(existing, runs, imported, rename)
	if len(imported) > 0 {
		m.checkCycle(imported)
	}
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
	return g, m.issues, st, m.examined
}

// merger adds what runs say to a graph. Each dataset becomes an artifact
// of its own (a fragment) with the ID its keys give it;
// lineage.Reassemble then joins the fragments with what the graph has, so
// that no join depends on which record came first.
type merger struct {
	g       *lineage.Graph
	issues  []lineage.Issue
	pending []pendingEdge // edges of runs that did not complete
	// joinByURI: see Options.JoinByURI.
	joinByURI bool

	// edges finds an edge by its ends and relation (#34).
	edges map[edgeKey]int // edge -> index in g.Edges
	// fragments: the fragments this import added, by ID, so that a dataset
	// named again adds nothing new.
	fragments map[string]int
	// examined counts the edges and artifacts this import looked at, for
	// the tests.
	examined int
	// warnedTable: series already warned about as not joinable tables.
	warnedTable map[string]bool
	// series: each artifact's series, as the graph was before this import
	// joined anything, then, after the join, as it is (lineage.NamedAs).
	series map[string][]string
}

// edgeKey identifies an edge (lineage.EdgeKey).
type edgeKey = lineage.EdgeKey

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
			r = &run{id: ev.Run.RunID, where: ev.Source + " run " + ev.Run.RunID, job: *ev.Job, types: map[string]bool{}, mentions: map[mentionKey][]string{}}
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
		r.inputs, r.inKeys = r.union(r.inputs, r.inKeys, ev.Inputs, lineage.SideInput, ev)
		r.outputs, r.outKeys = r.union(r.outputs, r.outKeys, ev.Outputs, lineage.SideOutput, ev)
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
		series := a.ID
		if v, ok := a.Version(); ok {
			series = v.Series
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

// union adds the datasets of b, which event ev names on side, to a, whose
// versions are keys (versionKey). A dataset names one artifact by its
// namespace, name and the version it names, if any: by digest
// (originTrace_digest) or by datasetVersion (the version facet), both
// read from the same event. A dataset already in a with the same version
// gets the facets only b carries. A dataset that names no version adds
// its facets to the first of a that has its namespace and name; the first
// that names a version takes the place of one that names none, so a
// dataset seen first without and later with a version keeps the version.
// Two versions of one dataset are two datasets: the run's edges go to
// both, as two imports of its events give, and the import warns
// (#126). A digest in one event and a datasetVersion in another are two
// versions too: nothing says they are one.
func (r *run) union(a []Dataset, keys []string, b []Dataset, side string, ev Event) ([]Dataset, []string) {
	for _, d := range b {
		k := versionKey(d)
		at := -1
		for i := range a {
			if a[i].Namespace != d.Namespace || a[i].Name != d.Name {
				continue
			}
			if keys[i] == k || k == "" {
				at = i
				break
			}
			if keys[i] == "" && !r.namesVersion(a, keys, d) {
				at, keys[i] = i, k
				break
			}
		}
		if at < 0 {
			a, keys = append(a, d), append(keys, k)
			at = len(a) - 1
		} else {
			merged := map[string]json.RawMessage{}
			for k, v := range a[at].Facets {
				merged[k] = v
			}
			for k, v := range d.Facets {
				if _, has := merged[k]; !has {
					merged[k] = v
				}
			}
			a[at].Facets = merged
		}
		if k != "" {
			mk := mentionKey{side, at}
			r.mentions[mk] = append(r.mentions[mk], ev.EventType+" at "+ev.EventTime)
		}
	}
	return a, keys
}

// namesVersion reports whether a dataset of a with d's namespace and name
// names a version.
func (r *run) namesVersion(a []Dataset, keys []string, d Dataset) bool {
	for i := range a {
		if a[i].Namespace == d.Namespace && a[i].Name == d.Name && keys[i] != "" {
			return true
		}
	}
	return false
}

// versionKey is the version d names: its accepted digests and its
// datasetVersion, or "" when it names none. A facet that does not parse
// gives a key of its own, so that resolve reports it.
func versionKey(d Dataset) string {
	var parts []string
	if ds, ok, err := d.Digest(); err != nil {
		parts = append(parts, "digest facet "+string(d.Facets[DigestFacet]))
	} else if ok {
		dg, err := lineage.AcceptedDigests(ds)
		if err != nil {
			parts = append(parts, "digest facet "+string(d.Facets[DigestFacet]))
		}
		parts = append(parts, dg...)
	}
	if v, ok, err := d.Version(); err != nil {
		parts = append(parts, "version facet "+string(d.Facets[VersionFacet]))
	} else if ok && v != "" {
		parts = append(parts, "version "+v)
	}
	return strings.Join(parts, "\x00")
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
		if len(r.inputs) == 0 || len(r.outputs) == 0 {
			m.issue(code, "warning", r.where, "skipped: %s; no edges", why)
			return false
		}
		m.issue(lineage.CodeOLRunNotComplete, "warning", r.where, "%s: its edges are recorded with outcome %s, and impact counts them needs_review at most", why, outcome)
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
	resolve := func(ds []Dataset, side string) ([]string, bool) {
		var out []string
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
	r.inIDs, r.outIDs = ins, outs
	if outcome == "" {
		st.Complete++
	}
	relation := r.job.Namespace + "/" + r.job.Name
	edges := false
	for i, in := range ins {
		for j, out := range outs {
			// The datasets the run names each end as: kept where an end is a
			// version of more than one dataset (lineage.NormalizeDatasets).
			ev := lineage.Evidence{Type: lineage.Execution, Ref: r.id, Verification: lineage.Unsigned, ClaimedAt: claimedAt, Outcome: outcome,
				FromDatasets: []string{place(r.inputs[i])}, ToDatasets: []string{place(r.outputs[j])}}
			if in == out {
				m.issue(lineage.CodeSelfEdge, "warning", r.where, "%s is both input and output; self-edge ignored", in)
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
	from, to string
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
func attachNotComplete(g *lineage.Graph, pending []pendingEdge, edgeAt func(edgeKey) (int, bool), attach func(pendingEdge), keep func(kept *lineage.Evidence, p pendingEdge), warn func(p pendingEdge, from, to string)) {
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
		i, ok := edgeAt(edgeKey{From: from, To: to, Relation: p.relation})
		if !ok {
			return false
		}
		for j, ev := range g.Edges[i].Evidence {
			if ev.Type == p.ev.Type && ev.Ref == p.ev.Ref && ev.Outcome == "" {
				// Kept as is, but for the datasets this import names it as.
				kept := &g.Edges[i].Evidence[j]
				keep(kept, p)
				return true
			}
		}
		return false
	}
	for _, p := range pending {
		from, to := p.from, p.to
		if from == to {
			continue // one artifact, joined after the run named both
		}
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

// resolve adds the artifact d names and returns its ID: content, when d has
// a digest facet, a version of d's series, when it has a version facet, or
// else the dataset itself (a place: it never takes a digest).
func (m *merger) resolve(d Dataset, where string) (string, error) {
	version, versioned, err := d.Version()
	if err != nil {
		return "", err
	}
	if versioned && version == "" {
		m.issue(lineage.CodeOLEmptyDatasetVersion, "warning", where, "%s: %s facet has an empty datasetVersion; treated as unversioned", d.ID(), VersionFacet)
		versioned = false
	}
	// The dataset's place: its normalized uri when it is a file or object
	// (the same node as an in-toto descriptor at that uri), else
	// namespace/name. A namespace/name that differs stays a name of it.
	series := d.ID()
	uri, uerr := d.uri()
	if errors.Is(uerr, lineage.ErrURIUserInfo) {
		m.issue(lineage.CodeURICredentialDropped, "warning", where, "dataset at %s: its location has user information (possibly a credential); no uri recorded",
			lineage.RedactURI(d.rawLocation()))
	}
	var names []lineage.Name
	if uri != "" && uri != series {
		names = []lineage.Name{{Name: series, Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}}
		series = uri
	}
	ds, hasFacet, err := d.Digest()
	if err != nil {
		return "", err
	}
	var digests []string
	if hasFacet {
		if digests, err = lineage.AcceptedDigests(ds); err != nil {
			return "", fmt.Errorf("%s facet: %w", DigestFacet, err)
		}
		if len(digests) == 0 {
			m.issue(lineage.CodeDigestFacetUnusable, "warning", where, "%s: %s facet has no accepted algorithm; matched by name", d.ID(), DigestFacet)
		}
	}
	// OpenLineage has no notion of a model: "dataset" is assumed, and a kind
	// declared by import intoto replaces it.
	a := lineage.Artifact{Kind: lineage.KindDataset, KindAssumed: true, Names: names}
	switch {
	case versioned || len(digests) > 0:
		basis := lineage.BasisName
		if len(digests) > 0 {
			basis = lineage.BasisDigest
		}
		v := ""
		if versioned {
			v = version
		}
		a.Series = []lineage.Membership{{Series: series, Version: v, Basis: basis, Source: lineage.SourceOpenLineage}}
		a.ID = a.Series[0].Ref()
		if versioned && names != nil {
			a.Names[0].Name += "@" + v
		}
		if len(digests) > 0 {
			a.ID = lineage.DigestID(digests[0])
			for _, dg := range digests {
				a.AddDigest(dg)
			}
		}
	default:
		a.ID, a.URI = series, uri
		m.checkTable(series, where)
	}
	m.addFragment(a)
	return a.ID, nil
}

// addFragment adds a to the graph, unless this import added the same
// artifact already.
func (m *merger) addFragment(a lineage.Artifact) {
	m.examined++
	if i, ok := m.fragments[a.ID]; ok && reflect.DeepEqual(m.g.Artifacts[i], a) {
		return
	}
	m.fragments[a.ID] = len(m.g.Artifacts)
	m.g.Artifacts = append(m.g.Artifacts, a)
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

// attach adds ev to the edge from -> to with relation, creating the edge if
// needed. Evidence for the same run (type and ref) is updated in place.
func (m *merger) attach(from, to, relation string, ev lineage.Evidence) {
	m.examined++
	k := edgeKey{From: from, To: to, Relation: relation}
	idx, ok := m.edges[k]
	if !ok {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: from, To: to, Relation: relation})
		idx = len(m.g.Edges) - 1
		m.edges[k] = idx
	}
	e := &m.g.Edges[idx]
	for i, x := range e.Evidence {
		if x.Type == ev.Type && x.Ref == ev.Ref {
			m.keepDatasets(&ev, from, to, x)
			e.Evidence[i] = ev
			return
		}
	}
	e.Evidence = append(e.Evidence, ev)
}

// keepDatasets adds to ev the datasets that old, a copy of the same record
// on the edge from -> to, names its ends as, so that replacing a record
// never drops a dataset it named (lineage.NamedAs, lineage.UnionDatasets).
func (m *merger) keepDatasets(ev *lineage.Evidence, from, to string, old lineage.Evidence) {
	ev.FromDatasets = lineage.UnionDatasets(lineage.NamedAs(old.FromDatasets, m.series[from]), lineage.NamedAs(ev.FromDatasets, m.series[from]))
	ev.ToDatasets = lineage.UnionDatasets(lineage.NamedAs(old.ToDatasets, m.series[to]), lineage.NamedAs(ev.ToDatasets, m.series[to]))
}

// place is the dataset's place, the series its versions belong to: its
// normalized uri when it is a file or object, else namespace/name (as
// resolve gives it).
func place(d Dataset) string {
	if uri, err := d.uri(); err == nil && uri != "" {
		return uri
	}
	return d.ID()
}

// checkCycle reports a cycle that involves edges from the imported runs,
// naming the runs and datasets and the likely cause.
func (m *merger) checkCycle(imported map[string]bool) {
	cycle := lineage.FindCycle(m.g)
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

// warnTwoVersions warns about each run that names two or more versions of
// one dataset on one side in the graph as it now is
// (lineage.RunTwoVersions), when the run is one of this import or the
// conflict is new: this import's events alone, with what an earlier import
// recorded for the run, or an artifact this import joined to a dataset can
// make it. Each version this import read is given with the events that
// named it, the others as recorded by an earlier import.
func (m *merger) warnTwoVersions(existing *lineage.Graph, runs []*run, imported map[string]bool, rename map[string]string) {
	conflicts := lineage.RunTwoVersions(m.g)
	if len(conflicts) == 0 {
		return
	}
	old := map[string]bool{}
	for _, c := range lineage.RunTwoVersions(existing) {
		old[fmt.Sprint(c)] = true
	}
	byID := map[string]*run{}
	for _, r := range runs {
		if imported[r.id] {
			byID[r.id] = r
		}
	}
	for _, c := range conflicts {
		r := byID[c.Run]
		if r == nil && old[fmt.Sprint(c)] {
			continue
		}
		where := "openlineage run " + c.Run
		// version ID -> the events of this import that named it as
		// c.Dataset; a version they named as another dataset only, or not
		// at all, is recorded by an earlier import.
		read := map[string][]string{}
		if r != nil {
			where = r.where
			ids, ds, side := r.outIDs, r.outputs, lineage.SideOutput
			if c.Side == lineage.SideInput {
				ids, ds, side = r.inIDs, r.inputs, lineage.SideInput
			}
			for i, id := range ids {
				if place(ds[i]) != c.Dataset {
					continue
				}
				id = cmp.Or(rename[id], id)
				for _, e := range r.mentions[mentionKey{side, i}] {
					if !slices.Contains(read[id], e) {
						read[id] = append(read[id], e)
					}
				}
			}
		}
		var parts []string
		for _, v := range c.Versions {
			how := "recorded by an earlier import"
			// A version whose dataset is not recorded comes from a record
			// of an earlier import, whatever this one named.
			if evs := read[v]; len(evs) > 0 && !slices.Contains(c.NotRecorded, v) {
				slices.Sort(evs)
				how = strings.Join(evs, ", ")
			}
			if slices.Contains(c.NotRecorded, v) {
				how += "; dataset not recorded"
			}
			parts = append(parts, fmt.Sprintf("%s (%s)", v, how))
		}
		why := "A run writes one version of an output, so a record is wrong or the run wrote several"
		if c.Side == lineage.SideInput {
			why = "A run reads one version of an input, so a record is wrong or the run read several"
		}
		m.issue(lineage.CodeOLRunTwoVersions, "warning", where,
			"run names %d versions of %s as %s: %s. %s; which, the records do not say. Each version keeps its edges, and coverage counts the run (runs_with_two_versions)",
			len(c.Versions), c.Dataset, c.Side, strings.Join(parts, "; "), why)
	}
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
