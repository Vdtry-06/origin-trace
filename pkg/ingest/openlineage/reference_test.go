package openlineage

// The importer as it was at 38120b6, before issue #34: copied from graph.go
// with merger renamed refMerger. It is the reference the new code must match
// exactly (the same graph, byte for byte, and the same issues). The only
// addition is m.examined: each lookup counts the edges and artifacts it looks
// at, as the new code does, so a test can show that the old lookups grow
// with the square of the input.

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// refToGraphWith is ToGraph with Options.
func refToGraphWith(events []Event, existing *lineage.Graph, opt Options) (*lineage.Graph, []lineage.Issue, Stats, int) {
	var st Stats
	g, err := existing.Clone()
	if err != nil {
		return nil, []lineage.Issue{{Severity: "error", Where: "graph", Message: err.Error()}}, st, 0
	}
	m := &refMerger{g: g, byID: map[string]int{}, byDigest: map[string]int{}, byAlias: map[string]int{}, names: map[string]identity{},
		joinByURI: opt.JoinByURI}
	for i, a := range g.Artifacts {
		m.byID[a.ID] = i
		if d := a.Digest(); d != "" {
			m.byDigest[d] = i
		}
	}
	for i, a := range g.Artifacts {
		for _, ref := range a.Aliases() {
			m.byAlias[ref] = i
		}
	}

	runs := m.group(events, &st)
	imported := map[string]bool{}
	for _, r := range runs {
		if m.add(r, &st) {
			imported[r.id] = true
		}
	}
	// The reference finds edges by scanning them.
	edgeAt := func(k edgeKey) (int, bool) {
		for i, e := range g.Edges {
			if e.From == k.from && e.To == k.to && e.Relation == k.relation {
				return i, true
			}
		}
		return 0, false
	}
	attachNotComplete(g, m.pending, edgeAt, func(p pendingEdge) { m.attach(p.from, p.to, p.relation, p.ev) },
		func(p pendingEdge, from, to string) {
			m.issue("warning", p.where, "edge %s -> %s (outcome %s) not recorded: it would close a cycle with lineage already in the graph. %s", from, to, p.ev.Outcome, versionHint)
		})
	lineage.YieldUncertain(g, func(e lineage.Edge) {
		m.issue("warning", "openlineage", "%s. %s", lineage.YieldMessage(e), versionHint)
	})
	if len(imported) > 0 {
		m.checkCycle(imported)
	}
	m.issues = append(m.issues, lineage.MixedTableIssues(existing, g)...)
	m.issues = append(m.issues, lineage.DigestAlgorithmIssues(existing, g)...)
	return g, m.issues, st, m.examined
}

type refMerger struct {
	g        *lineage.Graph
	byID     map[string]int
	byDigest map[string]int
	byAlias  map[string]int      // alias -> artifact index (versions with the same content)
	names    map[string]identity // artifact ID or alias -> the dataset that produced it in this import
	issues   []lineage.Issue
	pending  []pendingEdge
	examined int // edges and artifacts looked at by lookups
	// joinByURI: see Options.JoinByURI.
	joinByURI bool
}

func (m *refMerger) issue(sev, where, f string, a ...any) {
	m.issues = append(m.issues, lineage.Issue{Severity: sev, Where: where, Message: fmt.Sprintf(f, a...)})
}

// group collects run events by runId in order of first appearance.
func (m *refMerger) group(events []Event, st *Stats) []*run {
	byID := map[string]*run{}
	var order []*run
	warnedSchema := map[string]bool{}
	warnedUser := map[string]bool{}
	for _, ev := range events {
		ev = m.withoutUserInfo(ev, warnedUser)
		if v := specVersion.FindStringSubmatch(ev.SchemaURL); v != nil && v[1] != "1" && v[1] != "2" && !warnedSchema[v[1]] {
			warnedSchema[v[1]] = true
			m.issue("warning", ev.Source, "schemaURL %q is spec major version %s; only 1 and 2 are known", ev.SchemaURL, v[1])
		}
		switch ev.Kind() {
		case "dataset":
			st.Static++
			m.issue("warning", ev.Source, "skipped: DatasetEvent (static lineage, no run)")
			continue
		case "job":
			st.Static++
			m.issue("warning", ev.Source, "skipped: JobEvent %s/%s (static lineage, no run)", ev.Job.Namespace, ev.Job.Name)
			continue
		}
		r := byID[ev.Run.RunID]
		if r == nil {
			r = &run{id: ev.Run.RunID, where: ev.Source + " run " + ev.Run.RunID, job: *ev.Job, types: map[string]bool{}}
			byID[r.id] = r
			order = append(order, r)
		} else if r.job.Namespace != ev.Job.Namespace || r.job.Name != ev.Job.Name {
			m.issue("warning", r.where, "events name different jobs (%s/%s and %s/%s); using the first",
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
func (m *refMerger) withoutUserInfo(ev Event, warned map[string]bool) Event {
	clean := func(ns string) string {
		c, changed := StripUserInfo(ns)
		if changed && !warned[c] {
			warned[c] = true
			m.issue("warning", ev.Source, "namespace %s: user information (possibly a credential) removed before building IDs", c)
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

// add maps one run; it reports whether the run produced edges.
func (m *refMerger) add(r *run, st *Stats) bool {
	var terminal []string
	for _, t := range []string{Complete, Fail, Abort} {
		if r.types[t] {
			terminal = append(terminal, t)
		}
	}
	var outcome lineage.Outcome
	var why string
	switch {
	case r.streaming:
		st.Skipped++
		outcome, why = lineage.OutcomeStreaming, fmt.Sprintf("job %s/%s is STREAMING or SERVICE; its terminal events are not reliable", r.job.Namespace, r.job.Name)
	case len(terminal) > 1:
		st.Skipped++
		outcome, why = lineage.OutcomeConflictingEnd, fmt.Sprintf("conflicting terminal events %v", terminal)
	case len(terminal) == 0:
		st.Skipped++
		outcome, why = lineage.OutcomeNoEnd, "no COMPLETE, FAIL or ABORT event; import all events of a run together"
	case terminal[0] != Complete:
		st.Failed++
		outcome, why = lineage.OutcomeFailed, "run ended "+terminal[0]
		if terminal[0] == Abort {
			outcome = lineage.OutcomeAborted
		}
	}
	if outcome != "" {
		if len(r.conflicts) > 0 {
			why += "; a dataset has two versions in this run: " + strings.Join(r.conflicts, "; ")
		}
		if len(r.inputs) == 0 || len(r.outputs) == 0 || len(r.conflicts) > 0 {
			m.issue("warning", r.where, "skipped: %s; no edges", why)
			return false
		}
		m.issue("warning", r.where, "%s: its edges are recorded with outcome %s, and impact counts them needs_review at most", why, outcome)
	}
	if len(r.conflicts) > 0 {
		m.issue("error", r.where, "a dataset has two versions in one run: %s", strings.Join(r.conflicts, "; "))
		return false
	}
	if len(r.inputs) == 0 || len(r.outputs) == 0 {
		st.Complete++
		m.issue("warning", r.where, "run has %d inputs and %d outputs; no edges", len(r.inputs), len(r.outputs))
		return false
	}

	claimedAt := r.completeTime
	if outcome != "" {
		claimedAt = ""
	} else if _, err := time.Parse(time.RFC3339, claimedAt); err != nil {
		m.issue("warning", r.where, "COMPLETE eventTime %q is not RFC 3339; claimed_at not recorded", claimedAt)
		claimedAt = ""
	}
	resolve := func(ds []Dataset, side string) ([]int, bool) {
		var out []int
		for i, d := range ds {
			idx, err := m.resolve(d, r.where)
			if err != nil {
				m.issue("error", r.where, "%s[%d] %s: %v", side, i, d.ID(), err)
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
				m.issue("warning", r.where, "%s is both input and output; self-edge ignored", m.g.Artifacts[in].ID)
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

// resolve returns the artifact for d, creating it if needed.
func (m *refMerger) resolve(d Dataset, where string) (int, error) {
	version, versioned, err := d.Version()
	if err != nil {
		return 0, err
	}
	if versioned && version == "" {
		m.issue("warning", where, "%s: %s facet has an empty datasetVersion; treated as unversioned", d.ID(), VersionFacet)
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
			m.issue("warning", where, "%s: %s facet has no accepted algorithm; matched by name", d.ID(), DigestFacet)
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
			lineage.ApplyKind(a, lineage.KindDataset, false)
			want := lineage.Membership{Series: wantSeries, Version: wantVersion, Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}
			switch {
			case !versioned || hasVersion(*a, wantSeries, wantVersion):
			case len(a.Series) == 0:
				a.AddVersion(want)
				m.noteVersion(i, wantSeries, wantVersion, where)
			case a.InSeries(wantSeries):
				if err := m.alias(i, want, ident); err != nil {
					return 0, err
				}
			default:
				v, _ := a.Version()
				m.issue("warning", where, "%s %s matches %s by digest, which is already version %q of %q; kept",
					d.ID(), ident, a.ID, v.Version, v.Series)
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
		if err := m.checkFacet(id, m.g.Artifacts[i].Digest(), digests, where); err != nil {
			return 0, fmt.Errorf("%s has the content of %s: %w", id, m.g.Artifacts[i].ID, err)
		}
		return i, nil
	}
	uri := ""
	if !versioned { // a version is not compared with a location
		var err error
		if uri, err = d.uri(); errors.Is(err, lineage.ErrURIUserInfo) {
			m.issue("warning", where, "dataset at %s: its location has user information (possibly a credential); no uri recorded, not joined by URI",
				lineage.RedactURI(d.rawLocation()))
		}
	}
	if i, ok := m.joinedByURI(id, uri, len(digests) > 0, where); ok {
		return i, nil
	}
	if i, ok := m.byID[id]; ok {
		if m.g.Artifacts[i].URI == "" {
			m.g.Artifacts[i].URI = uri
		}
		a := m.g.Artifacts[i]
		if versioned && !hasVersion(a, wantSeries, wantVersion) || !versioned && len(a.Series) > 0 {
			v, _ := a.Version()
			return 0, fmt.Errorf("ID %q is already in the graph with series %q and version %q; this dataset is %s, which would get the same ID",
				id, v.Series, v.Version, ident)
		}
		if len(digests) > 0 {
			if err := m.checkFacet(id, a.Digest(), digests, where); err != nil {
				return 0, fmt.Errorf("%w; add a %s facet (DatasetVersionDatasetFacet) so each version gets its own ID", err, VersionFacet)
			}
			if a.Digest() == "" {
				m.issue("warning", where, "%s: artifact has no digest; %s from the facet is not recorded", id, digests[0])
			}
		}
		return i, nil
	}
	a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, KindAssumed: true, URI: uri}
	if versioned {
		basis := lineage.BasisName
		if len(digests) > 0 {
			basis = lineage.BasisDigest
		}
		a.Series = []lineage.Membership{{Series: wantSeries, Version: wantVersion, Basis: basis, Source: lineage.SourceOpenLineage}}
	}
	if len(digests) > 0 {
		a.SetDigest(digests[0])
		m.byDigest[digests[0]] = len(m.g.Artifacts)
	}
	m.g.Artifacts = append(m.g.Artifacts, a)
	i := len(m.g.Artifacts) - 1
	m.byID[id] = i
	if versioned {
		m.noteVersion(i, wantSeries, wantVersion, where)
	}
	return i, nil
}

// noteVersion is merger.noteVersion, with a linear search.
func (m *refMerger) noteVersion(i int, series, version, where string) {
	a := m.g.Artifacts[i]
	for j, b := range m.g.Artifacts {
		if j != i && hasVersion(b, series, version) {
			m.issue("warning", where, "%s and %s are both version %q of %q: one was joined by digest, the other by name, and lineage through one does not reach the other",
				b.ID, a.ID, version, series)
			return
		}
	}
}

// joinedByURI returns the artifact this dataset is joined to by URI: one
// it was joined to before, or, when joining is on, the dataset has no
// digest facet and no artifact has its ID yet, the one artifact with no
// version and the same URI. The join is recorded on that artifact.
func (m *refMerger) joinedByURI(id, uri string, hasDigest bool, where string) (int, bool) {
	if uri == "" {
		return 0, false
	}
	for i, a := range m.g.Artifacts {
		m.examined++
		for _, j := range a.NameJoins() {
			if j.Source == "openlineage" && j.Dataset == id {
				return i, true
			}
		}
	}
	if !m.joinByURI || hasDigest {
		return 0, false
	}
	if _, exists := m.byID[id]; exists {
		return 0, false
	}
	var cands []int
	for i, a := range m.g.Artifacts {
		m.examined++
		if a.URI == uri && len(a.Series) == 0 {
			cands = append(cands, i)
		}
	}
	if len(cands) != 1 {
		if len(cands) > 1 {
			var ids []string
			for _, i := range cands {
				ids = append(ids, m.g.Artifacts[i].ID)
			}
			m.issue("warning", where, "%s: uri %s matches %d artifacts (%s); not joined by name", id, uri, len(cands), strings.Join(ids, ", "))
		}
		return 0, false
	}
	i := cands[0]
	a := &m.g.Artifacts[i]
	a.AddName(lineage.Name{Name: id, Basis: lineage.BasisURI, Source: lineage.SourceOpenLineage, URI: uri})
	lineage.ApplyKind(a, lineage.KindDataset, false)
	m.issue("warning", where, "%s joined to %s by uri %s only (a name, not a digest)", id, a.ID, uri)
	return i, true
}

// alias records name as another version of artifact i with the same
// content. Idempotent; a name already used by another artifact or alias is
// an error.
func (m *refMerger) alias(i int, v lineage.Membership, ident identity) error {
	a := &m.g.Artifacts[i]
	name := v.Ref()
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
			name, a.ID, m.g.Artifacts[j].Digest())
	}
	a.AddVersion(v)
	m.byAlias[name] = i
	return nil
}

// attach adds ev to the edge from -> to with relation, creating the edge if
// needed. Evidence for the same run (type and ref) is updated in place.
func (m *refMerger) attach(from, to int, relation string, ev lineage.Evidence) {
	f, t := m.g.Artifacts[from].ID, m.g.Artifacts[to].ID
	idx := -1
	for i, e := range m.g.Edges {
		m.examined++
		if e.From == f && e.To == t && e.Relation == relation {
			idx = i
			break
		}
	}
	if idx == -1 {
		m.g.Edges = append(m.g.Edges, lineage.Edge{From: f, To: t, Relation: relation})
		idx = len(m.g.Edges) - 1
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
func (m *refMerger) checkCycle(imported map[string]bool) {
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
	m.issue("error", "openlineage",
		"cycle: %s; runs: %s. Without a version facet a dataset is named by namespace/name only, so a table rewritten over time is a single artifact here, and a run that writes a table an earlier run read closes a loop. Emit DatasetVersionDatasetFacet (facet key \"version\") on these datasets so that each version gets its own ID, or import such runs into separate graphs",
		strings.Join(path, " "), strings.Join(runs, ", "))
}

// checkFacet is merger.checkFacet.
func (m *refMerger) checkFacet(id, have string, facet []string, where string) error {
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
	m.issue("warning", where, "%s: the artifact has digest %s, the facet only %s; digests in different algorithms cannot be compared, so the facet is not checked and nothing is joined",
		id, have, strings.Join(facet, ", "))
	return nil
}
