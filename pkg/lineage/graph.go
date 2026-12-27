package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/textenc"
)

// Version is the graph format version this package writes. It also reads
// VersionV0, and converts it in memory.
const Version = "origin-trace/v1"

// openEnum reports whether s has the form of an open enum value (a basis,
// a source), ^[a-z0-9_]+$: values a later release adds still have it.
func openEnum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// digestForm reports whether d has the conventional artifact digest form,
// <alg>:<lowercase hex> (^[A-Za-z0-9_-]+:[0-9a-f]+$), with in-toto DigestSet
// algorithm names (sha256, sha3_256, gitCommit, ...).
func digestForm(d string) bool {
	alg, hex, ok := strings.Cut(d, ":")
	if alg == "" || hex == "" || !ok {
		return false
	}
	for i := 0; i < len(alg); i++ {
		if c := alg[i]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	for i := 0; i < len(hex); i++ {
		if c := hex[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// Index is a validated, queryable view of a Graph.
type Index struct {
	Graph     *Graph
	artifacts map[string]Artifact
	out       map[string][]int // artifact ID -> indices into Graph.Edges
	in        map[string][]int
	// leftOut, leftIn: the edges left out for a cycle, by their ends, as
	// numbers of recorded edges (Graph.RecordedEdge); nil when there is none.
	leftOut, leftIn map[string][]int
	order           []string            // topological order
	series          map[string][]string // series -> IDs of its versions, in graph order
	versions        map[string][]string // series@version -> IDs of the artifacts that are it, in graph order
	names           map[string][]string // Name.Name -> IDs of the artifacts it names, in graph order
	digests         map[string][]string // "<alg>:<hex>" -> IDs of the artifacts with it
	digestIDs       map[string][]string // the ID a digest gives -> artifact IDs
	// joined: series -> IDs of the artifacts that had it as an earlier ID;
	// joinedVersions: the versions of those (joinTables). Mostly empty.
	joined, joinedVersions map[string][]string
	// twoVersions: RunTwoVersions of Graph, by run, side and dataset,
	// computed on first use (Index.TwoVersions).
	twoVersions *twoVersionsOnce
}

// Load reads a JSON lineage document from path.
func Load(path string) (*Graph, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, err = textenc.Bytes(path, b); err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes a JSON lineage document, rejecting unknown fields. A
// document in format origin-trace/v0, or without a version, is converted to
// the current format (Graph.ReadFrom says so).
//
// The document is decoded as the current format first, and probed for its
// version only when that fails or finds version v0 or none: the same result
// as probing first, without reading a current graph twice.
func Parse(b []byte) (*Graph, error) {
	var g Graph
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(&g)
	if err == nil && g.Version != VersionV0 && g.Version != "" {
		return &g, nil
	}
	var probe struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &probe) == nil && (probe.Version == VersionV0 || probe.Version == "") {
		return parseV0(b)
	}
	if err != nil {
		return nil, fmt.Errorf("parse lineage: %w", UnknownField(err))
	}
	return &g, nil
}

// Issue is a validation finding.
type Issue struct {
	Severity string `json:"severity"` // "error" or "warning"
	Where    string `json:"where"`
	Message  string `json:"message"`
	// Code says what the issue is about, without input data; set by the
	// importers (see IssueCode).
	Code IssueCode `json:"code,omitempty"`
}

func (i Issue) String() string { return fmt.Sprintf("%s: %s: %s", i.Severity, i.Where, i.Message) }

// Build validates g and returns an Index. Errors make the index unusable;
// warnings are returned alongside a usable index.
func Build(g *Graph) (*Index, []Issue) {
	var issues []Issue
	errf := func(where, f string, a ...any) {
		issues = append(issues, Issue{"error", where, fmt.Sprintf(f, a...), CodeGraphValidation})
	}
	warnf := func(where, f string, a ...any) {
		issues = append(issues, Issue{"warning", where, fmt.Sprintf(f, a...), CodeGraphValidation})
	}

	switch g.Version {
	case Version:
	case "":
		warnf("graph", "no version; read as %s", VersionV0)
	default:
		// Reading another format as this one could silently misread its
		// fields.
		errf("graph", "format %q is not read by this origin-trace, which reads %s and %s; use a release that reads it", g.Version, Version, VersionV0)
	}

	// The maps keyed by artifact are sized for every artifact: grown one
	// split at a time, they rehash each entry several times.
	n := len(g.Artifacts)
	ix := &Index{Graph: g, twoVersions: &twoVersionsOnce{}, artifacts: make(map[string]Artifact, n), out: make(map[string][]int, n), in: make(map[string][]int, n),
		series: map[string][]string{}, versions: map[string][]string{}, names: map[string][]string{}, digests: make(map[string][]string, n), digestIDs: map[string][]string{}}
	for _, a := range g.Artifacts {
		if a.ID == "" {
			errf("artifacts", "artifact with empty id")
			continue
		}
		if _, dup := ix.artifacts[a.ID]; dup {
			errf("artifact "+a.ID, "duplicate id")
		}
		for _, alg := range sortedKeys(a.Digests) {
			if d := joinDigest(alg, a.Digests[alg]); !digestForm(d) {
				warnf("artifact "+a.ID, "digest %q is not <alg>:<lowercase hex>", d)
			}
		}
		ix.artifacts[a.ID] = a
	}
	for _, a := range g.Artifacts {
		where := "artifact " + a.ID
		for _, m := range a.Series {
			switch {
			case m.Series == "":
				errf(where, "membership without a series: %+v", m)
				continue
			case !openEnum(m.Basis) || m.Source == "":
				errf(where, "membership of %q needs a basis (lowercase letters, digits, _) and a source: %+v", m.Series, m)
			}
			if s, ok := ix.artifacts[m.Series]; ok && len(s.Series) > 0 {
				errf(where, "series %q is itself the ID of a version (of series %q)", m.Series, s.Series[0].Series)
			}
			if !slices.Contains(ix.series[m.Series], a.ID) {
				ix.series[m.Series] = append(ix.series[m.Series], a.ID)
			}
			if m.Version == "" {
				continue
			}
			// Two artifacts can both be one version (a graph from format v0,
			// where one was joined by digest and the other by name): the
			// version names both.
			if !slices.Contains(ix.versions[m.Ref()], a.ID) {
				ix.versions[m.Ref()] = append(ix.versions[m.Ref()], a.ID)
			}
		}
		for _, n := range a.Names {
			switch {
			case n.Name == "" || !openEnum(n.Basis) || n.Source == "":
				errf(where, "name needs a name, a basis (lowercase letters, digits, _) and a source: %+v", n)
				continue
			case n.Basis == BasisURI && n.URI == "":
				errf(where, "name %q joined by uri needs the uri", n.Name)
			case n.Basis == BasisURI && n.URI != a.URI && !a.InSeries(n.URI):
				errf(where, "name join of %q is by uri %q, but that is neither the artifact's uri (%q) nor a series it is in", n.Name, n.URI, a.URI)
			}
			if !slices.Contains(ix.names[n.Name], a.ID) {
				ix.names[n.Name] = append(ix.names[n.Name], a.ID)
			}
		}
		// The record's name for the artifact names it too: a graph from
		// format v0 kept a descriptor's name only there.
		if a.Name != "" && !slices.Contains(ix.names[a.Name], a.ID) {
			ix.names[a.Name] = append(ix.names[a.Name], a.ID)
		}
		for _, alg := range sortedKeys(a.Digests) {
			d := joinDigest(alg, a.Digests[alg])
			ix.digests[d] = append(ix.digests[d], a.ID)
			// The ID that the digest gives names the artifact too, when a
			// record gave it a digest of a preferred algorithm since.
			if id := DigestID(d); id != d {
				ix.digestIDs[id] = append(ix.digestIDs[id], a.ID)
			}
		}
	}
	ix.joinTables()
	for id, as := range ix.series {
		if _, ok := ix.versions[id]; ok {
			errf("artifact "+as[0], "series %q is also a version", id)
		}
	}

	checkEdge := func(e Edge, leftOut bool) bool {
		where := "edge " + e.Key()
		okFrom, okTo := ix.has(e.From), ix.has(e.To)
		if !okFrom {
			errf(where, "unknown artifact %q", e.From)
		}
		if !okTo {
			errf(where, "unknown artifact %q", e.To)
		}
		if SelfEdge(e) && !leftOut {
			errf(where, "self-derivation")
		}
		if e.Relation == "" {
			errf(where, "empty relation")
		}
		if len(e.Evidence) == 0 {
			warnf(where, "no evidence; impact analysis can only mark descendants via this edge as needs_review")
		}
		for _, ev := range e.Evidence {
			if !ev.Type.Valid() {
				errf(where, "%s", unknownValue("evidence type", ev.Type))
				continue
			}
			if ev.Type == Influence {
				if ev.Score == nil {
					errf(where, "influence evidence without score")
				} else if *ev.Score < 0 || *ev.Score > 1 {
					errf(where, "influence score %v outside [0,1]", *ev.Score)
				}
			} else if ev.Score != nil {
				warnf(where, "score set on %s evidence is ignored", ev.Type)
			}
			if ev.StdErr != nil {
				if *ev.StdErr < 0 || *ev.StdErr > 1 {
					errf(where, "stderr %v outside [0,1]", *ev.StdErr)
				} else if ev.Type != Influence {
					warnf(where, "stderr set on %s evidence is ignored", ev.Type)
				}
			}
			if ev.Verification != "" && !ev.Verification.Known() {
				errf(where, "%s", unknownValue("verification", ev.Verification))
			}
			if ev.ClaimedAt != "" {
				if _, err := time.Parse(time.RFC3339, ev.ClaimedAt); err != nil {
					errf(where, "claimed_at %q is not RFC 3339", ev.ClaimedAt)
				}
			}
			if msg := checkSigstore(ev); msg != "" {
				errf(where, "%s", msg)
			}
			if c := ev.Recheck; c != nil {
				if !c.Verification.Known() {
					errf(where, "recheck: %s", unknownValue("verification", c.Verification))
				}
				if msg := checkSigstore(ev.Current()); msg != "" {
					errf(where, "recheck: %s", msg)
				}
				if slices.Contains(c.Signers, "") {
					errf(where, "recheck: an empty name in signers")
				}
			}
			if ev.Builder != "" && ev.Type != Execution {
				warnf(where, "builder set on %s evidence is ignored", ev.Type)
			}
			if ev.ByName && ev.Type != Execution && ev.Type != Integrity {
				errf(where, "by_name set on %s evidence; only execution and integrity evidence have it", ev.Type)
			}
			if ev.ByName && ev.FromDigest != "" {
				errf(where, "by_name set on evidence that commits to from_digest %s", ev.FromDigest)
			}
			for _, end := range []struct {
				field, id string
				names     []string
			}{{"from_datasets", e.From, ev.FromDatasets}, {"to_datasets", e.To, ev.ToDatasets}} {
				if len(end.names) == 0 {
					continue
				}
				if ev.Type != Execution {
					errf(where, "%s set on %s evidence; only execution evidence has it", end.field, ev.Type)
					continue
				}
				if !OpenLineageRecord(ev) {
					errf(where, "%s set on evidence that is not an OpenLineage record (one with a source or source_digest, or not unsigned); only OpenLineage records have it", end.field)
					continue
				}
				if !slices.IsSorted(end.names) || len(slices.Compact(slices.Clone(end.names))) != len(end.names) {
					errf(where, "%s %q is not sorted, or names a dataset twice", end.field, end.names)
				}
				// A dataset that is not one of the end's would hide which
				// dataset the run named the end as.
				for _, n := range end.names {
					if a, ok := ix.artifacts[end.id]; ok && !a.InSeries(n) {
						errf(where, "%s names %q, which %s is not a version of", end.field, n, end.id)
					}
				}
			}
			switch {
			case ev.Outcome == "":
			case !ev.Outcome.Known():
				errf(where, "%s", unknownValue("outcome", ev.Outcome))
			case ev.Type != Execution:
				errf(where, "outcome set on %s evidence; only execution evidence has one", ev.Type)
			}
			if ev.SourceDigest != "" {
				if alg, _, _ := strings.Cut(ev.SourceDigest, ":"); alg != "sha256" || !digestForm(ev.SourceDigest) {
					errf(where, "source_digest %q is not sha256:<lowercase hex>", ev.SourceDigest)
				}
				if ev.Source == "" {
					warnf(where, "source_digest without source cannot be re-verified")
				}
			}
			if ev.Type == Integrity && okFrom && okTo {
				if msg := ix.integrityMismatch(e, ev); msg != "" {
					errf(where, "%s", msg)
				}
			}
		}
		return okFrom && okTo
	}
	for i, e := range g.Edges {
		if checkEdge(e, false) {
			ix.out[e.From] = append(ix.out[e.From], i)
			ix.in[e.To] = append(ix.in[e.To], i)
		}
	}
	if len(g.LeftOutEdges) > 0 {
		ix.leftOut, ix.leftIn = map[string][]int{}, map[string][]int{}
		keys := make(map[EdgeKey]bool, g.NumRecorded())
		for _, e := range g.Edges {
			keys[EdgeKey{e.From, e.To, e.Relation}] = true
		}
		comp := components(slices.Concat(g.Edges, g.LeftOutEdges))
		for i, e := range g.LeftOutEdges {
			where := "left out edge " + e.Key()
			if checkEdge(e, true) {
				ix.leftOut[e.From] = append(ix.leftOut[e.From], len(g.Edges)+i)
				ix.leftIn[e.To] = append(ix.leftIn[e.To], len(g.Edges)+i)
			}
			k := EdgeKey{e.From, e.To, e.Relation}
			if keys[k] {
				errf(where, "the edge is recorded twice")
			}
			keys[k] = true
			if !SelfEdge(e) && !Uncertain(e) {
				errf(where, "only an edge whose every record names the input without a digest (by_name) or is of a run that did not complete (outcome), or whose two ends are one artifact, can be left out")
			}
			if comp[e.From] != comp[e.To] {
				errf(where, "the edge is not on a cycle of the recorded edges, so it belongs in edges")
			}
		}
	}

	policyIDs := map[string]bool{}
	for i, p := range g.Policies {
		where := "policy " + p.ID
		if p.ID == "" {
			where = fmt.Sprintf("policies[%d]", i)
			errf(where, "empty id")
		} else if policyIDs[p.ID] {
			errf(where, "duplicate id")
		}
		policyIDs[p.ID] = true
		if len(ix.Resolve(p.Source)) == 0 {
			errf(where, "unknown source artifact or dataset series %q", p.Source)
		}
		switch p.Trigger {
		case TriggerUse:
		case TriggerInfluence:
			if p.Threshold <= 0 || p.Threshold > 1 {
				errf(where, "influence trigger needs threshold in (0,1]")
			}
		default:
			errf(where, "%s", unknownValue("trigger", p.Trigger))
		}
		for _, t := range p.AcceptEvidence {
			if !t.Valid() {
				errf(where, "%s", unknownValue("evidence type", t))
			}
		}
		if p.Trigger == TriggerInfluence && len(p.AcceptEvidence) > 0 && !p.Accepts(Influence) {
			errf(where, "influence trigger must accept influence evidence")
		}
		if len(p.InfluenceMethods) > 0 && p.Trigger != TriggerInfluence {
			errf(where, "influence_methods is only valid with the influence trigger")
		}
		for _, m := range p.InfluenceMethods {
			if m == "" {
				errf(where, "influence_methods contains an empty method")
			}
		}
		if p.ClearMargin < 0 || p.ClearMargin > 1 {
			errf(where, "clear_margin %v outside [0,1]", p.ClearMargin)
		} else if p.ClearMargin > 0 && p.Trigger != TriggerInfluence {
			errf(where, "clear_margin is only valid with the influence trigger")
		}
		if p.Trigger == TriggerInfluence && p.ClearMargin == 0 {
			warnf(where, "no clear_margin: noisy measurements near the threshold can clear affected artifacts; see docs/benchmark.md")
		}
	}

	if cyc := ix.topo(); cyc != "" {
		errf("graph", "cycle through %q; lineage must be acyclic", cyc)
	}
	return ix, issues
}

// HasErrors reports whether any issue is an error.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == "error" {
			return true
		}
	}
	return false
}

func (ix *Index) has(id string) bool { _, ok := ix.artifacts[id]; return ok }

// Artifact returns the artifact with the given ID.
func (ix *Index) Artifact(id string) (Artifact, bool) { a, ok := ix.artifacts[id]; return a, ok }

// Out returns the edges leaving id.
func (ix *Index) Out(id string) []Edge { return ix.edges(ix.out[id]) }

// In returns the edges entering id.
func (ix *Index) In(id string) []Edge { return ix.edges(ix.in[id]) }

// Order returns artifact IDs in topological order (sources first).
func (ix *Index) Order() []string { return ix.order }

// Resolve returns every artifact an event or policy target names, by any
// of the ways it can name one, together: every artifact that is the
// version target (series@version); the artifact with ID target; every
// version whose series is target; every artifact with the full digest
// target ("<alg>:<hex>"), or one that gives the ID target; and every artifact a record named target, with
// the versions of each (a name of a place, such as an OpenLineage
// namespace/name, resolves as the place's ID does). Each artifact comes
// once, in that order. It is empty when target names nothing.
func (ix *Index) Resolve(target string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range ix.versions[target] {
		add(id)
	}
	if a, ok := ix.artifacts[target]; ok && !a.InSeries(target) {
		add(target)
	}
	for _, id := range ix.series[target] {
		add(id)
	}
	for _, id := range ix.digests[target] {
		add(id)
	}
	// Not another artifact with the very content of the one with ID target:
	// a hand-written graph can hold one content twice, and target is one of
	// the two.
	owner := ix.artifacts[target]
	for _, id := range ix.digestIDs[target] {
		if !shareKey(owner, ix.artifacts[id]) {
			add(id)
		}
	}
	for _, id := range ix.names[target] {
		add(id)
		for _, v := range ix.Versions(id) {
			add(v)
		}
	}
	return out
}

// joinTables finds the series that are an earlier ID of an artifact: a
// table that a record joined to something else since, so that its ID
// changed. Its versions still name it by the ID it had.
func (ix *Index) joinTables() {
	var maybe []string
	for series := range ix.series {
		if len(ix.names[series]) > 0 || len(ix.digestIDs[series]) > 0 {
			maybe = append(maybe, series)
		}
	}
	slices.Sort(maybe)
	for _, series := range maybe {
		now, isID := ix.artifacts[series]
		var tables []string
		for _, id := range ix.names[series] {
			if id != series && slices.ContainsFunc(ix.artifacts[id].Names, func(n Name) bool { return n.Source == SourceID && n.Name == series }) {
				tables = append(tables, id)
			}
		}
		for _, id := range ix.digestIDs[series] {
			if id != series && !slices.Contains(tables, id) && !(isID && shareKey(now, ix.artifacts[id])) {
				tables = append(tables, id)
			}
		}
		if len(tables) == 0 {
			continue
		}
		if ix.joined == nil {
			ix.joined, ix.joinedVersions = map[string][]string{}, map[string][]string{}
		}
		ix.joined[series] = tables
		for _, t := range tables {
			if _, ok := ix.joinedVersions[t]; !ok {
				ix.joinedVersions[t] = slices.Clone(ix.series[t])
			}
			for _, v := range ix.series[series] {
				if v != t && !slices.Contains(ix.joinedVersions[t], v) {
					ix.joinedVersions[t] = append(ix.joinedVersions[t], v)
				}
			}
		}
	}
}

// Versions returns the IDs of the versions of the artifact with ID id: those
// whose series is id, in graph order, then those whose series is an ID it
// had before a record joined it to another artifact.
func (ix *Index) Versions(id string) []string {
	if vs, ok := ix.joinedVersions[id]; ok {
		return vs
	}
	return ix.series[id]
}

// Tables returns the IDs of the artifacts that are the series of a, each
// once: the one whose ID the series is, or that had that ID before (see
// Versions). It is empty when the graph has only versions of the series.
func (ix *Index) Tables(a Artifact) []string {
	var out []string
	add := func(id string) {
		if id != a.ID && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	for _, m := range a.Series {
		if ix.has(m.Series) {
			add(m.Series)
		}
		for _, id := range ix.joined[m.Series] {
			add(id)
		}
	}
	return out
}

// VersionNames returns every name a version of series can be addressed by:
// for each version in graph order, its ID, then each series@version it is
// that is not its ID.
func (ix *Index) VersionNames(series string) []string {
	var out []string
	for _, id := range ix.series[series] {
		out = append(out, id)
		for _, m := range ix.artifacts[id].Series {
			if m.Series == series && m.Version != "" && m.Ref() != id {
				out = append(out, m.Ref())
			}
		}
	}
	return out
}

// AliasOf returns the artifact a version names, if target is a version
// (series@version) of exactly one artifact, with another ID: a version a
// producer declared with the same content as another (an alias).
func (ix *Index) AliasOf(target string) (string, bool) {
	ids := ix.versions[target]
	if len(ids) != 1 || ids[0] == target {
		return "", false
	}
	return ids[0], true
}

// PoliciesFor returns the policies attached to source.
func (ix *Index) PoliciesFor(source string) []Policy {
	var ps []Policy
	for _, p := range ix.Graph.Policies {
		if p.Source == source {
			ps = append(ps, p)
		}
	}
	return ps
}

// InEdgeIndices returns the indices into Graph.Edges of the edges into id,
// in graph order. The slice must not be modified.
func (ix *Index) InEdgeIndices(id string) []int { return ix.in[id] }

// OutEdgeIndices returns the indices into Graph.Edges of the edges out of
// id, in graph order. The slice must not be modified.
func (ix *Index) OutEdgeIndices(id string) []int { return ix.out[id] }

// InEdges yields each edge into id, in graph order, without copying the
// edges as In does: for hot loops over the whole graph. The edges must not
// be modified.
func (ix *Index) InEdges(id string) iter.Seq[*Edge] { return ix.edgeRefs(ix.in[id]) }

// OutEdges yields each edge out of id, in graph order, without copying.
// The edges must not be modified.
func (ix *Index) OutEdges(id string) iter.Seq[*Edge] { return ix.edgeRefs(ix.out[id]) }

// LeftOutInEdges and LeftOutOutEdges return the edges into and out of id
// that are left out for a cycle, as numbers of recorded edges
// (Graph.RecordedEdge), in graph order. The slices must not be modified.
func (ix *Index) LeftOutInEdges(id string) []int { return ix.leftIn[id] }

// LeftOutOutEdges: see LeftOutInEdges.
func (ix *Index) LeftOutOutEdges(id string) []int { return ix.leftOut[id] }

func (ix *Index) edgeRefs(idx []int) iter.Seq[*Edge] {
	return func(yield func(*Edge) bool) {
		for _, j := range idx {
			if !yield(&ix.Graph.Edges[j]) {
				return
			}
		}
	}
}

func (ix *Index) edges(idx []int) []Edge {
	es := make([]Edge, len(idx))
	for i, j := range idx {
		es[i] = ix.Graph.Edges[j]
	}
	return es
}

// ValidEvidence reports whether ev still holds on edge e: integrity evidence
// must match the current artifact digests.
func (ix *Index) ValidEvidence(e Edge, ev Evidence) bool {
	if !ev.Type.Valid() {
		return false
	}
	if ev.Type == Integrity {
		return ix.integrityMismatch(e, ev) == ""
	}
	return true
}

func (ix *Index) integrityMismatch(e Edge, ev Evidence) string {
	if ev.FromDigest == "" && ev.ToDigest == "" {
		return "integrity evidence commits to no digest"
	}
	if ev.FromDigest != "" && !ix.artifacts[e.From].HasDigest(ev.FromDigest) {
		return fmt.Sprintf("from_digest does not match artifact %s", e.From)
	}
	if ev.ToDigest != "" && !ix.artifacts[e.To].HasDigest(ev.ToDigest) {
		return fmt.Sprintf("to_digest does not match artifact %s", e.To)
	}
	return ""
}

// topo computes a deterministic topological order (Kahn). It returns the ID
// of a node on a cycle, or "" if the graph is acyclic.
func (ix *Index) topo() string {
	// Kahn's algorithm over positions in the sorted IDs: sorting positions
	// orders as sorting the IDs does, and each edge is read by index, without
	// copying it (Index.Out copies edges).
	ids := make([]string, 0, len(ix.artifacts))
	for id := range ix.artifacts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	pos := make(map[string]int32, len(ids))
	indeg := make([]int32, len(ids))
	var queue []int32
	for i, id := range ids {
		pos[id] = int32(i)
		indeg[i] = int32(len(ix.in[id]))
		if indeg[i] == 0 {
			queue = append(queue, int32(i))
		}
	}
	ix.order = ix.order[:0]
	var next []int32
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		ix.order = append(ix.order, ids[i])
		next = next[:0]
		for _, k := range ix.out[ids[i]] {
			j := pos[ix.Graph.Edges[k].To]
			indeg[j]--
			if indeg[j] == 0 {
				next = append(next, j)
			}
		}
		slices.Sort(next)
		queue = append(queue, next...)
	}
	if len(ix.order) != len(ids) {
		for i, id := range ids {
			if indeg[i] > 0 {
				return id
			}
		}
	}
	return ""
}

// Artifact kinds that coverage and impact treat specially. Kind is free text;
// only these exact values are recognised.
const (
	KindModel   = "model"
	KindDataset = "dataset"
	// KindArtifact is the kind import intoto gives when none is declared.
	// It says nothing about what the artifact is, and any other kind
	// replaces it.
	KindArtifact = "artifact"
)

// DeclaredOnly reports whether the edge has no evidence, or only declared
// evidence: nothing beyond someone's statement backs it.
func (e Edge) DeclaredOnly() bool {
	for _, ev := range e.Evidence {
		if ev.Type != Declared {
			return false
		}
	}
	return true
}

// fromAnother reports whether recorded edge j is not a self-edge.
func (ix *Index) fromAnother(j int) bool {
	e, _ := ix.Graph.RecordedEdge(j)
	return !SelfEdge(*e)
}

// ModelsWithoutInputs returns the IDs of artifacts of kind "model" with no
// incoming recorded edge, in graph order. Their inputs are not recorded, so no
// revocation can be traced to them.
func (ix *Index) ModelsWithoutInputs() []string {
	var out []string
	for _, a := range ix.Graph.Artifacts {
		if a.Kind == KindModel && len(ix.in[a.ID]) == 0 && !slices.ContainsFunc(ix.leftIn[a.ID], ix.fromAnother) {
			out = append(out, a.ID)
		}
	}
	return out
}

// checkSigstore validates checks and signed_at, and the statuses only
// origin-trace-keyless writes, against each other.
func checkSigstore(ev Evidence) string {
	if ev.SignedAt != "" {
		if _, err := time.Parse(time.RFC3339, ev.SignedAt); err != nil {
			return fmt.Sprintf("signed_at %q is not RFC 3339", ev.SignedAt)
		}
	}
	if c := ev.Checks; c != nil {
		switch c.Signature {
		case CheckValid:
			switch c.Identity {
			case CheckTrusted, CheckRevoked, CheckUntrusted:
			default:
				return fmt.Sprintf("checks.identity %q (want trusted, revoked or untrusted); %s", c.Identity, NewerHint)
			}
		case CheckInvalid, CheckNoTimestamp:
			if c.Identity != "" {
				return fmt.Sprintf("checks.identity %q with checks.signature %q", c.Identity, c.Signature)
			}
		default:
			return fmt.Sprintf("checks.signature %q (want valid, invalid or unverifiable_no_timestamp); %s", c.Signature, NewerHint)
		}
	}
	switch ev.Verification {
	case IdentityMismatch, ValidAtSigningRevokedNow:
		if ev.Checks == nil {
			return fmt.Sprintf("verification %s without checks", ev.Verification)
		}
	}
	if ev.Verification == ValidAtSigningRevokedNow && ev.SignedAt == "" {
		return "verification valid_at_signing_revoked_now without signed_at"
	}
	return ""
}
