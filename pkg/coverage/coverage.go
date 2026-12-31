// Package coverage measures how much of a lineage graph is backed by
// evidence. A "cleared" result means "no influence along any path the graph
// records"; coverage shows how far that can be trusted, by listing what the
// graph does not back: declared-only edges, edges without a valid signature,
// artifacts without a digest, datasets without a version, models with no
// recorded inputs, models whose inputs carry no signed provenance,
// artifacts joined to a dataset by URI (a name) rather than by digest, and
// provenance conflicts: inputs another source records that a signed record
// for the same output does not mention, and Postgres tables recorded under
// more than one namespace.
package coverage

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Metric is one coverage gap: N of Total items, listed.
type Metric struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	N           int      `json:"n"`
	Total       int      `json:"total"`
	Items       []string `json:"items"`
	// edges holds, for a metric whose items are edges, the number of each
	// item (Graph.RecordedEdge). Not in the JSON: an index is not stable
	// across imports (#43).
	edges []int
}

// ItemEdge returns the number of item i (lineage.Graph.RecordedEdge: its
// index in Edges, then LeftOutEdges), for metrics
// whose items are edges. Items are edge keys, text for people; two edges
// with the same from, relation and to share one.
func (m Metric) ItemEdge(i int) (int, bool) {
	if m.edges == nil || i < 0 || i >= len(m.edges) {
		return 0, false
	}
	return m.edges[i], true
}

// KindCount counts artifacts of a kind coverage does not evaluate.
type KindCount struct {
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// Schema names the layout of Report as JSON. A release may add fields to
// it under the same name; a change that is not compatible gets a new name.
const Schema = "origin-trace/coverage/v1"

// Report is the coverage of one graph.
type Report struct {
	// Schema names the JSON layout: Schema. Empty in the audit report,
	// which holds the coverage report under its own schema.
	Schema    string `json:"schema,omitempty"`
	Artifacts int    `json:"artifacts"`
	Edges     int    `json:"edges"`
	Models    int    `json:"models"`
	Datasets  int    `json:"datasets"`
	// OtherKinds lists artifact kinds other than "model" and "dataset",
	// which the model and dataset metrics do not cover.
	OtherKinds []KindCount `json:"other_kinds,omitempty"`
	// Verification says where "valid" comes from: stored statuses, stored
	// statuses downgraded by a trust root, or re-verified ones.
	Verification string   `json:"verification"`
	Metrics      []Metric `json:"metrics"`
	// ProvenanceConflicts details the provenance_conflicts metric, and
	// ProvenanceUnchecked the provenance_unchecked_name_joins metric. Both
	// always present in JSON, empty when there is none.
	ProvenanceConflicts []ProvenanceConflict `json:"provenance_conflicts"`
	ProvenanceUnchecked []ProvenanceConflict `json:"provenance_unchecked_name_joins"`
	// RunsWithTwoVersions details the runs_with_two_versions metric: each
	// run, side and dataset with its versions. Absent when there is none.
	RunsWithTwoVersions []lineage.RunVersions `json:"runs_with_two_versions,omitempty"`
	// LeftOutEdges lists the edges left out of edges for a cycle, which
	// Edges and the declared_only_edges and
	// edges_without_valid_signed_evidence metrics do not count. Absent when
	// there is none.
	LeftOutEdges []string `json:"left_out_edges,omitempty"`
	// SelfEdges is how many of LeftOutEdges are there because their two
	// ends are one artifact (lineage.SelfEdge), for text reports.
	SelfEdges int `json:"-"`
}

// ProvenanceConflict is an input of an artifact that some source records and
// a signed record for the same artifact does not mention.
//
// A signed record R is an in-toto attestation (identified by source_digest)
// with valid execution evidence on an edge into the output O; the inputs R
// mentions are the sources of the edges into O that carry any evidence from
// R. Every other edge X -> O is looked at, edge by edge, with its evidence
// (influence measurements aside, which record no input):
//
//   - it is a conflict when at least one of that evidence comes from a
//     source that identifies O by its digest, the same scope as R;
//   - otherwise (every source knows O by name only, or cannot be told) it is
//     listed as unchecked (provenance_unchecked_name_joins), not as a
//     conflict: whether the records describe the same content is not known.
//
// The graph does not record which importer wrote evidence; see
// InferredSource for how it is inferred.
//
// Not mentioned is not denied: a build attestation may list only some of
// its inputs, and another system may record an input the build did not use.
// origin-trace does not decide which is right; no status, edge or exit code
// changes.
type ProvenanceConflict struct {
	Edge           string           `json:"edge"`
	Input          string           `json:"input"`
	Output         string           `json:"output"`
	SupportedBy    []EvidenceSource `json:"supported_by"`
	NotMentionedBy []SignedRecord   `json:"not_mentioned_by"`
	edge           int              // its number (Graph.RecordedEdge); not in the JSON (#43)
}

// EvidenceSource is one piece of evidence that records an input.
type EvidenceSource struct {
	Type         lineage.EvidenceType `json:"type"`
	Verification lineage.Verification `json:"verification,omitempty"`
	Ref          string               `json:"ref,omitempty"`
	Source       string               `json:"source,omitempty"`
	// Inferred is the kind of source the evidence is inferred to come from
	// (see InferredSource), and ByDigest whether that source identifies the
	// output by its digest.
	Inferred string `json:"inferred_source"`
	ByDigest bool   `json:"identifies_output_by_digest"`
}

// Kinds of evidence source, as InferredSource gives them.
const (
	SourceInToto      = "in-toto"
	SourceOpenLineage = "openlineage"
	SourceDeclared    = "declaration"
	SourceUnknown     = "unknown"
)

// InferredSource tells which kind of source evidence on an edge into out
// comes from, and whether that source identifies out by its digest. Evidence
// does not record its importer, so this is inferred from the fields each
// importer writes; a hand-written graph can imitate any of them:
//
//   - execution or integrity evidence with a source_digest: an in-toto
//     attestation (every one imported since v0.7.0), which names out by
//     digest;
//   - execution evidence, unsigned, with neither source nor source_digest:
//     an OpenLineage run, which names out by digest unless out has a
//     name join from openlineage, or one carried over from format v0,
//     which only ever wrote openlineage (then by name only);
//   - declared evidence: a statement, which names out by digest when out has
//     a digest and no name_joins;
//   - anything else (including in-toto evidence from before v0.7.0, without
//     source_digest): unknown, by name at best.
func InferredSource(ev lineage.Evidence, out lineage.Artifact) (kind string, byDigest bool) {
	olByName := false
	for _, j := range out.NameJoins() {
		if j.Source == SourceOpenLineage || j.Source == lineage.SourceGraphV0 {
			olByName = true
		}
	}
	switch {
	case ev.SourceDigest != "" && (ev.Type == lineage.Execution || ev.Type == lineage.Integrity):
		return SourceInToto, true
	case ev.Type == lineage.Execution && ev.Verification == lineage.Unsigned && ev.Source == "" && ev.SourceDigest == "":
		return SourceOpenLineage, !olByName
	case ev.Type == lineage.Declared:
		return SourceDeclared, out.Digest() != "" && len(out.NameJoins()) == 0
	}
	return SourceUnknown, false
}

// SignedRecord is a signed attestation for an output.
type SignedRecord struct {
	Source       string `json:"source,omitempty"`
	SourceDigest string `json:"source_digest,omitempty"`
	Ref          string `json:"ref,omitempty"`
	Signer       string `json:"signer,omitempty"`
}

// Metric names, in report order.
const (
	DeclaredOnlyEdges        = "declared_only_edges"
	EdgesWithoutValid        = "edges_without_valid_signed_evidence"
	ArtifactsWithoutDigest   = "artifacts_without_digest"
	DatasetsWithoutVersion   = "datasets_without_version"
	ModelsWithoutInputs      = "models_without_inputs"
	ModelsWithoutSignedProv  = "models_without_signed_provenance"
	JoinedByName             = "artifacts_joined_by_name"
	ProvenanceConflicts      = "provenance_conflicts"
	ProvenanceUnchecked      = "provenance_unchecked_name_joins"
	NameJoinsWithoutVersion  = "name_joins_without_version"
	SameNameOtherNamespace   = "datasets_same_name_different_namespace"
	MixedVersionTables       = "tables_with_and_without_version"
	DigestAlgorithmUnmatched = "digest_algorithm_unmatched"
	FromGraphV0              = "artifacts_from_graph_v0"
	RunsWithTwoVersions      = "runs_with_two_versions"
	verificationStored       = "stored, not re-verified"
	verificationTrust        = "stored, downgraded by the trust root"
	verificationReverified   = "re-verified from source records"
	descDeclaredOnly         = "edges with only declared evidence, or none"
	descWithoutValid         = "edges with no evidence whose verification is valid"
	descWithoutDigest        = "artifacts with no digest"
	descDatasetsNoVersion    = "datasets with neither a digest nor a recorded version"
	descModelsNoInputs       = "models with no incoming edge: their inputs are not recorded"
	descModelsNoSignedOrigin = "models with inputs, none backed by signed provenance (execution evidence that is valid)"
	descJoinedByName         = "artifacts a record names by URI alone (a name, not a digest)"
	descConflicts            = "edges into an artifact with signed provenance that the signed record does not mention (not mentioned is not denied)"
	descUnchecked            = "edges like provenance_conflicts, but recorded only by sources that know the artifact by name (or by an unknown source): not compared"
	descNameJoinsNoVersion   = "warehouse tables an in-toto dependency names without a version (no digest, no originTrace_datasetVersion): which version was used is not known"
	descMixedVersionTables   = "datasets (tables, file locations) in the graph both without a version and with versions: what derives from the dataset without a version may have used any version, so impact marks it needs_review at least when an event reaches the dataset or a version"
	descDigestAlgUnmatched   = "artifacts known by a content digest (git object IDs left out) in another algorithm than the graph's main one: a record that names the same content by another algorithm gets another artifact, and lineage stops between them (reported only, never joined)"
	descRunsWithTwoVersions  = "OpenLineage runs that name two or more versions of one dataset as output, or as input: a run writes one version of an output and reads one version of an input, so a record is wrong or the run wrote or read several; which, the records do not say. Every version keeps its edges"
	descFromGraphV0          = "artifacts holding a name, version or join carried over from a graph in format v0 (source graph_v0): format v0's rules made it, and importing the source records again may give another graph"
	descSameNameOtherNS      = "Postgres datasets whose {database}.{schema}.{table} the graph also holds under another namespace (host or port): if both name one server, lineage recorded under the other is not followed (reported only, never merged)"
)

// Options control Compute.
type Options struct {
	// Trust, if set, downgrades valid evidence whose signer is now revoked,
	// or whose signer's scope does not cover it, as impact -trust does.
	Trust *trust.Root
	// Reverified marks that the graph's statuses come from reverify.Apply.
	Reverified bool
}

// Compute measures ix.Graph.
func Compute(ix *lineage.Index, opt Options) Report {
	g := ix.Graph
	r := Report{Schema: Schema, Artifacts: len(g.Artifacts), Edges: len(g.Edges), Verification: verificationStored}
	for _, e := range g.LeftOutEdges {
		r.LeftOutEdges = append(r.LeftOutEdges, e.Key())
		if lineage.SelfEdge(e) {
			r.SelfEdges++
		}
	}
	switch {
	case opt.Reverified:
		r.Verification = verificationReverified
	case opt.Trust != nil:
		r.Verification = verificationTrust
	}
	valid := func(ev lineage.Evidence) bool {
		ev = ev.Current()
		if ev.Verification != lineage.SignatureValid {
			return false // invalid_signature and everything else never count
		}
		if _, _, revoked := opt.Trust.Revocation(ev.Signer); revoked {
			return false
		}
		return opt.Trust.EvidenceScope(ev) == ""
	}

	declared := Metric{Name: DeclaredOnlyEdges, Description: descDeclaredOnly, Total: len(g.Edges), Items: []string{}, edges: []int{}}
	unsigned := Metric{Name: EdgesWithoutValid, Description: descWithoutValid, Total: len(g.Edges), Items: []string{}, edges: []int{}}
	for j, e := range g.Edges {
		if e.DeclaredOnly() {
			declared.Items = append(declared.Items, e.Key())
			declared.edges = append(declared.edges, j)
		}
		ok := false
		for _, ev := range e.Evidence {
			if valid(ev) {
				ok = true
				break
			}
		}
		if !ok {
			unsigned.Items = append(unsigned.Items, e.Key())
			unsigned.edges = append(unsigned.edges, j)
		}
	}

	noDigest := Metric{Name: ArtifactsWithoutDigest, Description: descWithoutDigest, Total: len(g.Artifacts), Items: []string{}}
	noVersion := Metric{Name: DatasetsWithoutVersion, Description: descDatasetsNoVersion, Items: []string{}}
	noInputs := Metric{Name: ModelsWithoutInputs, Description: descModelsNoInputs, Items: ix.ModelsWithoutInputs()}
	if noInputs.Items == nil {
		noInputs.Items = []string{}
	}
	noProv := Metric{Name: ModelsWithoutSignedProv, Description: descModelsNoSignedOrigin, Items: []string{}}
	byName := Metric{Name: JoinedByName, Description: descJoinedByName, Total: len(g.Artifacts), Items: []string{}}
	tableNoVersion := Metric{Name: NameJoinsWithoutVersion, Description: descNameJoinsNoVersion, Total: len(g.Artifacts), Items: []string{}}
	other := map[string]int{}
	for _, a := range g.Artifacts {
		if len(a.NameJoins()) > 0 {
			byName.Items = append(byName.Items, a.ID)
		}
		// Only a dependency joined by table name gives a table artifact
		// its uri (import intoto): OpenLineage records none for a table.
		if a.Digest() == "" && len(a.Series) == 0 && lineage.IsWarehouseTable(a.URI) {
			tableNoVersion.Items = append(tableNoVersion.Items, a.ID)
		}
		if a.Digest() == "" {
			noDigest.Items = append(noDigest.Items, a.ID)
		}
		switch a.Kind {
		case lineage.KindDataset:
			r.Datasets++
			if a.Digest() == "" && !a.HasVersion() {
				noVersion.Items = append(noVersion.Items, a.ID)
			}
		case lineage.KindModel:
			r.Models++
			in, _ := recordedIn(ix, a.ID)
			if len(in) == 0 {
				continue // counted in models_without_inputs
			}
			signed := false
			for _, e := range in {
				for _, ev := range e.Evidence {
					if ev.Type == lineage.Execution && valid(ev) {
						signed = true
					}
				}
			}
			if !signed {
				noProv.Items = append(noProv.Items, a.ID)
			}
		default:
			other[a.Kind]++
		}
	}
	noVersion.Total, noInputs.Total, noProv.Total = r.Datasets, r.Models, r.Models

	kinds := make([]string, 0, len(other))
	for k := range other {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		r.OtherKinds = append(r.OtherKinds, KindCount{Kind: k, N: other[k]})
	}

	conflicts := Metric{Name: ProvenanceConflicts, Description: descConflicts, Items: []string{}, edges: []int{}}
	unchecked := Metric{Name: ProvenanceUnchecked, Description: descUnchecked, Items: []string{}, edges: []int{}}
	r.ProvenanceConflicts, r.ProvenanceUnchecked, conflicts.Total = provenanceConflicts(ix, valid)
	unchecked.Total = conflicts.Total
	for _, c := range r.ProvenanceConflicts {
		conflicts.Items = append(conflicts.Items, c.Edge)
		conflicts.edges = append(conflicts.edges, c.edge)
	}
	for _, c := range r.ProvenanceUnchecked {
		unchecked.Items = append(unchecked.Items, c.Edge)
		unchecked.edges = append(unchecked.edges, c.edge)
	}

	sameName := sameNameOtherNamespace(g)
	mixed := Metric{Name: MixedVersionTables, Description: descMixedVersionTables, Total: r.Datasets, Items: lineage.TablesWithAndWithoutVersion(g)}
	if mixed.Items == nil {
		mixed.Items = []string{}
	}
	digestAlg := Metric{Name: DigestAlgorithmUnmatched, Description: descDigestAlgUnmatched, Total: len(g.Artifacts) - len(noDigest.Items), Items: lineage.DigestAlgorithmUnmatched(g)}
	if digestAlg.Items == nil {
		digestAlg.Items = []string{}
	}

	fromV0 := Metric{Name: FromGraphV0, Description: descFromGraphV0, Total: len(g.Artifacts), Items: lineage.FromV0(g)}
	if fromV0.Items == nil {
		fromV0.Items = []string{}
	}

	twoVersions := Metric{Name: RunsWithTwoVersions, Description: descRunsWithTwoVersions, Items: []string{}}
	r.RunsWithTwoVersions = lineage.RunTwoVersions(g)
	for _, c := range r.RunsWithTwoVersions {
		if !slices.Contains(twoVersions.Items, c.Run) {
			twoVersions.Items = append(twoVersions.Items, c.Run)
		}
	}
	runs := map[string]bool{}
	for _, e := range g.RecordedEdges() {
		for _, ev := range e.Evidence {
			if lineage.OpenLineageRecord(ev) && ev.Ref != "" {
				runs[ev.Ref] = true
			}
		}
	}
	twoVersions.Total = len(runs)

	for _, m := range []*Metric{&declared, &unsigned, &noDigest, &noVersion, &noInputs, &noProv, &byName, &conflicts, &unchecked, &tableNoVersion, &sameName, &mixed, &digestAlg, &fromV0, &twoVersions} {
		m.N = len(m.Items)
		r.Metrics = append(r.Metrics, *m)
	}
	return r
}

// sameNameOtherNamespace lists, in graph order, the Postgres datasets whose
// name ({database}.{schema}.{table}) appears under more than one namespace
// in the graph: postgres://db1:5432 and postgres://db1:5433, or a host
// spelled two ways by a graph from an older release (#54). Several versions
// of one table share their series and namespace, so they never count on
// their own. Total is the number of Postgres datasets.
func sameNameOtherNamespace(g *lineage.Graph) Metric {
	m := Metric{Name: SameNameOtherNamespace, Description: descSameNameOtherNS, Items: []string{}}
	type entry struct {
		id    string
		names [][2]string // namespace, name
	}
	var all []entry
	namespaces := map[string]map[string]bool{} // name -> namespaces
	for _, a := range g.Artifacts {
		series := []string{a.ID}
		if len(a.Series) > 0 {
			series = series[:0]
			for _, m := range a.Series {
				if !slices.Contains(series, m.Series) {
					series = append(series, m.Series)
				}
			}
		}
		e := entry{id: a.ID}
		for _, s := range series {
			ns, name, ok := lineage.PostgresTableName(s)
			if !ok {
				continue
			}
			e.names = append(e.names, [2]string{ns, name})
			if namespaces[name] == nil {
				namespaces[name] = map[string]bool{}
			}
			namespaces[name][ns] = true
		}
		if len(e.names) > 0 {
			all = append(all, e)
		}
	}
	m.Total = len(all)
	for _, e := range all {
		for _, n := range e.names {
			if len(namespaces[n[1]]) > 1 {
				m.Items = append(m.Items, e.id)
				break
			}
		}
	}
	return m
}

// recordKey identifies the record evidence comes from: its source_digest, or
// for graphs written before source_digest existed, its ref.
func recordKey(ev lineage.Evidence) string {
	if ev.SourceDigest != "" {
		return ev.SourceDigest
	}
	return "ref:" + ev.Ref
}

// recordedIn returns the recorded edges into id, those left out for a cycle
// last, and their numbers (lineage.Graph.RecordedEdge).
func recordedIn(ix *lineage.Index, id string) ([]lineage.Edge, []int) {
	in, idx := ix.In(id), ix.InEdgeIndices(id) // same order
	for _, j := range ix.LeftOutInEdges(id) {
		e, _ := ix.Graph.RecordedEdge(j)
		in, idx = append(in, *e), append(slices.Clip(idx), j)
	}
	return in, idx
}

// provenanceConflicts lists the conflicts of ix and the unchecked edges (see
// ProvenanceConflict), and the number of edges into artifacts that have
// signed provenance.
func provenanceConflicts(ix *lineage.Index, valid func(lineage.Evidence) bool) (conflicts, unchecked []ProvenanceConflict, total int) {
	conflicts, unchecked = []ProvenanceConflict{}, []ProvenanceConflict{}
	for _, a := range ix.Graph.Artifacts {
		in, idx := recordedIn(ix, a.ID)
		var signed []SignedRecord
		var keys []string
		seen := map[string]bool{}
		for _, e := range in {
			for _, ev := range e.Evidence {
				if ev.Type != lineage.Execution || !valid(ev) {
					continue
				}
				k := recordKey(ev)
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
					signed = append(signed, SignedRecord{Source: ev.Source, SourceDigest: ev.SourceDigest, Ref: ev.Ref, Signer: ev.Current().Signer})
				}
			}
		}
		if len(signed) == 0 {
			continue
		}
		total += len(in)
		mentions := map[string]map[string]bool{} // record key -> inputs it mentions
		for _, e := range in {
			for _, ev := range e.Evidence {
				k := recordKey(ev)
				if seen[k] {
					if mentions[k] == nil {
						mentions[k] = map[string]bool{}
					}
					mentions[k][e.From] = true
				}
			}
		}
		for n, e := range in {
			var notBy []SignedRecord
			for i, k := range keys {
				if !mentions[k][e.From] {
					notBy = append(notBy, signed[i])
				}
			}
			if len(notBy) == 0 {
				continue
			}
			var support []EvidenceSource
			byDigest := false
			for _, ev := range e.Evidence {
				if ev.Type == lineage.Influence {
					continue // a measurement on an edge, not a record of the input
				}
				kind, dg := InferredSource(ev, a)
				byDigest = byDigest || dg
				support = append(support, EvidenceSource{Type: ev.Type, Verification: ev.Current().Verification, Ref: ev.Ref, Source: ev.Source,
					Inferred: kind, ByDigest: dg})
			}
			if len(support) == 0 {
				continue // no source records this input (declared_only_edges lists it)
			}
			c := ProvenanceConflict{Edge: e.Key(), Input: e.From, Output: a.ID, SupportedBy: support, NotMentionedBy: notBy, edge: idx[n]}
			if byDigest {
				conflicts = append(conflicts, c)
			} else {
				unchecked = append(unchecked, c)
			}
		}
	}
	return conflicts, unchecked, total
}

// Shown returns the metrics a text report prints: every metric, except
// provenance_conflicts, provenance_unchecked_name_joins,
// name_joins_without_version, datasets_same_name_different_namespace,
// tables_with_and_without_version, digest_algorithm_unmatched,
// artifacts_from_graph_v0 and runs_with_two_versions when they are empty
// (JSON always has them).
func (r Report) Shown() []Metric {
	var out []Metric
	for _, m := range r.Metrics {
		if (m.Name == ProvenanceConflicts || m.Name == ProvenanceUnchecked || m.Name == NameJoinsWithoutVersion || m.Name == SameNameOtherNamespace || m.Name == MixedVersionTables || m.Name == DigestAlgorithmUnmatched || m.Name == FromGraphV0 || m.Name == RunsWithTwoVersions) && m.N == 0 {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Line describes a conflict in one line, for text reports.
func (c ProvenanceConflict) Line() string {
	var by []string
	for _, s := range c.SupportedBy {
		x := string(s.Type)
		if s.Verification != "" {
			x += " " + string(s.Verification)
		}
		switch {
		case s.Source != "":
			x += " from " + s.Source
		case s.Ref != "":
			x += " ref " + s.Ref
		}
		kind := s.Inferred
		if kind == SourceDeclared {
			kind = "unsigned statement"
		}
		x += " (" + kind
		if !s.ByDigest {
			x += ", by name only"
		}
		by = append(by, x+")")
	}
	var not []string
	for _, r := range c.NotMentionedBy {
		x := r.Source
		if x == "" {
			x = r.Ref
		}
		if r.SourceDigest != "" {
			x += " (" + r.SourceDigest + ")"
		}
		if r.Signer != "" {
			x += " signed by " + r.Signer
		}
		not = append(not, x)
	}
	return fmt.Sprintf("%s: recorded by [%s]; not mentioned by the signed record%s %s", c.Edge,
		strings.Join(by, "; "), plural(len(not), "", "s"), strings.Join(not, "; "))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
