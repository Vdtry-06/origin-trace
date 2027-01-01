// Package stats counts what a graph holds, for a team to share with the
// maintainers during a pilot without sharing the graph. The output holds no
// ID, name, URI, namespace, kind, relation, signer, ref, path or message:
// every string is a field name or a value from a fixed list, and the rest
// are counts. That is not anonymization: counts still show how big a
// pipeline is and how it is built. The package makes no network access.
//
// The schema is docs/schemas/stats-v1.json.
package stats

import (
	"cmp"
	"encoding/json"
	"io"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Schema names this version of the output.
const Schema = "origin-trace/stats/v1"

// graphVersions are the graph versions named in the output.
var graphVersions = []string{lineage.VersionV0, lineage.Version}

// kinds are the artifact kinds named in the output; others are counted.
var kinds = []string{lineage.KindModel, lineage.KindDataset, lineage.KindArtifact}

// relations are the edge relations named in the output: those importers
// set. Others are free text (OpenLineage uses the job's namespace and name)
// and are only counted.
var relations = []string{intoto.Relation}

// evidenceTypes are the evidence types named in the output.
var evidenceTypes = []lineage.EvidenceType{lineage.Declared, lineage.Integrity, lineage.Execution, lineage.Influence}

// nameJoinSources are the name-join sources named in the output.
var nameJoinSources = []string{"openlineage"}

// metrics are the coverage metrics, in coverage's order.
var metrics = []string{coverage.DeclaredOnlyEdges, coverage.EdgesWithoutValid, coverage.ArtifactsWithoutDigest,
	coverage.DatasetsWithoutVersion, coverage.ModelsWithoutInputs, coverage.ModelsWithoutSignedProv,
	coverage.JoinedByName, coverage.ProvenanceConflicts, coverage.ProvenanceUnchecked,
	coverage.NameJoinsWithoutVersion, coverage.SameNameOtherNamespace, coverage.MixedVersionTables, coverage.DigestAlgorithmUnmatched, coverage.FromGraphV0}

// Stats is the output of origin-trace stats.
type Stats struct {
	Schema       string `json:"schema"`
	ToolVersion  string `json:"tool_version"`
	GraphVersion string `json:"graph_version"`
	// Verification says which statuses coverage counted: "stored" or
	// "trust_applied" (with -trust).
	Verification string    `json:"verification"`
	Artifacts    Artifacts `json:"artifacts"`
	Edges        Edges     `json:"edges"`
	Evidence     Evidence  `json:"evidence"`
	NameJoins    NameJoins `json:"name_joins"`
	// Coverage holds each coverage metric as n of total, without its items.
	Coverage map[string]Ratio `json:"coverage"`
	// Import sums the import reports given; null when none was, because the
	// graph alone does not say what an import left out.
	Import *Import `json:"import"`
}

// Artifacts counts artifacts.
type Artifacts struct {
	Total       int            `json:"total"`
	ByKind      map[string]int `json:"by_kind"`
	OtherKinds  Other          `json:"other_kinds"`
	WithDigest  int            `json:"with_digest"`
	WithVersion int            `json:"with_version"`
	WithURI     int            `json:"with_uri"`
	KindAssumed int            `json:"kind_assumed"`
}

// Other counts values not named in the output.
type Other struct {
	Count    int `json:"count"`
	Distinct int `json:"distinct"`
}

// Edges counts edges.
type Edges struct {
	Total          int            `json:"total"`
	ByRelation     map[string]int `json:"by_relation"`
	OtherRelations Other          `json:"other_relations"`
	// WithoutEvidence counts edges with no evidence at all.
	WithoutEvidence int `json:"without_evidence"`
	// LeftOut counts left_out_edges: the edges left out for a cycle, and those
	// with one artifact at both ends; the
	// other edge and evidence counts do not include them. Absent when 0.
	LeftOut int `json:"left_out,omitempty"`
}

// Evidence counts evidence.
type Evidence struct {
	Total          int            `json:"total"`
	ByType         map[string]int `json:"by_type"`
	ByVerification map[string]int `json:"by_verification"`
	// BindsDigest counts evidence that names a digest for either end.
	BindsDigest  int `json:"binds_digest"`
	WithSource   int `json:"with_source_record"`
	KeylessCheck int `json:"keyless_checked"`
	WithSignedAt int `json:"with_signed_at"`
}

// NameJoins counts records joined to an artifact by name only.
type NameJoins struct {
	Total    int            `json:"total"`
	BySource map[string]int `json:"by_source"`
	// ArtifactsWithNameJoins counts artifacts that have at least one.
	Artifacts int `json:"artifacts"`
}

// Ratio is n of total.
type Ratio struct {
	N     int `json:"n"`
	Total int `json:"total"`
}

// Import sums import reports.
type Import struct {
	Reports  int            `json:"reports"`
	ByFormat map[string]int `json:"by_format"`
	Outcomes map[string]int `json:"outcomes"`
	// ErrorKinds counts failed imports by why they failed.
	ErrorKinds  map[string]int `json:"error_kinds"`
	RecordsRead int            `json:"records_read"`
	Skipped     map[string]int `json:"skipped"`
	Warnings    map[string]int `json:"warnings"`
	Errors      map[string]int `json:"errors"`
}

// Compute counts ix.Graph. root, if set, downgrades valid evidence from
// revoked signers in the coverage figures, as coverage -trust does. reports
// may be nil: then Import is nil.
func Compute(ix *lineage.Index, root *trust.Root, reports []*importreport.Report, toolVersion string) Stats {
	g := ix.Graph
	s := Stats{Schema: Schema, ToolVersion: toolVersion, GraphVersion: named(cmp.Or(g.ReadFrom, g.Version), graphVersions), Verification: "stored"}
	if root != nil {
		s.Verification = "trust_applied"
	}

	s.Artifacts = Artifacts{Total: len(g.Artifacts), ByKind: zeros(kinds)}
	otherKinds := map[string]bool{}
	s.NameJoins.BySource = zeros(nameJoinSources)
	for _, a := range g.Artifacts {
		if in(a.Kind, kinds) {
			s.Artifacts.ByKind[a.Kind]++
		} else {
			s.Artifacts.OtherKinds.Count++
			otherKinds[a.Kind] = true
		}
		count(&s.Artifacts.WithDigest, a.Digest() != "")
		count(&s.Artifacts.WithVersion, a.HasVersion())
		count(&s.Artifacts.WithURI, a.URI != "")
		count(&s.Artifacts.KindAssumed, a.KindAssumed)
		joins := a.NameJoins()
		count(&s.NameJoins.Artifacts, len(joins) > 0)
		for _, j := range joins {
			s.NameJoins.Total++
			// A join read from format v0 counts as other: the record
			// behind it is not known.
			s.NameJoins.BySource[named(j.Source, nameJoinSources)]++
		}
	}
	s.Artifacts.OtherKinds.Distinct = len(otherKinds)

	s.Edges = Edges{Total: len(g.Edges), LeftOut: len(g.LeftOutEdges), ByRelation: zeros(relations)}
	otherRelations := map[string]bool{}
	types := make([]string, len(evidenceTypes))
	for i, t := range evidenceTypes {
		types[i] = string(t)
	}
	statuses := make([]string, 0, 8)
	for _, v := range importreport.Verifications() {
		statuses = append(statuses, string(v))
	}
	s.Evidence = Evidence{ByType: zeros(types), ByVerification: zeros(statuses)}
	for _, e := range g.Edges {
		if in(e.Relation, relations) {
			s.Edges.ByRelation[e.Relation]++
		} else {
			s.Edges.OtherRelations.Count++
			otherRelations[e.Relation] = true
		}
		count(&s.Edges.WithoutEvidence, len(e.Evidence) == 0)
		for _, ev := range e.Evidence {
			ev = ev.Current()
			s.Evidence.Total++
			s.Evidence.ByType[named(string(ev.Type), types)]++
			v := ev.Verification
			if v == "" {
				v = lineage.Unverified
			}
			s.Evidence.ByVerification[named(string(v), statuses)]++
			count(&s.Evidence.BindsDigest, ev.FromDigest != "" || ev.ToDigest != "")
			count(&s.Evidence.WithSource, ev.Source != "")
			count(&s.Evidence.KeylessCheck, ev.Checks != nil)
			count(&s.Evidence.WithSignedAt, ev.SignedAt != "")
		}
	}
	s.Edges.OtherRelations.Distinct = len(otherRelations)

	cov := coverage.Compute(ix, coverage.Options{Trust: root})
	s.Coverage = map[string]Ratio{}
	for _, name := range metrics {
		s.Coverage[name] = Ratio{}
	}
	for _, m := range cov.Metrics {
		if _, ok := s.Coverage[m.Name]; ok {
			s.Coverage[m.Name] = Ratio{N: m.N, Total: m.Total}
		}
	}

	if reports != nil {
		s.Import = sum(reports)
	}
	return s
}

// sum adds up import reports. Read has checked every key against its list.
func sum(reports []*importreport.Report) *Import {
	im := &Import{ByFormat: zeros(importreport.Formats), Outcomes: zeros([]string{importreport.OK, importreport.Error}),
		ErrorKinds: map[string]int{}, Skipped: map[string]int{}, Warnings: map[string]int{}, Errors: map[string]int{}}
	for _, r := range reports {
		im.Reports++
		im.ByFormat[named(r.Format, importreport.Formats)]++
		im.Outcomes[named(r.Outcome, []string{importreport.OK, importreport.Error})]++
		if r.Outcome == importreport.Error {
			im.ErrorKinds[named(r.ErrorKind, importreport.ErrorKinds)]++
		}
		im.RecordsRead += r.RecordsRead
		for dst, src := range map[*map[string]int]map[string]int{&im.Skipped: r.Skipped, &im.Warnings: r.Warnings, &im.Errors: r.Errors} {
			for k, n := range src {
				if !lineage.IssueCode(k).Known() {
					k = "other"
				}
				(*dst)[k] += n
			}
		}
	}
	return im
}

// Write writes s as indented JSON.
func (s Stats) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// named returns v if it is in list, else "other".
func named(v string, list []string) string {
	if in(v, list) {
		return v
	}
	return "other"
}

func in(v string, list []string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}

func zeros(keys []string) map[string]int {
	m := make(map[string]int, len(keys))
	for _, k := range keys {
		m[k] = 0
	}
	return m
}

func count(n *int, cond bool) {
	if cond {
		*n++
	}
}
