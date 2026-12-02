// Package coverage measures how much of a lineage graph is backed by
// evidence. A "cleared" result means "no influence along any path the graph
// records"; coverage shows how far that can be trusted, by listing what the
// graph does not back: declared-only edges, edges without a valid signature,
// artifacts without a digest, datasets without a version, models with no
// recorded inputs, models whose inputs carry no signed provenance,
// artifacts joined to a dataset by URI (a name) rather than by digest, and
// provenance conflicts: inputs another source records that a signed record
// for the same output does not mention.
package coverage

import (
	"fmt"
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
}

// KindCount counts artifacts of a kind coverage does not evaluate.
type KindCount struct {
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// Report is the coverage of one graph.
type Report struct {
	Artifacts int `json:"artifacts"`
	Edges     int `json:"edges"`
	Models    int `json:"models"`
	Datasets  int `json:"datasets"`
	// OtherKinds lists artifact kinds other than "model" and "dataset",
	// which the model and dataset metrics do not cover.
	OtherKinds []KindCount `json:"other_kinds,omitempty"`
	// Verification says where "valid" comes from: stored statuses, stored
	// statuses downgraded by a trust root, or re-verified ones.
	Verification string   `json:"verification"`
	Metrics      []Metric `json:"metrics"`
	// ProvenanceConflicts details the provenance_conflicts metric. Always
	// present in JSON, empty when there is none.
	ProvenanceConflicts []ProvenanceConflict `json:"provenance_conflicts"`
}

// ProvenanceConflict is an input of an artifact that some source records and
// a signed record for the same artifact does not mention.
//
// Scope: the same output artifact, that is the same content (digest; or a
// name when the artifact was joined by URI, see JoinedByName). A signed
// record R is an in-toto attestation (identified by source_digest) with valid
// execution evidence on an edge into the output; the inputs R mentions are
// the sources of the edges into the output that carry any evidence from R.
// Every other edge into the output whose evidence, influence measurements
// aside, comes from somewhere else is listed.
//
// Not mentioned is not denied: a build attestation may list only some of
// its inputs, and another system may record an input the build did not use.
// origin-trace does not decide which is right; no status, edge or exit code
// changes.
type ProvenanceConflict struct {
	Edge   string `json:"edge"`
	Input  string `json:"input"`
	Output string `json:"output"`
	// JoinedByName: the output was joined to a dataset by URI only, so the
	// records may describe different content at one location.
	JoinedByName   bool             `json:"joined_by_name,omitempty"`
	SupportedBy    []EvidenceSource `json:"supported_by"`
	NotMentionedBy []SignedRecord   `json:"not_mentioned_by"`
}

// EvidenceSource is one piece of evidence that records an input.
type EvidenceSource struct {
	Type         lineage.EvidenceType `json:"type"`
	Verification lineage.Verification `json:"verification,omitempty"`
	Ref          string               `json:"ref,omitempty"`
	Source       string               `json:"source,omitempty"`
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
	verificationStored       = "stored, not re-verified"
	verificationTrust        = "stored, downgraded by the trust root"
	verificationReverified   = "re-verified from source records"
	descDeclaredOnly         = "edges with only declared evidence, or none"
	descWithoutValid         = "edges with no evidence whose verification is valid"
	descWithoutDigest        = "artifacts with no digest"
	descDatasetsNoVersion    = "datasets with neither a digest nor a recorded version"
	descModelsNoInputs       = "models with no incoming edge: their inputs are not recorded"
	descModelsNoSignedOrigin = "models with inputs, none backed by signed provenance (execution evidence that is valid)"
	descJoinedByName         = "artifacts joined to an OpenLineage dataset by URI (name), not digest"
	descConflicts            = "edges into an artifact with signed provenance that the signed record does not mention (not mentioned is not denied)"
)

// Options control Compute.
type Options struct {
	// Trust, if set, downgrades valid evidence whose signer is now revoked,
	// as impact -trust does.
	Trust *trust.Root
	// Reverified marks that the graph's statuses come from reverify.Apply.
	Reverified bool
}

// Compute measures ix.Graph.
func Compute(ix *lineage.Index, opt Options) Report {
	g := ix.Graph
	r := Report{Artifacts: len(g.Artifacts), Edges: len(g.Edges), Verification: verificationStored}
	switch {
	case opt.Reverified:
		r.Verification = verificationReverified
	case opt.Trust != nil:
		r.Verification = verificationTrust
	}
	valid := func(ev lineage.Evidence) bool {
		if ev.Verification != lineage.SignatureValid {
			return false // invalid_signature and everything else never count
		}
		if k, ok := opt.Trust.Key(ev.Signer); ok && k.Status == trust.Revoked {
			return false
		}
		return true
	}

	declared := Metric{Name: DeclaredOnlyEdges, Description: descDeclaredOnly, Total: len(g.Edges), Items: []string{}}
	unsigned := Metric{Name: EdgesWithoutValid, Description: descWithoutValid, Total: len(g.Edges), Items: []string{}}
	for _, e := range g.Edges {
		if e.DeclaredOnly() {
			declared.Items = append(declared.Items, e.Key())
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
	other := map[string]int{}
	for _, a := range g.Artifacts {
		if len(a.NameJoins) > 0 {
			byName.Items = append(byName.Items, a.ID)
		}
		if a.Digest == "" {
			noDigest.Items = append(noDigest.Items, a.ID)
		}
		switch a.Kind {
		case lineage.KindDataset:
			r.Datasets++
			if a.Digest == "" && a.Version == "" {
				noVersion.Items = append(noVersion.Items, a.ID)
			}
		case lineage.KindModel:
			r.Models++
			in := ix.In(a.ID)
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

	conflicts := Metric{Name: ProvenanceConflicts, Description: descConflicts, Items: []string{}}
	r.ProvenanceConflicts, conflicts.Total = provenanceConflicts(ix, valid)
	for _, c := range r.ProvenanceConflicts {
		conflicts.Items = append(conflicts.Items, c.Edge)
	}

	for _, m := range []*Metric{&declared, &unsigned, &noDigest, &noVersion, &noInputs, &noProv, &byName, &conflicts} {
		m.N = len(m.Items)
		r.Metrics = append(r.Metrics, *m)
	}
	return r
}

// recordKey identifies the record evidence comes from: its source_digest, or
// for graphs written before source_digest existed, its ref.
func recordKey(ev lineage.Evidence) string {
	if ev.SourceDigest != "" {
		return ev.SourceDigest
	}
	return "ref:" + ev.Ref
}

// provenanceConflicts lists the conflicts of ix (see ProvenanceConflict) and
// the number of edges into artifacts that have signed provenance.
func provenanceConflicts(ix *lineage.Index, valid func(lineage.Evidence) bool) ([]ProvenanceConflict, int) {
	out := []ProvenanceConflict{}
	total := 0
	for _, a := range ix.Graph.Artifacts {
		in := ix.In(a.ID)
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
					signed = append(signed, SignedRecord{Source: ev.Source, SourceDigest: ev.SourceDigest, Ref: ev.Ref, Signer: ev.Signer})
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
		for _, e := range in {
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
			for _, ev := range e.Evidence {
				if ev.Type == lineage.Influence {
					continue // a measurement on an edge, not a record of the input
				}
				support = append(support, EvidenceSource{Type: ev.Type, Verification: ev.Verification, Ref: ev.Ref, Source: ev.Source})
			}
			if len(support) == 0 {
				continue // no source records this input (declared_only_edges lists it)
			}
			out = append(out, ProvenanceConflict{Edge: e.Key(), Input: e.From, Output: a.ID, JoinedByName: len(a.NameJoins) > 0,
				SupportedBy: support, NotMentionedBy: notBy})
		}
	}
	return out, total
}

// Shown returns the metrics a text report prints: every metric, except
// provenance_conflicts when there is none (JSON always has it).
func (r Report) Shown() []Metric {
	var out []Metric
	for _, m := range r.Metrics {
		if m.Name == ProvenanceConflicts && m.N == 0 {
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
		by = append(by, x)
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
	s := fmt.Sprintf("%s: recorded by [%s]; not mentioned by the signed record%s %s", c.Edge,
		strings.Join(by, "; "), plural(len(not), "", "s"), strings.Join(not, "; "))
	if c.JoinedByName {
		s += " (output joined by URI, not digest)"
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
