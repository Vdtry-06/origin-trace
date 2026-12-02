// Package coverage measures how much of a lineage graph is backed by
// evidence. A "cleared" result means "no influence along any path the graph
// records"; coverage shows how far that can be trusted, by listing what the
// graph does not back: declared-only edges, edges without a valid signature,
// artifacts without a digest, datasets without a version, models with no
// recorded inputs, models whose inputs carry no signed provenance, and
// artifacts joined to a dataset by URI (a name) rather than by digest.
package coverage

import (
	"sort"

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

	for _, m := range []*Metric{&declared, &unsigned, &noDigest, &noVersion, &noInputs, &noProv, &byName} {
		m.N = len(m.Items)
		r.Metrics = append(r.Metrics, *m)
	}
	return r
}
