package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/textenc"
)

// Version is the graph format version this package reads and writes.
const Version = "origin-trace/v0"

// digestRE is the conventional artifact digest form: <alg>:<lowercase hex>,
// with in-toto DigestSet algorithm names (sha256, sha3_256, gitCommit, ...).
var digestRE = regexp.MustCompile(`^[A-Za-z0-9_-]+:[0-9a-f]+$`)

// Index is a validated, queryable view of a Graph.
type Index struct {
	Graph     *Graph
	artifacts map[string]Artifact
	out       map[string][]int // artifact ID -> indices into Graph.Edges
	in        map[string][]int
	order     []string            // topological order
	series    map[string][]string // series -> IDs of its versions, in graph order
	aliases   map[string]string   // alias -> ID of the artifact it names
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

// Parse decodes a JSON lineage document, rejecting unknown fields.
func Parse(b []byte) (*Graph, error) {
	var g Graph
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("parse lineage: %w", err)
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
		warnf("graph", "no version; read as %s", Version)
	default:
		// Reading another format as v0 could silently misread its fields.
		errf("graph", "format %q is not read by this origin-trace, which reads %s; use a release that reads it", g.Version, Version)
	}

	ix := &Index{Graph: g, artifacts: map[string]Artifact{}, out: map[string][]int{}, in: map[string][]int{},
		series: map[string][]string{}, aliases: map[string]string{}}
	for _, a := range g.Artifacts {
		if a.ID == "" {
			errf("artifacts", "artifact with empty id")
			continue
		}
		if _, dup := ix.artifacts[a.ID]; dup {
			errf("artifact "+a.ID, "duplicate id")
		}
		if a.Digest != "" && !digestRE.MatchString(a.Digest) {
			warnf("artifact "+a.ID, "digest %q is not <alg>:<lowercase hex>", a.Digest)
		}
		if (a.Version == "") != (a.Series == "") {
			errf("artifact "+a.ID, "version %q and series %q must be set together", a.Version, a.Series)
		}
		ix.artifacts[a.ID] = a
	}
	for _, a := range g.Artifacts {
		if a.Series == "" {
			continue
		}
		if s, ok := ix.artifacts[a.Series]; ok && s.Series != "" {
			errf("artifact "+a.ID, "series %q is itself the ID of a version (of series %q)", a.Series, s.Series)
		}
		ix.series[a.Series] = append(ix.series[a.Series], a.ID)
	}
	for _, a := range g.Artifacts {
		for _, j := range a.NameJoins {
			switch {
			case j.Source == "" || j.Dataset == "" || j.URI == "":
				errf("artifact "+a.ID, "name join needs source, dataset and uri: %+v", j)
			case j.URI != a.URI:
				errf("artifact "+a.ID, "name join of %q is by uri %q, but the artifact's uri is %q", j.Dataset, j.URI, a.URI)
			}
		}
		if len(a.Aliases) > 0 && a.Series == "" {
			errf("artifact "+a.ID, "aliases need a series: they are other versions of the same dataset")
		}
		for _, al := range a.Aliases {
			switch {
			case al == "":
				errf("artifact "+a.ID, "empty alias")
			case ix.has(al):
				errf("artifact "+a.ID, "alias %q is also the ID of an artifact", al)
			case ix.aliases[al] != "":
				errf("artifact "+a.ID, "alias %q is also an alias of %q", al, ix.aliases[al])
			case ix.series[al] != nil:
				errf("artifact "+a.ID, "alias %q is also a series", al)
			default:
				ix.aliases[al] = a.ID
			}
		}
	}

	for i, e := range g.Edges {
		where := "edge " + e.Key()
		okFrom, okTo := ix.has(e.From), ix.has(e.To)
		if !okFrom {
			errf(where, "unknown artifact %q", e.From)
		}
		if !okTo {
			errf(where, "unknown artifact %q", e.To)
		}
		if e.From == e.To {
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
				errf(where, "unknown evidence type %q", ev.Type)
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
				errf(where, "unknown verification %q", ev.Verification)
			}
			if ev.ClaimedAt != "" {
				if _, err := time.Parse(time.RFC3339, ev.ClaimedAt); err != nil {
					errf(where, "claimed_at %q is not RFC 3339", ev.ClaimedAt)
				}
			}
			if msg := checkSigstore(ev); msg != "" {
				errf(where, "%s", msg)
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
			switch {
			case ev.Outcome == "":
			case !ev.Outcome.Known():
				errf(where, "unknown outcome %q (a later release may know it)", ev.Outcome)
			case ev.Type != Execution:
				errf(where, "outcome set on %s evidence; only execution evidence has one", ev.Type)
			}
			if ev.SourceDigest != "" {
				if alg, _, _ := strings.Cut(ev.SourceDigest, ":"); alg != "sha256" || !digestRE.MatchString(ev.SourceDigest) {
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
		if okFrom && okTo {
			ix.out[e.From] = append(ix.out[e.From], i)
			ix.in[e.To] = append(ix.in[e.To], i)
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
		if !ix.has(p.Source) && len(ix.series[p.Source]) == 0 && ix.aliases[p.Source] == "" {
			errf(where, "unknown source artifact or dataset series %q", p.Source)
		}
		switch p.Trigger {
		case TriggerUse:
		case TriggerInfluence:
			if p.Threshold <= 0 || p.Threshold > 1 {
				errf(where, "influence trigger needs threshold in (0,1]")
			}
		default:
			errf(where, "unknown trigger %q", p.Trigger)
		}
		for _, t := range p.AcceptEvidence {
			if !t.Valid() {
				errf(where, "unknown evidence type %q", t)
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

// PoliciesFor returns the policies attached to source.
// Resolve returns the artifacts an event or policy target names: the artifact
// with that ID or alias, if any, and every version whose series is target,
// in graph order. When target names a version, every other artifact that is
// the same version of the same series is added too: one version can be two
// artifacts, one joined by digest and one by name, and an event on the
// version must reach both (review of #78, round 3). It is empty when
// target names nothing.
func (ix *Index) Resolve(target string) []string {
	if id, ok := ix.aliases[target]; ok {
		out := []string{id}
		if a := ix.artifacts[id]; a.Series != "" {
			if v, ok := strings.CutPrefix(target, a.Series+"@"); ok {
				out = ix.sameVersion(out, a.Series, v)
			}
		}
		return out
	}
	var out []string
	if a, ok := ix.artifacts[target]; ok && a.Series != target {
		out = append(out, target)
		if a.Version != "" {
			out = ix.sameVersion(out, a.Series, a.Version)
		}
	}
	return append(out, ix.series[target]...)
}

// sameVersion appends to out, in graph order, the artifacts that are
// version v of series and are not in out yet.
func (ix *Index) sameVersion(out []string, series, v string) []string {
	for _, id := range ix.series[series] {
		if ix.artifacts[id].Version == v && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// Versions returns the IDs of the versions of series, in graph order.
func (ix *Index) Versions(series string) []string { return ix.series[series] }

// VersionNames returns every name a version of series can be addressed by:
// each version's ID followed by its aliases, in graph order.
func (ix *Index) VersionNames(series string) []string {
	var out []string
	for _, id := range ix.series[series] {
		out = append(out, id)
		out = append(out, ix.artifacts[id].Aliases...)
	}
	return out
}

// AliasOf returns the artifact an alias names, if target is an alias.
func (ix *Index) AliasOf(target string) (string, bool) {
	id, ok := ix.aliases[target]
	return id, ok
}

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

// InEdges yields each edge into id, in graph order, without copying the
// edges as In does: for hot loops over the whole graph. The edges must not
// be modified.
func (ix *Index) InEdges(id string) iter.Seq[*Edge] { return ix.edgeRefs(ix.in[id]) }

// OutEdges yields each edge out of id, in graph order, without copying.
// The edges must not be modified.
func (ix *Index) OutEdges(id string) iter.Seq[*Edge] { return ix.edgeRefs(ix.out[id]) }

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
	if ev.FromDigest != "" && ev.FromDigest != ix.artifacts[e.From].Digest {
		return fmt.Sprintf("from_digest does not match artifact %s", e.From)
	}
	if ev.ToDigest != "" && ev.ToDigest != ix.artifacts[e.To].Digest {
		return fmt.Sprintf("to_digest does not match artifact %s", e.To)
	}
	return ""
}

// topo computes a deterministic topological order (Kahn). It returns the ID
// of a node on a cycle, or "" if the graph is acyclic.
func (ix *Index) topo() string {
	indeg := map[string]int{}
	ids := make([]string, 0, len(ix.artifacts))
	for id := range ix.artifacts {
		ids = append(ids, id)
		indeg[id] = len(ix.in[id])
	}
	sort.Strings(ids)
	var queue []string
	for _, id := range ids {
		if indeg[id] == 0 {
			queue = append(queue, id)
		}
	}
	ix.order = ix.order[:0]
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		ix.order = append(ix.order, id)
		var next []string
		for _, e := range ix.Out(id) {
			indeg[e.To]--
			if indeg[e.To] == 0 {
				next = append(next, e.To)
			}
		}
		sort.Strings(next)
		queue = append(queue, next...)
	}
	if len(ix.order) != len(ids) {
		for _, id := range ids {
			if indeg[id] > 0 {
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

// KindChange is what ApplyKind did.
type KindChange int

const (
	// KindUnchanged: the artifact keeps its kind.
	KindUnchanged KindChange = iota
	// KindSet: the artifact had no kind or KindArtifact and now has kind,
	// or its assumed kind was declared as is.
	KindSet
	// KindReplaced: a declared kind replaced an assumed one.
	KindReplaced
	// KindConflict: a declared kind differs from the artifact's declared
	// kind; the artifact keeps its kind.
	KindConflict
)

// ApplyKind gives a the kind an import found for it, declared (given by the
// user, e.g. -subject-kind) or assumed (an importer's default). The result
// does not depend on the order of imports:
//
//   - "" and KindArtifact say nothing, and are replaced by any kind;
//   - a declared kind replaces an assumed one (KindReplaced);
//   - an assumed kind never replaces another kind, assumed or declared;
//   - two declared kinds that differ: the first is kept (KindConflict).
func ApplyKind(a *Artifact, kind string, declared bool) KindChange {
	if kind == "" || kind == KindArtifact {
		return KindUnchanged
	}
	switch {
	case a.Kind == "" || a.Kind == KindArtifact:
		a.Kind, a.KindAssumed = kind, !declared
		return KindSet
	case !declared:
		return KindUnchanged
	case !a.KindAssumed && a.Kind == kind:
		return KindUnchanged
	case !a.KindAssumed:
		return KindConflict
	case a.Kind == kind:
		a.KindAssumed = false
		return KindSet
	default:
		a.Kind, a.KindAssumed = kind, false
		return KindReplaced
	}
}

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

// ModelsWithoutInputs returns the IDs of artifacts of kind "model" with no
// incoming edge, in graph order. Their inputs are not recorded, so no
// revocation can be traced to them.
func (ix *Index) ModelsWithoutInputs() []string {
	var out []string
	for _, a := range ix.Graph.Artifacts {
		if a.Kind == KindModel && len(ix.in[a.ID]) == 0 {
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
				return fmt.Sprintf("checks.identity %q (want trusted, revoked or untrusted)", c.Identity)
			}
		case CheckInvalid, CheckNoTimestamp:
			if c.Identity != "" {
				return fmt.Sprintf("checks.identity %q with checks.signature %q", c.Identity, c.Signature)
			}
		default:
			return fmt.Sprintf("checks.signature %q (want valid, invalid or unverifiable_no_timestamp)", c.Signature)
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
