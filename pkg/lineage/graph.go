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

// Version is the graph format version this package writes. It also reads
// VersionV0, and converts it in memory.
const Version = "origin-trace/v1"

// enumRE is the form of an open enum value (a basis, a source): values a
// later release adds still match it.
var enumRE = regexp.MustCompile(`^[a-z0-9_]+$`)

func openEnum(s string) bool { return enumRE.MatchString(s) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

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
	versions  map[string]string   // series@version -> ID of the artifact that is it
	names     map[string][]string // Name.Name -> IDs of the artifacts it names, in graph order
	digests   map[string][]string // "<alg>:<hex>" -> IDs of the artifacts with it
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
func Parse(b []byte) (*Graph, error) {
	var probe struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &probe); err == nil && (probe.Version == VersionV0 || probe.Version == "") {
		return parseV0(b)
	}
	var g Graph
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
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

	ix := &Index{Graph: g, artifacts: map[string]Artifact{}, out: map[string][]int{}, in: map[string][]int{},
		series: map[string][]string{}, versions: map[string]string{}, names: map[string][]string{}, digests: map[string][]string{}}
	for _, a := range g.Artifacts {
		if a.ID == "" {
			errf("artifacts", "artifact with empty id")
			continue
		}
		if _, dup := ix.artifacts[a.ID]; dup {
			errf("artifact "+a.ID, "duplicate id")
		}
		for _, alg := range sortedKeys(a.Digests) {
			if d := joinDigest(alg, a.Digests[alg]); !digestRE.MatchString(d) {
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
			// Two artifacts can both be one version: one joined by digest,
			// the other by name (import warns about it). The version names
			// the first, in graph order.
			if _, seen := ix.versions[m.Ref()]; !seen {
				ix.versions[m.Ref()] = a.ID
			}
		}
		for _, n := range a.Names {
			switch {
			case n.Name == "" || !openEnum(n.Basis) || n.Source == "":
				errf(where, "name needs a name, a basis (lowercase letters, digits, _) and a source: %+v", n)
				continue
			case n.Basis == BasisURI && n.URI == "":
				errf(where, "name %q joined by uri needs the uri", n.Name)
			case n.Basis == BasisURI && n.URI != a.URI:
				errf(where, "name join of %q is by uri %q, but the artifact's uri is %q", n.Name, n.URI, a.URI)
			}
			if !slices.Contains(ix.names[n.Name], a.ID) {
				ix.names[n.Name] = append(ix.names[n.Name], a.ID)
			}
		}
		for _, alg := range sortedKeys(a.Digests) {
			d := joinDigest(alg, a.Digests[alg])
			ix.digests[d] = append(ix.digests[d], a.ID)
		}
	}
	for id, as := range ix.series {
		if _, ok := ix.versions[id]; ok {
			errf("artifact "+as[0], "series %q is also a version", id)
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
				errf(where, "%s", unknownValue("outcome", ev.Outcome))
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

// Resolve returns the artifacts an event or policy target names: the
// artifact with that ID, if any, and every version whose series is target,
// in graph order; or the one artifact a version (series@version) names. A
// target that is none of these resolves by the other names of an artifact:
// a full digest ("<alg>:<hex>") and the names records joined it by. It is
// empty when target names nothing.
func (ix *Index) Resolve(target string) []string {
	if id, ok := ix.versions[target]; ok {
		return []string{id}
	}
	var out []string
	if a, ok := ix.artifacts[target]; ok && !a.InSeries(target) {
		out = append(out, target)
	}
	out = append(out, ix.series[target]...)
	if len(out) > 0 {
		return out
	}
	seen := map[string]bool{}
	for _, id := range append(append([]string(nil), ix.digests[target]...), ix.names[target]...) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// Versions returns the IDs of the versions of series, in graph order.
func (ix *Index) Versions(series string) []string { return ix.series[series] }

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
// (series@version) of an artifact with another ID: a version a producer
// declared with the same content as another (an alias).
func (ix *Index) AliasOf(target string) (string, bool) {
	id, ok := ix.versions[target]
	return id, ok && id != target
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
