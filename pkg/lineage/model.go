// Package lineage defines the origin-trace data model: artifacts, derivation
// edges that carry typed evidence, usage policies and revocation events.
package lineage

import (
	"fmt"
	"strings"
)

// EvidenceType classifies what a piece of evidence can support about an edge.
// The four types are independent; one does not imply another.
// Execution evidence (a program read the input) is not influence evidence
// (the input changed the output).
type EvidenceType string

const (
	// Declared: an actor states the relation; nothing else backs it.
	Declared EvidenceType = "declared"
	// Integrity: content digests bind the input and/or output to the record.
	Integrity EvidenceType = "integrity"
	// Execution: an attested run (builder, environment, tool) consumed the input.
	Execution EvidenceType = "execution"
	// Influence: a measurement (attribution, ablation) of how much the input
	// affected the output, expressed as Score in [0,1].
	Influence EvidenceType = "influence"
)

// Valid reports whether t is a known evidence type.
func (t EvidenceType) Valid() bool {
	switch t {
	case Declared, Integrity, Execution, Influence:
		return true
	}
	return false
}

// Evidence backs one derivation edge.
type Evidence struct {
	Type EvidenceType `json:"type"`
	// Ref points to the underlying record (attestation file, run ID, report URL).
	Ref string `json:"ref,omitempty"`
	// Signer is the key ID that signed the underlying record, if any. When
	// Verification is valid or revoked_key it is the trust-root key that
	// verified the signature; otherwise it is the key ID the record claims.
	Signer string `json:"signer,omitempty"`
	// Builder identifies the system that ran the attested build (execution
	// evidence), e.g. the SLSA runDetails.builder.id.
	Builder string `json:"builder,omitempty"`
	// Verification is the signature check recorded when the evidence was
	// imported. It is a stored result, not proof: whoever can edit the graph
	// can edit it. Empty means no check was recorded.
	Verification Verification `json:"verification,omitempty"`
	// ClaimedAt is the time the attestation states for itself (RFC 3339),
	// e.g. SLSA runDetails.metadata.finishedOn. It is self-reported and
	// unverified: a holder of the signing key can choose any value.
	ClaimedAt string `json:"claimed_at,omitempty"`
	// Outcome is set on execution evidence from a run that did not complete
	// (an OpenLineage run that ended FAIL or ABORT, had no terminal event,
	// conflicting ones, or is a streaming job): the edge records that the run
	// read the input and wrote the output, not that it finished. Empty means
	// the run completed, or the record says nothing of the kind. Since
	// v0.20.0; impact counts such an edge as needs_review at most.
	Outcome Outcome `json:"outcome,omitempty"`
	// ByName is set on execution and integrity evidence from a record that
	// names the edge's input without a digest (a warehouse table, or a file
	// or object by uri): the record says where the input was read, not what
	// it held. Since v0.20.0; impact counts an edge whose evidence,
	// influence aside, is all by name as needs_review at most, never
	// affected and never cleared.
	ByName bool `json:"by_name,omitempty"`
	// Checks are the separate results of a Sigstore verification (signature,
	// identity), written by origin-trace-keyless. Evidence that has them can
	// only be re-verified by origin-trace-keyless.
	Checks *Checks `json:"checks,omitempty"`
	// SignedAt (RFC 3339) is when the record was signed, from a timestamp
	// origin-trace-keyless verified: a transparency log entry or an RFC 3161
	// timestamp authority. Unlike ClaimedAt, the signer cannot choose it.
	// When there are several, it is the latest.
	SignedAt string `json:"signed_at,omitempty"`
	// FromDigest / ToDigest are the digests the record commits to (integrity).
	FromDigest string `json:"from_digest,omitempty"`
	ToDigest   string `json:"to_digest,omitempty"`
	// Score is the measured influence of From on To (influence only).
	Score *float64 `json:"score,omitempty"`
	// Method describes how the influence was measured (e.g. "ablation-retrain").
	Method string `json:"method,omitempty"`
	// StdErr is the standard error of Score as reported by the measurement
	// (influence only, >= 0). A clearance needs Score + 2*StdErr below the
	// threshold.
	StdErr *float64 `json:"stderr,omitempty"`
	// Source is the file the evidence was imported from (an attestation
	// bundle or influence report), relative to the graph file's directory,
	// with "/" separators. `origin-trace verify` re-reads it.
	Source string `json:"source,omitempty"`
	// SourceDigest identifies the record inside Source: "sha256:<hex>" of the
	// signed DSSE payload, or of the JSON value for a record without an
	// envelope.
	SourceDigest string `json:"source_digest,omitempty"`
}

// RecordPath is the file re-verification reads for ev, or "" when there is
// no signed record to check: a type without one (declared), no source, or a
// source that is a URL or identifier. In-toto evidence written before source
// existed names its file in ref.
func (ev Evidence) RecordPath() string {
	p := ev.Source
	switch ev.Type {
	case Execution, Integrity:
		if p == "" && ev.SourceDigest == "" && ev.Ref != "" && !strings.Contains(ev.Ref, "://") && strings.ContainsAny(ev.Ref, `/\.`) {
			p = ev.Ref
		}
	case Influence:
	default:
		return ""
	}
	if strings.Contains(p, "://") {
		return ""
	}
	return p
}

// Verification is the outcome of checking the signature behind evidence.
type Verification string

const (
	// Unverified: imported without a trust root.
	Unverified Verification = "unverified"
	// Unsigned: checked against a trust root, but the record carries no signature.
	Unsigned Verification = "unsigned"
	// SignatureValid: a trusted key verified the signature.
	SignatureValid Verification = "valid"
	// InvalidSignature: the record names a known key, but no key verifies it.
	InvalidSignature Verification = "invalid_signature"
	// UnknownKey: no key in the trust root verifies the signature.
	UnknownKey Verification = "unknown_key"
	// RevokedKey: the signature verifies, but only with a revoked key or
	// identity, and no verified timestamp shows it was made before the
	// revocation.
	RevokedKey Verification = "revoked_key"
	// IdentityMismatch: the signature and its certificate verify (a Sigstore
	// bundle signed keyless), but the certificate's identity matches no
	// identity in the trust root. Written by origin-trace-keyless.
	IdentityMismatch Verification = "identity_mismatch"
	// ValidAtSigningRevokedNow: the signature verifies with a key or identity
	// the trust root lists as revoked, and a verified timestamp (SignedAt)
	// shows it was made before revoked_at. Analysis counts it as revoked_key
	// unless a policy sets accept_signed_before_revocation and the revocation
	// reason is rotated. Written by origin-trace-keyless.
	ValidAtSigningRevokedNow Verification = "valid_at_signing_revoked_now"
)

// Checks records the separate answers behind a Sigstore verification, as
// origin-trace-keyless found them. Verification summarizes them.
type Checks struct {
	// Signature: CheckValid (the signature, certificate chain and
	// transparency log or timestamp verify), CheckInvalid, or
	// CheckNoTimestamp (a keyless signature without a verified timestamp:
	// its short-lived certificate cannot be checked at any time).
	Signature string `json:"signature"`
	// Identity: CheckTrusted, CheckRevoked or CheckUntrusted; empty when the
	// signature did not verify.
	Identity string `json:"identity,omitempty"`
}

// Values of Checks.
const (
	CheckValid       = "valid"
	CheckInvalid     = "invalid"
	CheckNoTimestamp = "unverifiable_no_timestamp"
	CheckTrusted     = "trusted"
	CheckRevoked     = "revoked"
	CheckUntrusted   = "untrusted"
)

// Known reports whether v is a defined verification status.
func (v Verification) Known() bool {
	switch v {
	case Unverified, Unsigned, SignatureValid, InvalidSignature, UnknownKey, RevokedKey,
		IdentityMismatch, ValidAtSigningRevokedNow:
		return true
	}
	return false
}

// Artifact is any digital object in the lineage: dataset, model, code, output.
type Artifact struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// KindAssumed is true when Kind is a default an importer gave, not a
	// kind someone declared: import openlineage makes every dataset a
	// "dataset", since OpenLineage has no notion of a model. A declared
	// kind replaces an assumed one, with a warning (see ApplyKind). Graphs
	// written before this field existed do not have it: their kinds count
	// as declared.
	KindAssumed bool   `json:"kind_assumed,omitempty"`
	Name        string `json:"name,omitempty"`
	Digest      string `json:"digest,omitempty"`
	// Version is one version of a dataset that changes over time (e.g. an
	// OpenLineage datasetVersion: a table snapshot). It is self-reported:
	// only Digest binds content.
	Version string `json:"version,omitempty"`
	// Series identifies the dataset across its versions (for OpenLineage,
	// namespace/name). Versions of one series are grouped, never linked by
	// an edge: an event on the series applies to every version. Version and
	// Series are set together or not at all.
	Series string `json:"series,omitempty"`
	// Aliases are other IDs of this artifact's content (digest): same
	// content, same artifact, but every name a producer declared stays
	// addressable. An alias is either another version of the same series
	// (an OpenLineage dataset version with this digest), or, since v0.20.0,
	// the ID an OpenLineage dataset would get (namespace/name, or
	// namespace/name@version) when its originTrace_digest facet joined it to
	// this artifact under another ID. An event on an alias applies to this
	// artifact.
	Aliases []string `json:"aliases,omitempty"`
	// URI is where a record says the artifact lives, normalized with
	// NormalizeURI (e.g. an in-toto ResourceDescriptor uri). A location is a
	// name, not content: only Digest binds content.
	URI string `json:"uri,omitempty"`
	// NameJoins lists the records joined to this artifact by URI alone,
	// without a digest: a join by name, weaker than a join by digest.
	NameJoins []NameJoin `json:"name_joins,omitempty"`
}

// NameJoin is one record joined to an artifact by its URI alone.
type NameJoin struct {
	// Source is the kind of record, e.g. "openlineage".
	Source string `json:"source"`
	// Dataset is the record's own name for it, e.g. OpenLineage namespace/name.
	Dataset string `json:"dataset"`
	// URI is the normalized URI both sides share.
	URI string `json:"uri"`
}

// Edge states that To was derived (at least in part) from From.
type Edge struct {
	From     string     `json:"from"`
	To       string     `json:"to"`
	Relation string     `json:"relation"`
	Evidence []Evidence `json:"evidence"`
}

// Key returns a stable text identifier for the edge: "from -[relation]-> to".
// When a part holds a separator (" -[", "]-> ") or a double quote, all three
// parts are Go-quoted instead, as in `"x -[r]-> y" -["r"]-> "z"`. A plain key
// never starts with a quote, so the two forms cannot be confused, and each key
// splits back into exactly one (from, relation, to) (#43). Edges with the same
// three parts still share a key.
func (e Edge) Key() string {
	if needsQuote(e.From) || needsQuote(e.Relation) || needsQuote(e.To) {
		return fmt.Sprintf("%q -[%q]-> %q", e.From, e.Relation, e.To)
	}
	return e.From + " -[" + e.Relation + "]-> " + e.To
}

func needsQuote(s string) bool {
	return strings.Contains(s, " -[") || strings.Contains(s, "]-> ") || strings.Contains(s, `"`)
}

// Trigger decides which descendants a policy reaches.
type Trigger string

const (
	// TriggerUse: the policy follows any derivation, regardless of influence
	// (typical for licences: "any model trained on this data").
	TriggerUse Trigger = "use"
	// TriggerInfluence: the policy follows only edges where the input measurably
	// influenced the output (score >= Threshold).
	TriggerInfluence Trigger = "influence"
)

// Policy is a usage policy attached to a source artifact.
type Policy struct {
	ID      string  `json:"id"`
	Source  string  `json:"source"`
	Trigger Trigger `json:"trigger"`
	// Threshold applies to TriggerInfluence.
	Threshold float64 `json:"threshold,omitempty"`
	// AcceptEvidence lists the evidence types that count for propagation.
	// An edge backed only by other types is "insufficient" → needs review.
	// Empty means every type is accepted.
	AcceptEvidence []EvidenceType `json:"accept_evidence,omitempty"`
	// RequireVerified counts only evidence whose Verification is valid. It
	// applies to every evidence type, so unsigned declared or influence
	// evidence never counts under such a policy.
	RequireVerified bool `json:"require_verified,omitempty"`
	// AcceptSignedBeforeRevocation counts valid_at_signing_revoked_now
	// evidence as valid when the trust root gives the key or identity the
	// revocation_reason rotated. Otherwise, and by default, it counts as
	// revoked_key: a compromised key could have signed anything.
	AcceptSignedBeforeRevocation bool `json:"accept_signed_before_revocation,omitempty"`
	// InfluenceMethods restricts which influence measurements count (by
	// Evidence.Method) under an influence trigger. Empty means every method.
	// Scores from different methods are not comparable, so a threshold is
	// only meaningful for the methods it was chosen for.
	InfluenceMethods []string `json:"influence_methods,omitempty"`
	// ClearMargin (influence trigger, >= 0): an edge is cleared only when the
	// measured score + max(ClearMargin, 2*stderr) is below Threshold;
	// measurements closer to the threshold leave it needs_review.
	ClearMargin  float64  `json:"clear_margin,omitempty"`
	Obligations  []string `json:"obligations,omitempty"`
	Restrictions []string `json:"restrictions,omitempty"`
	Permissions  []string `json:"permissions,omitempty"`
}

// AcceptsMethod reports whether an influence measurement made with method
// counts under this policy.
func (p Policy) AcceptsMethod(method string) bool {
	if len(p.InfluenceMethods) == 0 {
		return true
	}
	for _, m := range p.InfluenceMethods {
		if m == method {
			return true
		}
	}
	return false
}

// Accepts reports whether evidence of type t counts under this policy.
func (p Policy) Accepts(t EvidenceType) bool {
	if len(p.AcceptEvidence) == 0 {
		return true
	}
	for _, a := range p.AcceptEvidence {
		if a == t {
			return true
		}
	}
	return false
}

// EventType enumerates the four revocation events of the ORIGIN rubric (H5).
type EventType string

const (
	// KeyRevoked: a signing key/certificate was revoked (Target = key ID).
	KeyRevoked EventType = "key_revoked"
	// ArtifactRevoked: the artifact itself was withdrawn (compromised, recalled).
	ArtifactRevoked EventType = "artifact_revoked"
	// DatasetRightRevoked: the right to use a dataset was withdrawn.
	DatasetRightRevoked EventType = "dataset_right_revoked"
	// DerivedRightRevoked: the right to use a derived artifact was withdrawn.
	DerivedRightRevoked EventType = "derived_right_revoked"
)

// Valid reports whether t is a known event type.
func (t EventType) Valid() bool {
	switch t {
	case KeyRevoked, ArtifactRevoked, DatasetRightRevoked, DerivedRightRevoked:
		return true
	}
	return false
}

// Event is a revocation or trust-state change.
type Event struct {
	Type   EventType `json:"type"`
	Target string    `json:"target"`
	Reason string    `json:"reason,omitempty"`
}

// Graph is the whole lineage document.
type Graph struct {
	Version   string     `json:"version"`
	Artifacts []Artifact `json:"artifacts"`
	Edges     []Edge     `json:"edges"`
	Policies  []Policy   `json:"policies,omitempty"`
}

// Outcome is how a run that did not complete ended (Evidence.Outcome).
type Outcome string

// Outcomes of a run that did not complete.
const (
	OutcomeFailed         Outcome = "failed"          // ended FAIL
	OutcomeAborted        Outcome = "aborted"         // ended ABORT
	OutcomeNoEnd          Outcome = "no_end"          // no COMPLETE, FAIL or ABORT event
	OutcomeConflictingEnd Outcome = "conflicting_end" // more than one of them
	OutcomeStreaming      Outcome = "streaming"       // a STREAMING or SERVICE job
)

// Known reports whether o is one of the outcomes above.
func (o Outcome) Known() bool {
	switch o {
	case OutcomeFailed, OutcomeAborted, OutcomeNoEnd, OutcomeConflictingEnd, OutcomeStreaming:
		return true
	}
	return false
}
