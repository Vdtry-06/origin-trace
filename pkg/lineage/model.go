// Package lineage defines the origin-trace data model: artifacts, derivation
// edges that carry typed evidence, usage policies and revocation events.
package lineage

import "fmt"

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
	// Signer is the key ID that signed the underlying record, if any.
	Signer string `json:"signer,omitempty"`
	// FromDigest / ToDigest are the digests the record commits to (integrity).
	FromDigest string `json:"from_digest,omitempty"`
	ToDigest   string `json:"to_digest,omitempty"`
	// Score is the measured influence of From on To (influence only).
	Score *float64 `json:"score,omitempty"`
	// Method describes how the influence was measured (e.g. "ablation-retrain").
	Method string `json:"method,omitempty"`
}

// Artifact is any digital object in the lineage: dataset, model, code, output.
type Artifact struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Name   string `json:"name,omitempty"`
	Digest string `json:"digest,omitempty"`
}

// Edge states that To was derived (at least in part) from From.
type Edge struct {
	From     string     `json:"from"`
	To       string     `json:"to"`
	Relation string     `json:"relation"`
	Evidence []Evidence `json:"evidence"`
}

// Key returns a stable identifier for the edge.
func (e Edge) Key() string { return fmt.Sprintf("%s -[%s]-> %s", e.From, e.Relation, e.To) }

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
	Obligations    []string       `json:"obligations,omitempty"`
	Restrictions   []string       `json:"restrictions,omitempty"`
	Permissions    []string       `json:"permissions,omitempty"`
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
