// Package intoto parses in-toto attestations that carry SLSA Provenance and
// merges them into an origin-trace lineage graph.
//
// Specifications this parser follows (checked 2026-11-30):
//
//	in-toto Statement v1        https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md
//	in-toto ResourceDescriptor  https://github.com/in-toto/attestation/blob/main/spec/v1/resource_descriptor.md
//	in-toto DigestSet           https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md
//	in-toto Envelope            https://github.com/in-toto/attestation/blob/main/spec/v1/envelope.md
//	DSSE envelope v1.0.2        https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
//	in-toto Bundle (JSON Lines) https://github.com/in-toto/attestation/blob/main/spec/v1/bundle.md
//	SLSA Provenance v1.0        https://slsa.dev/spec/v1.0/provenance
//	                            (predicateType https://slsa.dev/provenance/v1, shared by v1.1 and v1.2)
//
// Parse only decodes. Verify checks DSSE signatures against a trust root
// (package trust); without one, statements stay "unverified" and the claimed
// key ID is recorded as the evidence signer.
package intoto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Spec constants.
const (
	StatementType   = "https://in-toto.io/Statement/v1"
	PayloadType     = "application/vnd.in-toto+json"
	SLSAProvenance1 = "https://slsa.dev/provenance/v1"
)

// Statement is an in-toto Statement v1 plus what origin-trace needs from the
// envelope around it.
type Statement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     json.RawMessage      `json:"predicate,omitempty"`

	// Signer is the first non-empty DSSE signature keyid after Parse; Verify
	// replaces it with the trust-root key that verified the envelope.
	Signer string `json:"-"`
	// Verification is unverified after Parse and set by Verify.
	Verification lineage.Verification `json:"-"`
	// Envelope is the DSSE envelope the statement came from; nil for bare
	// statements.
	Envelope *Envelope `json:"-"`
	// Source locates the attestation (typically the file path). Parse leaves
	// it empty; the caller sets it. It becomes the evidence ref.
	Source string `json:"-"`
	// SourceFile is the attestation file relative to the graph's directory
	// (set by the caller); it becomes evidence.source.
	SourceFile string `json:"-"`
	// Digest is "sha256:<hex>" of the signed DSSE payload, or of the JSON
	// value of a bare statement; it becomes evidence.source_digest.
	Digest string `json:"-"`
}

// ResourceDescriptor is an in-toto ResourceDescriptor (fields origin-trace uses).
type ResourceDescriptor struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
}

// Envelope keeps what signature verification needs. Payload holds the exact
// decoded bytes the Statement was parsed from (DSSE: the verified body must be
// the one passed on; the envelope is never re-parsed).
type Envelope struct {
	PayloadType string
	Payload     []byte
	Signatures  []trust.Signature
}

type envelope struct {
	PayloadType string            `json:"payloadType"`
	Payload     string            `json:"payload"`
	Signatures  []trust.Signature `json:"signatures"`
}

// ErrNoAttestation is returned by Parse when the input holds no in-toto
// attestation, e.g. only DSSE envelopes with another payloadType.
var ErrNoAttestation = errors.New("no in-toto attestation found")

// Parse reads in-toto attestations from r: a single JSON document or JSON
// Lines (an attestation bundle). Each value may be a DSSE envelope or a bare
// Statement.
//
// Values that are not attestations, and DSSE envelopes with a non-in-toto
// payloadType, are ignored, as the bundle spec requires ("Consumers MUST ignore
// unrecognized lines"). A recognised attestation that is malformed (bad
// base64, wrong _type, subject without digest) is an error. Finding no
// attestation at all is an error.
func Parse(r io.Reader) ([]Statement, error) {
	dec := json.NewDecoder(r)
	var out []Statement
	for n := 1; ; n++ {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("attestation %d: %w", n, err)
		}
		st, ok, err := parseValue(raw)
		if err != nil {
			return nil, fmt.Errorf("attestation %d: %w", n, err)
		}
		if ok {
			out = append(out, st)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoAttestation
	}
	return out, nil
}

func parseValue(raw json.RawMessage) (Statement, bool, error) {
	var probe struct {
		PayloadType *string `json:"payloadType"`
		Type        *string `json:"_type"`
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		if err := json.Unmarshal(raw, &probe); err != nil {
			return Statement{}, false, err
		}
	}
	switch {
	case probe.PayloadType != nil:
		var env envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return Statement{}, false, fmt.Errorf("DSSE envelope: %w", err)
		}
		if !inTotoPayload(env.PayloadType) {
			return Statement{}, false, nil
		}
		payload, err := decodeBase64(env.Payload)
		if err != nil {
			return Statement{}, false, fmt.Errorf("DSSE payload is not base64: %w", err)
		}
		st, err := parseStatement(payload)
		if err != nil {
			return Statement{}, false, err
		}
		for _, s := range env.Signatures {
			if s.KeyID != "" {
				st.Signer = s.KeyID
				break
			}
		}
		st.Envelope = &Envelope{PayloadType: env.PayloadType, Payload: payload, Signatures: env.Signatures}
		st.Digest = RecordDigest(payload)
		return st, true, nil
	case probe.Type != nil:
		st, err := parseStatement(raw)
		st.Digest = RecordDigest(raw)
		return st, err == nil, err
	}
	return Statement{}, false, nil
}

// RecordDigest identifies a record: "sha256:<hex>" of the signed payload, or
// of the JSON value of a record without an envelope.
func RecordDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// inTotoPayload accepts application/vnd.in-toto+json and the
// predicate-specific application/vnd.in-toto.<predicate>+json.
func inTotoPayload(t string) bool {
	return t == PayloadType ||
		(strings.HasPrefix(t, "application/vnd.in-toto.") && strings.HasSuffix(t, "+json"))
}

// decodeBase64 accepts standard and URL-safe encodings, padded or not
// (DSSE: "Either standard or URL-safe encoding is allowed").
func decodeBase64(s string) ([]byte, error) {
	var first error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(s)
		if err == nil {
			return b, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, first
}

func parseStatement(b []byte) (Statement, error) {
	st := Statement{Verification: lineage.Unverified}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("in-toto statement: %w", err)
	}
	if st.Type != StatementType {
		return st, fmt.Errorf("_type %q is not %s", st.Type, StatementType)
	}
	if st.PredicateType == "" {
		return st, errors.New("statement has no predicateType")
	}
	if len(st.Subject) == 0 {
		return st, errors.New("statement has no subject")
	}
	for i, s := range st.Subject {
		if len(s.Digest) == 0 {
			return st, fmt.Errorf("subject[%d] %q has no digest", i, s.Name)
		}
	}
	return st, nil
}

// Provenance is the part of a SLSA Provenance v1 predicate lineage needs.
type Provenance struct {
	BuilderID            string
	ResolvedDependencies []ResourceDescriptor
	// FinishedOn is runDetails.metadata.finishedOn as written (optional).
	FinishedOn string
}

// ErrNotProvenance marks statements whose predicate is not SLSA Provenance v1.
var ErrNotProvenance = errors.New("predicate is not SLSA Provenance v1")

// ParseProvenance extracts the SLSA Provenance v1 predicate of st.
func ParseProvenance(st Statement) (Provenance, error) {
	if st.PredicateType != SLSAProvenance1 {
		return Provenance{}, fmt.Errorf("%w (predicateType %q)", ErrNotProvenance, st.PredicateType)
	}
	var p struct {
		BuildDefinition *struct {
			ResolvedDependencies []ResourceDescriptor `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
			Metadata struct {
				FinishedOn string `json:"finishedOn"`
			} `json:"metadata"`
		} `json:"runDetails"`
	}
	if len(st.Predicate) == 0 {
		return Provenance{}, errors.New("SLSA provenance without predicate")
	}
	if err := json.Unmarshal(st.Predicate, &p); err != nil {
		return Provenance{}, fmt.Errorf("SLSA provenance: %w", err)
	}
	if p.BuildDefinition == nil {
		return Provenance{}, errors.New("SLSA provenance has no buildDefinition")
	}
	if p.RunDetails.Builder.ID == "" {
		return Provenance{}, errors.New("SLSA provenance has no runDetails.builder.id")
	}
	return Provenance{
		BuilderID:            p.RunDetails.Builder.ID,
		ResolvedDependencies: p.BuildDefinition.ResolvedDependencies,
		FinishedOn:           p.RunDetails.Metadata.FinishedOn,
	}, nil
}
