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
//	Sigstore bundle             https://github.com/sigstore/protobuf-specs/blob/v0.5.2/protos/sigstore_bundle.proto
//	                            (checked 2026-12-01; media types application/vnd.dev.sigstore.bundle.v0.3+json
//	                            and application/vnd.dev.sigstore.bundle+json;version=0.1|0.2|0.3; content is
//	                            dsseEnvelope or messageSignature; verificationMaterial is publicKey,
//	                            x509CertificateChain or certificate)
//	ResourceDescriptor annotations
//	                            (checked 2026-12-03, attestation main at 50bf01716982): "may be any
//	                            mapping from a field name to any JSON value"; names follow the
//	                            extension-field rule of spec/v1/README.md ("SHOULD avoid special
//	                            characters like . and $"). Only one is read:
//	                            originTrace_datasetVersion, an origin-trace convention (not SLSA or
//	                            in-toto), the version of a warehouse table a dependency names.
//	                            SLSA Provenance v1.0 does not require a digest on resolvedDependencies.
//	gh attestation download     writes one bundle per line (cli/cli v2.106.0,
//	                            pkg/cmd/attestation/download/metadata.go); the GitHub REST API
//	                            "list attestations" response holds them as attestations[].bundle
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
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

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
	// ScopeReason says why the statement is out_of_scope; set by Verify.
	ScopeReason string `json:"-"`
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
	// Keyless marks a statement from a Sigstore bundle signed with a
	// certificate (Fulcio, keyless): origin-trace cannot verify it, so
	// Verify records it as unverified whatever the trust root.
	Keyless bool `json:"-"`
	// Bundle is the Sigstore bundle the statement came from, as read (nil
	// otherwise), for origin-trace-keyless to verify.
	Bundle json.RawMessage `json:"-"`
}

// sigstoreBundleTypes are the Sigstore bundle media types this parser reads.
var sigstoreBundleTypes = map[string]bool{
	"application/vnd.dev.sigstore.bundle.v0.3+json":        true,
	"application/vnd.dev.sigstore.bundle+json;version=0.1": true,
	"application/vnd.dev.sigstore.bundle+json;version=0.2": true,
	"application/vnd.dev.sigstore.bundle+json;version=0.3": true,
}

type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		PublicKey *struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
		Certificate          json.RawMessage `json:"certificate"`
		X509CertificateChain json.RawMessage `json:"x509CertificateChain"`
	} `json:"verificationMaterial"`
	DSSEEnvelope     *envelope       `json:"dsseEnvelope"`
	MessageSignature json.RawMessage `json:"messageSignature"`
}

// ResourceDescriptor is an in-toto ResourceDescriptor (fields origin-trace uses).
type ResourceDescriptor struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
	// Annotations are kept raw; only DatasetVersionAnnotation is read.
	Annotations map[string]json.RawMessage `json:"annotations,omitempty"`
}

// DatasetVersionAnnotation is the annotation key that gives the version of
// the warehouse table a digest-less dependency names. It is an origin-trace
// convention, not part of SLSA or in-toto.
const DatasetVersionAnnotation = "originTrace_datasetVersion"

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
// Lines (an attestation bundle). Each value may be a DSSE envelope, a bare
// Statement, a Sigstore bundle (as gh attestation download writes them), or
// a GitHub API response with attestations[].bundle.
//
// Values that are not attestations, and DSSE envelopes with a non-in-toto
// payloadType, are ignored, as the bundle spec requires ("Consumers MUST ignore
// unrecognized lines"). A recognised attestation that is malformed (bad
// base64, wrong _type, subject without digest) is an error. Finding no
// attestation at all is an error.
//
// The values are read in order, then parsed in parallel; the error, if any,
// is the one for the first value that fails, as if they were parsed one by
// one.
func Parse(r io.Reader) ([]Statement, error) {
	dec := json.NewDecoder(r)
	var raws []json.RawMessage
	var readErr error
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = fmt.Errorf("attestation %d: %w", len(raws)+1, err)
			break
		}
		raws = append(raws, raw)
	}
	sts, errs := make([][]Statement, len(raws)), make([]error, len(raws))
	const chunk = 64
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), (len(raws)+chunk-1)/chunk) {
		wg.Go(func() {
			for {
				lo := int(next.Add(chunk)) - chunk
				if lo >= len(raws) {
					return
				}
				for i := lo; i < min(lo+chunk, len(raws)); i++ {
					sts[i], errs[i] = parseValue(raws[i])
				}
			}
		})
	}
	wg.Wait()
	var out []Statement
	for i := range raws {
		if errs[i] != nil {
			return nil, fmt.Errorf("attestation %d: %w", i+1, errs[i])
		}
		out = append(out, sts[i]...)
	}
	if readErr != nil {
		return nil, readErr
	}
	if len(out) == 0 {
		return nil, ErrNoAttestation
	}
	return out, nil
}

// parseValue reads one JSON value; it returns no statement for values that
// are not in-toto attestations.
func parseValue(raw json.RawMessage) ([]Statement, error) {
	var probe struct {
		PayloadType  *string           `json:"payloadType"`
		Type         *string           `json:"_type"`
		MediaType    *string           `json:"mediaType"`
		Attestations []json.RawMessage `json:"attestations"`
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, err
		}
	}
	switch {
	case probe.PayloadType != nil:
		var env envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("DSSE envelope: %w", err)
		}
		st, ok, err := fromEnvelope(env)
		if !ok || err != nil {
			return nil, err
		}
		return []Statement{st}, nil
	case probe.Type != nil:
		st, err := parseStatement(raw)
		if err != nil {
			return nil, err
		}
		st.Digest = RecordDigest(raw)
		return []Statement{st}, nil
	case probe.MediaType != nil && strings.HasPrefix(*probe.MediaType, "application/vnd.dev.sigstore.bundle"):
		st, ok, err := fromSigstoreBundle(raw)
		if !ok || err != nil {
			return nil, err
		}
		return []Statement{st}, nil
	case probe.Attestations != nil: // GitHub REST API: {"attestations":[{"bundle":{...}}]}
		var out []Statement
		for i, a := range probe.Attestations {
			var item struct {
				Bundle json.RawMessage `json:"bundle"`
			}
			if err := json.Unmarshal(a, &item); err != nil || item.Bundle == nil {
				continue
			}
			st, ok, err := fromSigstoreBundle(item.Bundle)
			if err != nil {
				return nil, fmt.Errorf("attestations[%d]: %w", i, err)
			}
			if ok {
				out = append(out, st)
			}
		}
		return out, nil
	}
	return nil, nil
}

// fromEnvelope decodes the statement in a DSSE envelope; ok is false for an
// envelope whose payload is not an in-toto statement.
func fromEnvelope(env envelope) (Statement, bool, error) {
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
}

// fromSigstoreBundle reads the DSSE envelope of a Sigstore bundle. A bundle
// with a message signature (no envelope) holds no attestation: ok is false.
// A bundle signed with a public key gives its hint as the signature's key ID
// (verifiable against the trust root); one signed with a certificate is
// marked Keyless.
func fromSigstoreBundle(raw json.RawMessage) (Statement, bool, error) {
	var b sigstoreBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return Statement{}, false, fmt.Errorf("Sigstore bundle: %w", err)
	}
	if !sigstoreBundleTypes[b.MediaType] {
		return Statement{}, false, fmt.Errorf("Sigstore bundle media type %q is not supported", b.MediaType)
	}
	if b.DSSEEnvelope == nil {
		if b.MessageSignature == nil {
			return Statement{}, false, errors.New("Sigstore bundle has neither dsseEnvelope nor messageSignature")
		}
		return Statement{}, false, nil
	}
	vm := b.VerificationMaterial
	keyless := vm.Certificate != nil || vm.X509CertificateChain != nil
	if !keyless && vm.PublicKey == nil {
		return Statement{}, false, errors.New("Sigstore bundle has no verificationMaterial")
	}
	env := *b.DSSEEnvelope
	if vm.PublicKey != nil && vm.PublicKey.Hint != "" {
		sigs := make([]trust.Signature, len(env.Signatures))
		copy(sigs, env.Signatures)
		for i := range sigs {
			if sigs[i].KeyID == "" {
				sigs[i].KeyID = vm.PublicKey.Hint
			}
		}
		env.Signatures = sigs
	}
	st, ok, err := fromEnvelope(env)
	if !ok || err != nil {
		return Statement{}, ok, err
	}
	st.Keyless = keyless
	st.Bundle = append(json.RawMessage(nil), raw...)
	return st, true, nil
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
