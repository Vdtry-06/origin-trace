package trust

// DSSE signature verification.
//
// Specification: DSSE v1.0.2 (May 10, 2024)
//
//	https://github.com/secure-systems-lab/dsse/blob/master/protocol.md
//	https://github.com/secure-systems-lab/dsse/blob/master/envelope.md
//
// PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, where
// LEN is the ASCII decimal byte length without leading zeros, and body is the
// base64-decoded payload. Signatures are over PAE(UTF8(payloadType), payload).
//
// The signature format is left to signer and verifier. ECDSA signatures are
// accepted both as raw r||s (64 bytes, as in the DSSE reference
// implementation) and as ASN.1 DER (as produced by cosign / Sigstore).
//
// keyid is an unauthenticated hint ("MUST NOT be used for security
// decisions"): it only orders which keys are tried first. Every key in the
// root is tried, and the key that actually verifies decides the outcome.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"math/big"
	"strconv"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// PAE returns the DSSE v1 Pre-Authentication Encoding of payloadType and payload.
func PAE(payloadType string, payload []byte) []byte {
	t := []byte(payloadType)
	n := 32 + len(t)
	if len(payload) <= math.MaxInt-n { // capacity hint only
		n += len(payload)
	}
	out := make([]byte, 0, n)
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(t)), 10)
	out = append(out, ' ')
	out = append(out, t...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	return append(out, payload...)
}

// Signature is one DSSE signature as it appears in the envelope.
type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"` // base64, standard or URL-safe
}

// Result is the outcome of verifying an envelope.
type Result struct {
	Status lineage.Verification
	// KeyID is the trust-root key that verified the signature (valid,
	// revoked_key), or the key ID the envelope claims (invalid_signature,
	// unknown_key; may be empty).
	KeyID string
	// Reason says why a key that verified the signature is not trusted for
	// the record (out_of_scope).
	Reason string
}

// Rank orders outcomes for envelopes with several signatures: valid >
// valid_at_signing_revoked_now > revoked_key > out_of_scope >
// invalid_signature > identity_mismatch > unknown_key > unsigned > any other.
// Only origin-trace-keyless gives the second and the sixth.
// The two results that keep an influence measurement from clearing under
// require_verified rank above those that do not (RFC 0004 §2), and a
// revoked key that also signed is the one recorded, so that key_revoked
// finds the evidence.
func Rank(v lineage.Verification) int {
	switch v {
	case lineage.SignatureValid:
		return 8
	case lineage.ValidAtSigningRevokedNow:
		return 7
	case lineage.RevokedKey:
		return 6
	case lineage.OutOfScope:
		return 5
	case lineage.InvalidSignature:
		return 4
	case lineage.IdentityMismatch:
		return 3
	case lineage.UnknownKey:
		return 2
	case lineage.Unsigned:
		return 1
	}
	return 0
}

// Verify checks the signatures of a DSSE envelope over payload (the decoded
// bytes) and returns the best outcome among them. An envelope without
// signatures is unsigned. A nil root verifies nothing: the result is unverified.
func (r *Root) Verify(payloadType string, payload []byte, sigs []Signature) Result {
	return r.VerifyClaim(payloadType, payload, sigs, nil)
}

// VerifyClaim is Verify, with the scope of each verifying key checked
// against claim (nil: no check). A signature by a trusted key whose scope
// does not cover the claim is out_of_scope; another signature, by a key
// whose scope covers it, still makes the envelope valid.
func (r *Root) VerifyClaim(payloadType string, payload []byte, sigs []Signature, claim *Claim) Result {
	if r == nil {
		return Result{Status: lineage.Unverified, KeyID: firstHint(sigs)}
	}
	if len(sigs) == 0 {
		return Result{Status: lineage.Unsigned}
	}
	msg := PAE(payloadType, payload)
	best := Result{}
	for _, s := range sigs {
		res := r.verifyOne(msg, s, claim)
		if Rank(res.Status) > Rank(best.Status) {
			best = res
		}
	}
	return best
}

// VerifyEach checks every signature of an envelope with every key of the
// root and returns every outcome: for each signature, one for each key that
// verifies it, with that key's own status, or, when none does,
// invalid_signature or unknown_key with the key ID the signature claims.
// VerifyClaim names one key only; a record that several keys signed has to
// be found by a revocation of any of them.
func (r *Root) VerifyEach(payloadType string, payload []byte, sigs []Signature, claim *Claim) []Result {
	if r == nil {
		return []Result{{Status: lineage.Unverified, KeyID: firstHint(sigs)}}
	}
	if len(sigs) == 0 {
		return []Result{{Status: lineage.Unsigned}}
	}
	msg := PAE(payloadType, payload)
	var out []Result
	for _, s := range sigs {
		n := len(out)
		if raw, err := decodeBase64(s.Sig); err == nil {
			for i := range r.Keys {
				k := &r.Keys[i]
				if !k.verify(msg, raw) {
					continue
				}
				res := Result{Status: lineage.SignatureValid, KeyID: k.KeyID}
				if k.Status != Trusted {
					res.Status = lineage.RevokedKey
				}
				if claim != nil {
					if why := r.OutOfScope(k.KeyID, *claim); why != "" {
						res.Status, res.Reason = lineage.OutOfScope, why
					}
				}
				out = append(out, res)
			}
		}
		if len(out) > n {
			continue
		}
		res := Result{Status: lineage.UnknownKey, KeyID: s.KeyID}
		if _, known := r.Key(s.KeyID); known {
			res.Status = lineage.InvalidSignature
		}
		out = append(out, res)
	}
	return out
}

func (r *Root) verifyOne(msg []byte, s Signature, claim *Claim) Result {
	raw, err := decodeBase64(s.Sig)
	if err == nil {
		var revoked string
		var out *Result
		for _, k := range r.ordered(s.KeyID) {
			if !k.verify(msg, raw) {
				continue
			}
			if k.Status == Trusted {
				if claim != nil {
					if why := r.OutOfScope(k.KeyID, *claim); why != "" {
						if out == nil {
							out = &Result{Status: lineage.OutOfScope, KeyID: k.KeyID, Reason: why}
						}
						continue
					}
				}
				return Result{Status: lineage.SignatureValid, KeyID: k.KeyID}
			}
			// A revoked key is checked against its scope too: a record it
			// was never trusted for must not count as signed before the
			// revocation either.
			if claim != nil {
				if why := r.OutOfScope(k.KeyID, *claim); why != "" {
					if out == nil {
						out = &Result{Status: lineage.OutOfScope, KeyID: k.KeyID, Reason: why}
					}
					continue
				}
			}
			if revoked == "" {
				revoked = k.KeyID
			}
		}
		// One signature that several keys of the root verify (one public
		// key under two key IDs): the best status, as for an envelope's
		// signatures (Rank).
		if revoked != "" {
			return Result{Status: lineage.RevokedKey, KeyID: revoked}
		}
		if out != nil {
			return *out
		}
	}
	if _, known := r.Key(s.KeyID); known {
		return Result{Status: lineage.InvalidSignature, KeyID: s.KeyID}
	}
	return Result{Status: lineage.UnknownKey, KeyID: s.KeyID}
}

// ordered returns every key, the one named by hint first.
func (r *Root) ordered(hint string) []*Key {
	out := make([]*Key, 0, len(r.Keys))
	if k, ok := r.Key(hint); ok {
		out = append(out, k)
	}
	for i := range r.Keys {
		if r.Keys[i].KeyID != hint {
			out = append(out, &r.Keys[i])
		}
	}
	return out
}

func (k *Key) verify(msg, sig []byte) bool {
	switch pub := k.pub.(type) {
	case ed25519.PublicKey:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if ecdsa.VerifyASN1(pub, h[:], sig) {
			return true
		}
		if len(sig) == 64 {
			rr := new(big.Int).SetBytes(sig[:32])
			ss := new(big.Int).SetBytes(sig[32:])
			return ecdsa.Verify(pub, h[:], rr, ss)
		}
	}
	return false
}

func firstHint(sigs []Signature) string {
	for _, s := range sigs {
		if s.KeyID != "" {
			return s.KeyID
		}
	}
	return ""
}

// decodeBase64 accepts standard and URL-safe encodings, padded or not
// (DSSE: verifiers "MUST accept either").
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
