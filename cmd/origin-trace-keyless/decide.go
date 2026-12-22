package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// checked is what the cryptographic check of one bundle established, before
// any identity or revocation is considered.
type checked struct {
	// Err is why the signature, certificate chain, transparency log entry
	// or timestamp did not verify; nil when they did.
	Err error
	// NoTimestamp: the bundle carries no timestamp that could be verified
	// (no transparency log entry with an inclusion promise, no RFC 3161
	// timestamp). For a keyless bundle this alone makes it unverifiable.
	NoTimestamp bool
	// Keyless: signed with a Fulcio certificate; Cert is its identity.
	Keyless bool
	Cert    trust.CertIdentity
	// KeyHint names the trust-root key of a bundle signed with a key.
	KeyHint string
	// Timestamps are the verified signing times (transparency log or TSA).
	Timestamps []time.Time
	// Claim is what the signed statement says about itself, for the scope
	// the trust root gives the signer (RFC 0004). A statement that cannot
	// be read gives the zero claim, which no scope covers.
	Claim trust.Claim
}

// decide answers the three questions separately and summarizes them:
//  1. does the signature verify (checks.signature);
//  2. is the signer trusted by the trust root (checks.identity);
//  3. was it signed before any revocation, by a verified timestamp
//     (signed_at; claimed_at never counts).
//
// A signer whose scope does not cover the statement gives out_of_scope,
// with checks.identity trusted or revoked: the identity matched, but is not
// trusted for this record. For a revoked signer this comes before the
// signing time, so that a record out of scope is never
// valid_at_signing_revoked_now.
func decide(c checked, root *trust.Root) reverify.Outcome {
	if c.Err != nil {
		o := reverify.Outcome{Status: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckInvalid},
			Reason: "signature check failed: " + c.Err.Error()}
		if c.Keyless && c.NoTimestamp {
			o.Checks.Signature = lineage.CheckNoTimestamp
			o.Reason = "keyless signature without a verified timestamp: its short-lived certificate cannot be checked at any time"
		}
		if !c.Keyless {
			if _, known := root.Key(c.KeyHint); !known {
				return reverify.Outcome{Status: lineage.UnknownKey, Reason: fmt.Sprintf("key %q is not in the trust root", c.KeyHint)}
			}
		}
		return o
	}
	signedAt, at := latest(c.Timestamps)
	o := reverify.Outcome{Checks: &lineage.Checks{Signature: lineage.CheckValid}, SignedAt: signedAt}
	var signer string
	var status trust.Status
	var revokedAt time.Time
	if c.Keyless {
		id, why := root.MatchIdentity(c.Cert)
		if id == nil {
			o.Status, o.Checks.Identity = lineage.IdentityMismatch, lineage.CheckUntrusted
			o.Reason = fmt.Sprintf("certificate identity %s matches no trusted identity: %s", c.Cert.SAN, strings.Join(why, "; "))
			return o
		}
		signer, status = id.ID, id.Status
		revokedAt, _ = id.RevocationTime()
	} else {
		k, ok := root.Key(c.KeyHint)
		if !ok {
			return reverify.Outcome{Status: lineage.UnknownKey, Reason: fmt.Sprintf("key %q is not in the trust root", c.KeyHint)}
		}
		signer, status = k.KeyID, k.Status
		revokedAt, _ = k.RevocationTime()
	}
	o.Signer = signer
	if status == trust.Trusted {
		o.Status, o.Checks.Identity = lineage.SignatureValid, lineage.CheckTrusted
		if why := root.OutOfScope(signer, c.Claim); why != "" {
			o.Status, o.Reason = lineage.OutOfScope, why
		}
		return o
	}
	o.Checks.Identity = lineage.CheckRevoked
	// A revoked signer is checked against its scope too, before the signing
	// time: a record outside the scope does not become
	// valid_at_signing_revoked_now, which a policy may accept as valid.
	if why := root.OutOfScope(signer, c.Claim); why != "" {
		o.Status, o.Reason = lineage.OutOfScope, why
		return o
	}
	if signedAt != "" && at.Before(revokedAt) {
		o.Status = lineage.ValidAtSigningRevokedNow
		o.Reason = fmt.Sprintf("%s was revoked at %s; signed at %s by a verified timestamp", signer, revokedAt.UTC().Format(time.RFC3339), signedAt)
		return o
	}
	o.Status = lineage.RevokedKey
	if signedAt == "" {
		o.Reason = fmt.Sprintf("%s is revoked and no verified timestamp shows when it signed", signer)
	} else {
		o.Reason = fmt.Sprintf("%s was revoked at %s; signed at %s, not before", signer, revokedAt.UTC().Format(time.RFC3339), signedAt)
	}
	return o
}

// latest returns the latest of ts, rounded up to a whole second, as RFC 3339
// (UTC) and as a time; "" when there is none. With several timestamps the
// latest is used, so that a signature counts as made before a revocation
// only if every verified time says so. Rounding up keeps the stored value,
// which analysis compares again, from ever being earlier than the truth.
func latest(ts []time.Time) (string, time.Time) {
	var max time.Time
	for _, t := range ts {
		if t.After(max) {
			max = t
		}
	}
	if max.IsZero() {
		return "", max
	}
	if r := max.Truncate(time.Second); !r.Equal(max) {
		max = r.Add(time.Second)
	}
	return max.UTC().Format(time.RFC3339), max
}
