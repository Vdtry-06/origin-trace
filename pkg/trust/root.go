// Package trust loads a trust root (trust.json) and verifies DSSE envelopes
// against it.
//
// A trust root lists public keys by key ID, each trusted or revoked:
//
//	{"keys": [
//	  {"keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256",
//	   "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...", "status": "trusted"},
//	  {"keyid": "alice-2026", "algorithm": "ed25519", "public_key_pem": "...",
//	   "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"}]}
//
// A revoked key or identity may give a revocation_reason: compromised (the
// default) or rotated. Only rotated lets a policy accept signatures a
// verified timestamp places before revoked_at.
//
// identities lists the Sigstore certificate identities (keyless signing,
// e.g. GitHub Actions) that are trusted; see identity.go. This package
// checks raw public keys only: certificate chains, transparency logs and
// timestamps are verified by origin-trace-keyless, which uses the
// identities given here.
package trust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/textenc"
)

// Algorithm names a signature scheme a key is used with.
type Algorithm string

const (
	// ECDSAP256SHA256 is ECDSA over NIST P-256 with SHA-256.
	ECDSAP256SHA256 Algorithm = "ecdsa-p256-sha256"
	// Ed25519 is pure Ed25519.
	Ed25519 Algorithm = "ed25519"
)

// Status says whether signatures by a key are accepted.
type Status string

const (
	Trusted Status = "trusted"
	Revoked Status = "revoked"
)

// Key is one entry of the trust root.
type Key struct {
	KeyID        string    `json:"keyid"`
	Algorithm    Algorithm `json:"algorithm"`
	PublicKeyPEM string    `json:"public_key_pem"`
	Status       Status    `json:"status"`
	// RevokedAt (RFC 3339) is required when Status is revoked, forbidden otherwise.
	RevokedAt string `json:"revoked_at,omitempty"`
	// RevocationReason is compromised (default) or rotated; revoked keys only.
	RevocationReason Reason `json:"revocation_reason,omitempty"`
	// Scope limits what the key is trusted to attest; nil: everything.
	Scope *Scope `json:"scope,omitempty"`

	pub       any // *ecdsa.PublicKey or ed25519.PublicKey
	revokedAt time.Time
}

// Reason says why a key or identity was revoked.
type Reason string

const (
	// Compromised: the key or identity may have signed things its owner did
	// not; nothing it signed is accepted. The default.
	Compromised Reason = "compromised"
	// Rotated: retired in an orderly way. A policy may accept what it signed
	// before revoked_at, when a verified timestamp shows that.
	Rotated Reason = "rotated"
)

// RevocationTime returns when the key was revoked; ok is false for trusted keys.
func (k *Key) RevocationTime() (t time.Time, ok bool) {
	return k.revokedAt, k.Status == Revoked
}

// Version is the trust root format without scopes. The field is optional:
// a trust root without it is read as this version.
const Version = "origin-trace/trust/v0"

// VersionV1 is the format of a trust root in which a key or identity has a
// scope (RFC 0004). Releases before it refuse such a root by its version.
const VersionV1 = "origin-trace/trust/v1"

// Root is a validated trust root.
type Root struct {
	// Version is the format, Version or empty.
	Version    string     `json:"version,omitempty"`
	Keys       []Key      `json:"keys"`
	Identities []Identity `json:"identities,omitempty"`
	byID       map[string]int
	identByID  map[string]int
}

// Revocation returns when and why the key or identity named signer was
// revoked; ok is false when the root does not list signer as revoked. A
// revoked entry without a reason is compromised.
func (r *Root) Revocation(signer string) (at time.Time, reason Reason, ok bool) {
	if k, found := r.Key(signer); found && k.Status == Revoked {
		return k.revokedAt, k.reason(), true
	}
	if id, found := r.Identity(signer); found && id.Status == Revoked {
		return id.revokedAt, id.reason(), true
	}
	return time.Time{}, "", false
}

func (k *Key) reason() Reason {
	if k.RevocationReason == "" {
		return Compromised
	}
	return k.RevocationReason
}

// checkStatus validates status, revoked_at and revocation_reason, shared by
// keys and identities, and returns the revocation time.
func checkStatus(noun string, status Status, revokedAt string, reason Reason) (time.Time, error) {
	switch status {
	case Trusted:
		if revokedAt != "" {
			return time.Time{}, fmt.Errorf("revoked_at set on a trusted %s", noun)
		}
		if reason != "" {
			return time.Time{}, fmt.Errorf("revocation_reason set on a trusted %s", noun)
		}
		return time.Time{}, nil
	case Revoked:
		if revokedAt == "" {
			return time.Time{}, fmt.Errorf("revoked %s needs revoked_at", noun)
		}
		t, err := time.Parse(time.RFC3339, revokedAt)
		if err != nil {
			return time.Time{}, fmt.Errorf("revoked_at %q is not RFC 3339", revokedAt)
		}
		switch reason {
		case "", Compromised, Rotated:
		default:
			return time.Time{}, fmt.Errorf("unknown revocation_reason %q (want %s or %s); %s", reason, Compromised, Rotated, lineage.NewerHint)
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf("unknown status %q (want trusted or revoked); %s", status, lineage.NewerHint)
}

// Load reads and validates a trust root file.
func Load(path string) (*Root, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, err = textenc.Bytes(path, b); err != nil {
		return nil, err
	}
	r, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Parse decodes and validates a trust root, rejecting unknown fields.
func Parse(b []byte) (*Root, error) {
	var r Root
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse trust root: %w", lineage.UnknownField(err))
	}
	if r.Version != "" && r.Version != Version && r.Version != VersionV1 {
		return nil, fmt.Errorf("trust root format %q is not read by this release, which reads %s and %s; %s", r.Version, Version, VersionV1, lineage.NewerHint)
	}
	if r.HasScopes() && r.Version != VersionV1 {
		return nil, fmt.Errorf("trust root has scopes, so it must say \"version\": %q, which releases without scopes refuse instead of ignoring the scopes", VersionV1)
	}
	if len(r.Keys) == 0 && len(r.Identities) == 0 {
		return nil, fmt.Errorf("trust root has no keys and no identities")
	}
	r.byID = map[string]int{}
	for i := range r.Keys {
		k := &r.Keys[i]
		if k.KeyID == "" {
			return nil, fmt.Errorf("keys[%d]: empty keyid", i)
		}
		if _, dup := r.byID[k.KeyID]; dup {
			return nil, fmt.Errorf("key %q: duplicate keyid", k.KeyID)
		}
		r.byID[k.KeyID] = i
		if err := k.init(); err != nil {
			return nil, fmt.Errorf("key %q: %w", k.KeyID, err)
		}
		if k.Scope != nil {
			if err := k.Scope.init(); err != nil {
				return nil, fmt.Errorf("key %q: %w", k.KeyID, err)
			}
		}
	}
	r.identByID = map[string]int{}
	for i := range r.Identities {
		id := &r.Identities[i]
		if id.ID == "" {
			return nil, fmt.Errorf("identities[%d]: empty id", i)
		}
		if _, dup := r.identByID[id.ID]; dup {
			return nil, fmt.Errorf("identity %q: duplicate id", id.ID)
		}
		if _, dup := r.byID[id.ID]; dup {
			return nil, fmt.Errorf("identity %q: id is also a keyid; signers are named by either, so they must differ", id.ID)
		}
		r.identByID[id.ID] = i
		if err := id.init(); err != nil {
			return nil, fmt.Errorf("identity %q: %w", id.ID, err)
		}
		if id.Scope != nil {
			if err := id.Scope.init(); err != nil {
				return nil, fmt.Errorf("identity %q: %w", id.ID, err)
			}
		}
	}
	return &r, nil
}

func (k *Key) init() error {
	t, err := checkStatus("key", k.Status, k.RevokedAt, k.RevocationReason)
	if err != nil {
		return err
	}
	k.revokedAt = t
	block, _ := pem.Decode([]byte(k.PublicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return fmt.Errorf("public_key_pem is not a PEM \"PUBLIC KEY\" block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("public_key_pem: %w", err)
	}
	switch k.Algorithm {
	case ECDSAP256SHA256:
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok || ek.Curve != elliptic.P256() {
			return fmt.Errorf("algorithm %s needs an ECDSA P-256 public key, got %T", k.Algorithm, pub)
		}
		k.pub = ek
	case Ed25519:
		ek, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %s needs an Ed25519 public key, got %T", k.Algorithm, pub)
		}
		k.pub = ek
	default:
		return fmt.Errorf("unknown algorithm %q (want %s or %s); %s", k.Algorithm, ECDSAP256SHA256, Ed25519, lineage.NewerHint)
	}
	return nil
}

// KeyWarnings lists the keys of r that share a public key with an earlier
// one. A signature by that key verifies under each of their key IDs, and
// takes the best status among them: a trusted entry makes it valid whatever
// a revoked one says, and a revoked entry wins over an out_of_scope one. They
// are loaded anyway; one entry per public key says what is meant.
func (r *Root) KeyWarnings() []string {
	if r == nil {
		return nil
	}
	var w []string
	first := map[string]string{} // DER of the public key: the first key ID with it
	for i := range r.Keys {
		k := &r.Keys[i]
		der, err := x509.MarshalPKIXPublicKey(k.pub)
		if err != nil {
			continue
		}
		if id, ok := first[string(der)]; ok {
			w = append(w, fmt.Sprintf("keys %s and %s: the same public key: revoking one key ID does not revoke the key: a signature by it verifies under both and takes the better status of the two (valid, then revoked, then out_of_scope), so it stays valid wherever the other entry is trusted and covers the record; give each public key one entry", id, k.KeyID))
			continue
		}
		first[string(der)] = k.KeyID
	}
	return w
}

// Key returns the key with the given ID.
func (r *Root) Key(id string) (*Key, bool) {
	if r == nil {
		return nil, false
	}
	i, ok := r.byID[id]
	if !ok {
		return nil, false
	}
	return &r.Keys[i], true
}

// PublicKey returns the key's parsed public key (*ecdsa.PublicKey or
// ed25519.PublicKey), for verifiers outside this package.
func (k *Key) PublicKey() crypto.PublicKey { return k.pub }
