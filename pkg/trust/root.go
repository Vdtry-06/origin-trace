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
// Only raw public keys are supported. X.509 certificate chains, Sigstore
// (Fulcio/Rekor) and transparency-log timestamps are not checked.
package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"time"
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

	pub       any // *ecdsa.PublicKey or ed25519.PublicKey
	revokedAt time.Time
}

// RevocationTime returns when the key was revoked; ok is false for trusted keys.
func (k *Key) RevocationTime() (t time.Time, ok bool) {
	return k.revokedAt, k.Status == Revoked
}

// Root is a validated trust root.
type Root struct {
	Keys []Key `json:"keys"`
	byID map[string]int
}

// Load reads and validates a trust root file.
func Load(path string) (*Root, error) {
	b, err := os.ReadFile(path)
	if err != nil {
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
		return nil, fmt.Errorf("parse trust root: %w", err)
	}
	if len(r.Keys) == 0 {
		return nil, fmt.Errorf("trust root has no keys")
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
	}
	return &r, nil
}

func (k *Key) init() error {
	switch k.Status {
	case Trusted:
		if k.RevokedAt != "" {
			return fmt.Errorf("revoked_at set on a trusted key")
		}
	case Revoked:
		if k.RevokedAt == "" {
			return fmt.Errorf("revoked key needs revoked_at")
		}
		t, err := time.Parse(time.RFC3339, k.RevokedAt)
		if err != nil {
			return fmt.Errorf("revoked_at %q is not RFC 3339", k.RevokedAt)
		}
		k.revokedAt = t
	default:
		return fmt.Errorf("unknown status %q (want trusted or revoked)", k.Status)
	}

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
		return fmt.Errorf("unknown algorithm %q (want %s or %s)", k.Algorithm, ECDSAP256SHA256, Ed25519)
	}
	return nil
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
