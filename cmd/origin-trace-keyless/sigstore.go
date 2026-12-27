package main

// Verifying Sigstore bundles with sigstore-go.
//
// Sources, read 2026-12-03 (sigstore-go: 2026-12-27):
//   - sigstore-go v1.4.2 (https://github.com/sigstore/sigstore-go/tree/v1.4.2):
//     pkg/verify/signed_entity.go (Verifier, policies, VerificationResult),
//     pkg/verify/certificate.go (the chain is checked at each verified
//     timestamp, not at the current time), pkg/verify/tlog.go (a Rekor v1
//     integrated time counts only with an inclusion promise; Rekor v2 entries
//     have none, so they need an RFC 3161 timestamp), pkg/verify/tsa.go,
//     pkg/root/trusted_root.go and trusted_material.go, docs/verification.md.
//   - gh attestation verify, cli/cli v2.106.0,
//     pkg/cmd/attestation/verification/sigstore.go: the public-good instance
//     is verified with SCTs, a transparency log entry and an observer
//     timestamp; GitHub's own instance (no transparency log) with RFC 3161
//     timestamps. The options below follow from what each trusted root holds.
//   - Sigstore trusted root, protobuf-specs v0.5.2,
//     protos/sigstore_trustroot.proto: a timestamp must fall within both an
//     instance's valid_for range and its certificate chain.
//
// sigstore-go answers the first question, whether the signature verifies,
// with its identity check turned off (WithoutIdentitiesUnsafe): identities
// are matched afterwards against the trust root, so that a signature that
// verifies but whose identity is not trusted is reported as such.

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/textenc"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// instance is one Sigstore deployment the verifier trusts.
type instance struct {
	tr root.TrustedMaterial
	// material adds the trust root's keys, for bundles signed with a key.
	material root.TrustedMaterial
}

// sigstoreVerifier implements reverify.SigstoreVerifier.
type sigstoreVerifier struct {
	instances []instance
	trust     *trust.Root
}

// loadTrustedRoots reads a trusted_root.json, or the JSON Lines that
// gh attestation trusted-root prints (one trusted root per line).
func loadTrustedRoots(path string) ([]*root.TrustedRoot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, err = textenc.Bytes(path, b); err != nil {
		return nil, err
	}
	var out []*root.TrustedRoot
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		tr, err := root.NewTrustedRootFromJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: trusted root %d: %w", path, len(out)+1, err)
		}
		out = append(out, tr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no trusted root", path)
	}
	return out, nil
}

// fetchPublicGood fetches the public-good trusted root over TUF, with the
// TUF root embedded in sigstore-go.
func fetchPublicGood(cacheDir string) (*root.TrustedRoot, error) {
	opts := tuf.DefaultOptions()
	if cacheDir != "" {
		opts = opts.WithCachePath(cacheDir)
	}
	return root.FetchTrustedRootWithOptions(opts)
}

// keyVerifiers exposes the trust root's keys to sigstore-go, with no
// validity window: revocation is decided afterwards, from the verified
// timestamps, so that a signature made before revoked_at can be told apart.
func keyVerifiers(t *trust.Root) (root.TrustedMaterial, error) {
	byID := map[string]root.TimeConstrainedVerifier{}
	for i := range t.Keys {
		k := &t.Keys[i]
		hash := crypto.SHA256
		if k.Algorithm == trust.Ed25519 {
			hash = crypto.Hash(0)
		}
		v, err := signature.LoadVerifier(k.PublicKey(), hash)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k.KeyID, err)
		}
		byID[k.KeyID] = root.NewExpiringKey(v, time.Time{}, time.Time{})
	}
	return root.NewTrustedPublicKeyMaterial(func(id string) (root.TimeConstrainedVerifier, error) {
		if v, ok := byID[id]; ok {
			return v, nil
		}
		return nil, fmt.Errorf("key %q is not in the trust root", id)
	}), nil
}

func newSigstoreVerifier(trs []root.TrustedMaterial, t *trust.Root) (*sigstoreVerifier, error) {
	keys, err := keyVerifiers(t)
	if err != nil {
		return nil, err
	}
	v := &sigstoreVerifier{trust: t}
	for _, tr := range trs {
		v.instances = append(v.instances, instance{tr: tr, material: root.TrustedMaterialCollection{tr, keys}})
	}
	return v, nil
}

// rawBundle holds the parts of a bundle read before sigstore-go parses it.
type rawBundle struct {
	VerificationMaterial struct {
		PublicKey *struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
		Certificate          json.RawMessage `json:"certificate"`
		X509CertificateChain json.RawMessage `json:"x509CertificateChain"`
		TlogEntries          []struct {
			IntegratedTime   json.RawMessage `json:"integratedTime"`
			InclusionPromise json.RawMessage `json:"inclusionPromise"`
		} `json:"tlogEntries"`
		TimestampVerificationData struct {
			RFC3161Timestamps []json.RawMessage `json:"rfc3161Timestamps"`
		} `json:"timestampVerificationData"`
	} `json:"verificationMaterial"`
}

// timeSources says whether the bundle carries a timestamp that could be
// verified: a log entry with an integrated time and an inclusion promise,
// or an RFC 3161 timestamp; and whether it has log entries at all.
func (b rawBundle) timeSources() (hasTimestamp, hasTlog bool) {
	vm := b.VerificationMaterial
	hasTlog = len(vm.TlogEntries) > 0
	for _, e := range vm.TlogEntries {
		t := strings.Trim(string(e.IntegratedTime), `"`)
		if t != "" && t != "0" && t != "null" && len(e.InclusionPromise) > 0 && string(e.InclusionPromise) != "null" {
			hasTimestamp = true
		}
	}
	return hasTimestamp || len(vm.TimestampVerificationData.RFC3161Timestamps) > 0, hasTlog
}

// options are the verifier options for a bundle, from what the trusted root
// holds and what the bundle carries.
func options(tr root.TrustedMaterial, keyless, hasTimestamp, hasTlog bool) []verify.VerifierOption {
	if !keyless && !hasTimestamp {
		// A key signature without a timestamp verifies, but gives no
		// signing time: it never counts as signed before a revocation.
		return []verify.VerifierOption{verify.WithNoObserverTimestamps()}
	}
	opts := []verify.VerifierOption{verify.WithObserverTimestamps(1)}
	if keyless && len(tr.CTLogs()) > 0 {
		opts = append(opts, verify.WithSignedCertificateTimestamps(1))
	}
	if len(tr.RekorLogs()) > 0 && (keyless || hasTlog) {
		opts = append(opts, verify.WithTransparencyLog(1))
	}
	return opts
}

// check verifies the bundle's signature, certificate chain, log entry and
// timestamps; it does not judge identity or revocation.
func (v *sigstoreVerifier) check(raw []byte, toDigest string) checked {
	var rb rawBundle
	if err := json.Unmarshal(raw, &rb); err != nil {
		return checked{Err: err}
	}
	vm := rb.VerificationMaterial
	c := checked{Keyless: vm.Certificate != nil || vm.X509CertificateChain != nil}
	if vm.PublicKey != nil {
		c.KeyHint = vm.PublicKey.Hint
	}
	hasTimestamp, hasTlog := rb.timeSources()
	c.NoTimestamp = !hasTimestamp
	var b bundle.Bundle
	if err := b.UnmarshalJSON(withoutSigKeyIDs(raw)); err != nil {
		c.Err = fmt.Errorf("Sigstore bundle: %w", err)
		return c
	}
	artifact := verify.WithoutArtifactUnsafe()
	if alg, hx, ok := strings.Cut(toDigest, ":"); ok {
		d, err := hex.DecodeString(hx)
		if err != nil {
			c.Err = fmt.Errorf("digest %q: %w", toDigest, err)
			return c
		}
		artifact = verify.WithArtifactDigest(alg, d)
	}
	identity := verify.WithKey()
	if c.Keyless {
		identity = verify.WithoutIdentitiesUnsafe()
	}
	var errs []string
	for _, in := range v.instances {
		sev, err := verify.NewVerifier(in.material, options(in.tr, c.Keyless, hasTimestamp, hasTlog)...)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		res, err := sev.Verify(&b, verify.NewPolicy(artifact, identity))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for _, ts := range res.VerifiedTimestamps {
			c.Timestamps = append(c.Timestamps, ts.Timestamp)
		}
		if c.Keyless && res.Signature != nil && res.Signature.Certificate != nil {
			s := res.Signature.Certificate
			c.Cert = trust.CertIdentity{
				SAN:                     s.SubjectAlternativeName,
				Issuer:                  s.Issuer,
				SourceRepositoryURI:     s.SourceRepositoryURI,
				SourceRepositoryID:      s.SourceRepositoryIdentifier,
				SourceRepositoryOwnerID: s.SourceRepositoryOwnerIdentifier,
				SourceRepositoryRef:     s.SourceRepositoryRef,
				RunnerEnvironment:       s.RunnerEnvironment,
			}
		}
		return c
	}
	c.Err = errors.New(strings.Join(uniq(errs), "; "))
	return c
}

func uniq(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// withoutSigKeyIDs returns raw without the keyid of its DSSE signatures.
// sigstore-go picks the key by the bundle's public key hint, then gives the
// DSSE verifier no key ID, so the verifier uses the SHA-256 of the public
// key, and skips a signature whose keyid differs: a bundle whose signature
// names its key ("keyid":"ci", with hint "ci") failed to verify, where
// origin-trace import, which takes keyid as a hint, verifies it. The keyid
// is not signed (DSSE: PAE covers the payload type and body only), and a
// log entry is matched by payload hash and signature bytes, so leaving it
// out changes neither. Other fields keep their bytes; raw is returned as
// is when it does not have that shape.
func withoutSigKeyIDs(raw []byte) []byte {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top["dsseEnvelope"] == nil {
		return raw
	}
	var env map[string]json.RawMessage
	var sigs []map[string]json.RawMessage
	if json.Unmarshal(top["dsseEnvelope"], &env) != nil || json.Unmarshal(env["signatures"], &sigs) != nil {
		return raw
	}
	changed := false
	for _, s := range sigs {
		if _, ok := s["keyid"]; ok {
			delete(s, "keyid")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	var err error
	if env["signatures"], err = json.Marshal(sigs); err != nil {
		return raw
	}
	if top["dsseEnvelope"], err = json.Marshal(env); err != nil {
		return raw
	}
	out, err := json.Marshal(top)
	if err != nil {
		return raw
	}
	return out
}

// VerifyBundle implements reverify.SigstoreVerifier.
func (v *sigstoreVerifier) VerifyBundle(raw []byte, _ lineage.Evidence, toDigest string) reverify.Outcome {
	c := v.check(raw, toDigest)
	c.Claim = bundleClaim(raw)
	return decide(c, v.trust)
}

// bundleClaim is what the statement in a bundle says about itself (see
// intoto.Claim); the zero claim when the bundle does not hold exactly one
// statement.
func bundleClaim(raw []byte) trust.Claim {
	sts, err := intoto.Parse(bytes.NewReader(raw))
	if err != nil || len(sts) != 1 {
		return trust.Claim{}
	}
	return intoto.Claim(sts[0])
}
