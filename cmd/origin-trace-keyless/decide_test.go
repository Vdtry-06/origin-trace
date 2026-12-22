package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

func TestLatestRoundsUp(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if s, _ := latest(nil); s != "" {
		t.Fatalf("no timestamp: %q", s)
	}
	s, tm := latest([]time.Time{at("2026-12-02T03:16:30Z"), at("2026-12-02T03:16:31.2+00:00"), at("2026-12-02T03:16:29Z")})
	if s != "2026-12-02T03:16:32Z" || !tm.Equal(at("2026-12-02T03:16:32Z")) {
		t.Fatalf("got %s", s)
	}
	if s, _ := latest([]time.Time{at("2026-12-02T05:16:30+02:00")}); s != "2026-12-02T03:16:30Z" {
		t.Fatalf("not UTC: %s", s)
	}
}

// A signing time with a fraction of a second just before revoked_at is
// rounded up, so it does not count as before: the stored second would.
func TestRevokedWithinTheSecond(t *testing.T) {
	r, err := trust.Parse([]byte(`{"identities":[{"id":"w","issuer":"https://i","source_repository":"https://github.com/o/r",
	 "ref":"refs/heads/main","status":"revoked","revoked_at":"2026-12-02T03:16:31Z","revocation_reason":"rotated"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cert := trust.CertIdentity{SAN: "https://github.com/o/r/.github/workflows/a.yml@refs/heads/main", Issuer: "https://i",
		SourceRepositoryURI: "https://github.com/o/r", SourceRepositoryRef: "refs/heads/main"}
	ts := time.Date(2026, 12, 2, 3, 16, 30, 500_000_000, time.UTC)
	o := decide(checked{Keyless: true, Cert: cert, Timestamps: []time.Time{ts}}, r)
	if o.Status != lineage.RevokedKey || o.SignedAt != "2026-12-02T03:16:31Z" {
		t.Fatalf("got %+v", o)
	}
	o = decide(checked{Keyless: true, Cert: cert, Timestamps: []time.Time{ts.Add(-time.Second)}}, r)
	if o.Status != lineage.ValidAtSigningRevokedNow || o.Signer != "w" {
		t.Fatalf("got %+v", o)
	}
	o = decide(checked{Keyless: true, NoTimestamp: true, Err: errors.New("threshold not met")}, r)
	if o.Status != lineage.InvalidSignature || o.Checks.Signature != lineage.CheckNoTimestamp || o.Signer != "" {
		t.Fatalf("got %+v", o)
	}
}

// The reviewer's scenarios: several identities match one certificate.
func TestOverlappingIdentities(t *testing.T) {
	cert := trust.CertIdentity{SAN: "https://github.com/o/r/.github/workflows/release.yml@refs/tags/v1", Issuer: "https://i",
		SourceRepositoryURI: "https://github.com/o/r", SourceRepositoryRef: "refs/tags/v1"}
	signed := []time.Time{time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		name, root string
		signer     string
		want       lineage.Verification
	}{
		// A: a broad trusted identity and a narrower compromised one.
		{"A", `{"identities":[
		  {"id":"any","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*","status":"trusted"},
		  {"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*",
		   "signer_workflow":"o/r/.github/workflows/release.yml","status":"revoked","revoked_at":"2026-11-01T00:00:00Z","revocation_reason":"compromised"}]}`,
			"release", lineage.RevokedKey},
		// B: rotated on 12-01 (would allow the exception for 11-15), compromised on 11-01.
		{"B", `{"identities":[
		  {"id":"rotated","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*",
		   "status":"revoked","revoked_at":"2026-12-01T00:00:00Z","revocation_reason":"rotated"},
		  {"id":"compromised","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*",
		   "status":"revoked","revoked_at":"2026-11-01T00:00:00Z","revocation_reason":"compromised"}]}`,
			"compromised", lineage.RevokedKey},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := trust.Parse([]byte(c.root))
			if err != nil {
				t.Fatal(err)
			}
			o := decide(checked{Keyless: true, Cert: cert, Timestamps: signed}, r)
			if o.Status != c.want || o.Signer != c.signer || o.Checks.Identity != lineage.CheckRevoked {
				t.Fatalf("got %+v %+v, want %s by %s", o, o.Checks, c.want, c.signer)
			}
		})
	}
}

// The review's scenario for revoked identities: the compromised entry was
// copied from the trusted one it replaces (deny_self_hosted_runners, a tag
// ref), and a broad trusted identity still covers the repository. An
// attacker who signs from a self-hosted runner, or from another branch, must
// not get valid.
func TestCompromisedCopyOfTrustedEntry(t *testing.T) {
	const any = `{"id":"any","issuer":"https://i","source_repository":"https://github.com/o/r","source_repository_id":"1","ref":".*","status":"trusted"}`
	copied := func(ref string) string {
		return `{"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","source_repository_id":"1",
		 "signer_workflow":"o/r/.github/workflows/release.yml","ref":"` + ref + `","deny_self_hosted_runners":true,
		 "status":"revoked","revoked_at":"2026-11-01T00:00:00Z","revocation_reason":"compromised"}`
	}
	cert := func(ref, runner string) trust.CertIdentity {
		return trust.CertIdentity{SAN: "https://github.com/o/r/.github/workflows/release.yml@" + ref, Issuer: "https://i",
			SourceRepositoryURI: "https://github.com/o/r", SourceRepositoryID: "1", SourceRepositoryRef: ref, RunnerEnvironment: runner}
	}
	signed := []time.Time{time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		name, ref string // ref of the compromised entry
		cert      trust.CertIdentity
	}{
		{"self-hosted runner", "refs/tags/v.*", cert("refs/tags/v9.9.9", "self-hosted")},
		{"another branch, compromised entry for every ref", ".*", cert("refs/heads/evil", trust.GitHubHosted)},
		{"another branch on a self-hosted runner", ".*", cert("refs/heads/evil", "self-hosted")},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := trust.Parse([]byte(`{"identities":[` + any + `,` + copied(c.ref) + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			o := decide(checked{Keyless: true, Cert: c.cert, Timestamps: signed}, r)
			if o.Status != lineage.RevokedKey || o.Signer != "release" {
				t.Fatalf("got %+v", o)
			}
		})
	}
}

// A trusted identity whose scope does not cover the statement gives
// out_of_scope with the reason; one whose scope covers it gives valid. A
// scope with subjects is refused when the trust root is loaded (RFC 0004:
// deferred), here as in origin-trace.
func TestDecideScope(t *testing.T) {
	const root = `{"version":"origin-trace/trust/v1","identities":[{"id":"w","issuer":"https://i","source_repository":"https://github.com/o/r",
	 "ref":"refs/heads/main","status":"trusted","scope":%s}]}`
	_, err := trust.Parse([]byte(fmt.Sprintf(root, `{"builders":["https://ci.example/runner"],"subjects":["models/*"]}`)))
	if want := `identity "w": scope: subjects is not supported in this release: a subject name does not bind the artifact; see RFC 0004`; err == nil || err.Error() != want {
		t.Fatalf("subjects: %v, want %s", err, want)
	}
	r, err := trust.Parse([]byte(fmt.Sprintf(root, `{"builders":["https://ci.example/runner"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	cert := trust.CertIdentity{SAN: "https://github.com/o/r/.github/workflows/a.yml@refs/heads/main", Issuer: "https://i",
		SourceRepositoryURI: "https://github.com/o/r", SourceRepositoryRef: "refs/heads/main"}
	in := trust.Claim{Builder: "https://ci.example/runner", Subjects: []string{"models/m.safetensors"}}
	o := decide(checked{Keyless: true, Cert: cert, Claim: in}, r)
	if o.Status != lineage.SignatureValid || o.Signer != "w" {
		t.Fatalf("in scope: %+v", o)
	}
	out := trust.Claim{Builder: "https://other.example/runner", Subjects: []string{"models/m.safetensors"}}
	o = decide(checked{Keyless: true, Cert: cert, Claim: out}, r)
	if o.Status != lineage.OutOfScope || o.Signer != "w" || o.Checks.Identity != lineage.CheckTrusted ||
		o.Reason != "w is trusted for builders https://ci.example/runner, not https://other.example/runner" {
		t.Fatalf("out of scope: %+v", o)
	}
	// An unreadable statement gives the zero claim, which no scope covers.
	if o := decide(checked{Keyless: true, Cert: cert}, r); o.Status != lineage.OutOfScope {
		t.Fatalf("zero claim: %+v", o)
	}
	if c := bundleClaim([]byte("not json")); c.Builder != "" || c.Subjects != nil {
		t.Fatalf("bundleClaim of garbage: %+v", c)
	}
}

// A revoked signer is checked against its scope before its signing time: a
// record outside the scope is out_of_scope, never
// valid_at_signing_revoked_now, which a policy with
// accept_signed_before_revocation would count as valid. For a keyless
// identity and for a bundle signed with a key, both revoked as rotated
// after the signature.
func TestDecideScopeRevoked(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	pemKey, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	r, err := trust.Parse([]byte(`{"version":"origin-trace/trust/v1",
	 "keys":[{"keyid":"k","algorithm":"ed25519","public_key_pem":` + string(pemKey) + `,"status":"revoked","revoked_at":"2026-12-02T00:00:00Z","revocation_reason":"rotated",
	   "scope":{"evidence":["influence"]}}],
	 "identities":[{"id":"w","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/heads/main",
	   "status":"revoked","revoked_at":"2026-12-02T00:00:00Z","revocation_reason":"rotated","scope":{"builders":["https://ci.example/runner"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	before := []time.Time{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	cert := trust.CertIdentity{SAN: "https://github.com/o/r/.github/workflows/a.yml@refs/heads/main", Issuer: "https://i",
		SourceRepositoryURI: "https://github.com/o/r", SourceRepositoryRef: "refs/heads/main"}
	prov := []lineage.EvidenceType{lineage.Execution, lineage.Integrity}
	cases := []struct {
		name   string
		c      checked
		status lineage.Verification
		reason string
	}{
		{"keyless, builder out of scope", checked{Keyless: true, Cert: cert, Timestamps: before, Claim: trust.Claim{Evidence: prov, Builder: "https://evil.example"}},
			lineage.OutOfScope, "w is trusted for builders https://ci.example/runner, not https://evil.example"},
		{"keyless, in scope", checked{Keyless: true, Cert: cert, Timestamps: before, Claim: trust.Claim{Evidence: prov, Builder: "https://ci.example/runner"}},
			lineage.ValidAtSigningRevokedNow, ""},
		{"key, evidence out of scope", checked{KeyHint: "k", Timestamps: before, Claim: trust.Claim{Evidence: prov, Builder: "https://ci.example/runner"}},
			lineage.OutOfScope, "k is trusted for evidence influence, not execution"},
		{"key, in scope", checked{KeyHint: "k", Timestamps: before, Claim: trust.Claim{Evidence: []lineage.EvidenceType{lineage.Influence}, Method: "m"}},
			lineage.ValidAtSigningRevokedNow, ""},
	}
	for _, c := range cases {
		o := decide(c.c, r)
		if o.Status != c.status || o.Checks.Identity != lineage.CheckRevoked || (c.reason != "" && o.Reason != c.reason) {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}
