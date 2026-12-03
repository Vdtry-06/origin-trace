package main

import (
	"errors"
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
