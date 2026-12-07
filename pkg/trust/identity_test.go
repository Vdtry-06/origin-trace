package trust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// release is the certificate identity of origin-trace's release workflow at
// tag v0.12.0, as its Fulcio certificate states it.
var release = CertIdentity{
	SAN:                     "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml@refs/tags/v0.12.0",
	Issuer:                  "https://token.actions.githubusercontent.com",
	SourceRepositoryURI:     "https://github.com/Vdtry-06/origin-trace",
	SourceRepositoryID:      "1478024791",
	SourceRepositoryOwnerID: "181982701",
	SourceRepositoryRef:     "refs/tags/v0.12.0",
	RunnerEnvironment:       GitHubHosted,
}

func identityRoot(t *testing.T, change map[string]any) (*Root, error) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "identities.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	id := doc["identities"].([]any)[0].(map[string]any)
	for k, v := range change {
		if v == nil {
			delete(id, k)
		} else {
			id[k] = v
		}
	}
	b, _ = json.Marshal(doc)
	return Parse(b)
}

func TestMatchIdentity(t *testing.T) {
	for _, c := range []struct {
		name   string
		change map[string]any
		cert   func(c *CertIdentity)
		want   string // "" match, else part of the reason
	}{
		{name: "match"},
		{name: "repository case", cert: func(c *CertIdentity) { c.SourceRepositoryURI = "https://github.com/vdtry-06/Origin-Trace" }},
		{name: "explicit anchors", change: map[string]any{"ref": "^refs/tags/v.*$"}},
		{name: "any workflow of the repository", change: map[string]any{"signer_workflow": nil}},
		{name: "self-hosted allowed", change: map[string]any{"deny_self_hosted_runners": false}, cert: func(c *CertIdentity) { c.RunnerEnvironment = "self-hosted" }},

		{name: "issuer", cert: func(c *CertIdentity) { c.Issuer = "https://token.actions.githubusercontent.com/enterprise" }, want: "issuer"},
		{name: "repository", cert: func(c *CertIdentity) { c.SourceRepositoryURI = "https://github.com/Vdtry-06/origin-trace2" }, want: "source repository"},
		{name: "repository taken over", cert: func(c *CertIdentity) { c.SourceRepositoryID = "1" }, want: "source repository ID"},
		{name: "owner taken over", cert: func(c *CertIdentity) { c.SourceRepositoryOwnerID = "1" }, want: "owner ID"},
		{name: "ref", cert: func(c *CertIdentity) { c.SourceRepositoryRef = "refs/heads/main" }, want: "ref"},
		{name: "ref is case-sensitive", cert: func(c *CertIdentity) { c.SourceRepositoryRef = "refs/tags/V0.12.0" }, want: "ref"},
		{name: "ref prefix", change: map[string]any{"ref": "refs/tags/v0"}, want: "ref"},
		{name: "self-hosted", cert: func(c *CertIdentity) { c.RunnerEnvironment = "self-hosted" }, want: "runner environment"},
		{name: "other workflow", cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/ci.yml@refs/tags/v0.12.0"
		}, want: "signer"},
		// gh's lesson: an unanchored pin on release.yml admits these.
		{name: "workflow name prefix", cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml.attacker.yml@refs/tags/v0.12.0"
		}, want: "signer"},
		{name: "ref smuggled in a branch name", cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml@refs/heads/x@refs/tags/v0.12.0"
		}, want: "signer"},
		{name: "workflow release.yml.x.yml", cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml.x.yml@refs/tags/v0.12.0"
		}, want: "signer"},
		// A branch named "main@refs/heads/x", with the identity pinned to main.
		{name: "branch main@refs/heads/x", change: map[string]any{"ref": "refs/heads/main"}, cert: func(c *CertIdentity) {
			c.SourceRepositoryRef = "refs/heads/main@refs/heads/x"
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml@refs/heads/main@refs/heads/x"
		}, want: "ref"},
		{name: "branch main@refs/heads/x in the SAN only", change: map[string]any{"ref": "refs/heads/main"}, cert: func(c *CertIdentity) {
			c.SourceRepositoryRef = "refs/heads/main"
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml@refs/heads/main@refs/heads/x"
		}, want: "signer"},
		{name: "SAN ref differs", cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/Vdtry-06/origin-trace/.github/workflows/release.yml@refs/heads/main"
		}, want: "signer"},
		{name: "workflow of another repository", change: map[string]any{"signer_workflow": nil}, cert: func(c *CertIdentity) {
			c.SAN = "https://github.com/evil/origin-trace/.github/workflows/release.yml@refs/tags/v0.12.0"
		}, want: "signer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, err := identityRoot(t, c.change)
			if err != nil {
				t.Fatal(err)
			}
			cert := release
			if c.cert != nil {
				c.cert(&cert)
			}
			id, why := r.MatchIdentity(cert)
			if c.want == "" {
				if id == nil || id.ID != "origin-trace-release" {
					t.Fatalf("no match: %v", why)
				}
				return
			}
			if id != nil {
				t.Fatalf("matched %s, want a mismatch on %s", id.ID, c.want)
			}
			if len(why) != 1 || !strings.Contains(why[0], c.want) {
				t.Fatalf("why %q, want %q", why, c.want)
			}
		})
	}
}

func TestReusableWorkflow(t *testing.T) {
	// A workflow in another repository, called from origin-trace: the SAN
	// carries the called workflow's own ref.
	r, err := identityRoot(t, map[string]any{"signer_workflow": "example/shared/.github/workflows/attest.yml"})
	if err != nil {
		t.Fatal(err)
	}
	cert := release
	cert.SAN = "https://github.com/example/shared/.github/workflows/attest.yml@refs/heads/main"
	if id, why := r.MatchIdentity(cert); id == nil {
		t.Fatalf("no match: %v", why)
	}
	cert.SourceRepositoryRef = "refs/heads/main" // the source ref still must match
	if id, _ := r.MatchIdentity(cert); id != nil {
		t.Fatal("source ref not checked")
	}
}

func TestRevokedIdentity(t *testing.T) {
	r, err := identityRoot(t, map[string]any{"status": "revoked", "revoked_at": "2026-12-03T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.MatchIdentity(release)
	if id == nil || id.Status != Revoked {
		t.Fatalf("got %+v", id)
	}
	at, reason, ok := r.Revocation("origin-trace-release")
	if !ok || reason != Compromised || !at.Equal(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("revocation %v %v %v", at, reason, ok)
	}

	// A trusted identity is preferred to a revoked one that also matches.
	b := []byte(`{"identities":[
	 {"id":"old","issuer":"https://token.actions.githubusercontent.com","source_repository":"https://github.com/Vdtry-06/origin-trace",
	  "ref":"refs/tags/v.*","status":"revoked","revoked_at":"2026-12-01T00:00:00Z","revocation_reason":"rotated"},
	 {"id":"new","issuer":"https://token.actions.githubusercontent.com","source_repository":"https://github.com/Vdtry-06/origin-trace",
	  "ref":"refs/tags/v.*","status":"trusted"}]}`)
	if r, err = Parse(b); err != nil {
		t.Fatal(err)
	}
	if id, _ := r.MatchIdentity(release); id == nil || id.ID != "new" {
		t.Fatalf("got %+v", id)
	}
	if _, reason, ok := r.Revocation("old"); !ok || reason != Rotated {
		t.Fatalf("reason %v", reason)
	}
	if _, _, ok := r.Revocation("new"); ok {
		t.Fatal("a trusted identity is not revoked")
	}
	if _, _, ok := (*Root)(nil).Revocation("new"); ok {
		t.Fatal("no root, no revocation")
	}
}

func TestIdentityParseErrors(t *testing.T) {
	for _, c := range []struct {
		change map[string]any
		want   string
	}{
		{map[string]any{"id": ""}, "empty id"},
		{map[string]any{"issuer": ""}, "empty issuer"},
		{map[string]any{"source_repository": "github.com/Vdtry-06/origin-trace"}, "source_repository"},
		{map[string]any{"source_repository": "https://github.com/Vdtry-06"}, "source_repository"},
		{map[string]any{"source_repository": "https://github.com/Vdtry-06/origin-trace/"}, "source_repository"},
		{map[string]any{"source_repository": "https://user@github.com/Vdtry-06/origin-trace"}, "source_repository"},
		{map[string]any{"source_repository_id": "12a"}, "not a number"},
		{map[string]any{"source_repository_owner_id": "-1"}, "not a number"},
		{map[string]any{"ref": ""}, "empty ref"},
		{map[string]any{"ref": "refs/tags/("}, "ref"},
		// Closes the group the anchors wrap it in: ^(?:refs/heads/main)|(.*)$
		// would admit any ref, and any SAN.
		{map[string]any{"ref": "refs/heads/main)|(.*"}, "ref"},
		{map[string]any{"ref": "refs/heads/main)|(?:.*"}, "ref"},
		{map[string]any{"signer_workflow": "Vdtry-06/origin-trace/.github/workflows/release.yml@refs/heads/main"}, "signer_workflow"},
		{map[string]any{"signer_workflow": "Vdtry-06/origin-trace/release.yml"}, "signer_workflow"},
		{map[string]any{"signer_workflow": "Vdtry-06/origin-trace/.github/workflows/release.sh"}, "signer_workflow"},
		{map[string]any{"status": "revoked"}, "revoked identity needs revoked_at"},
		{map[string]any{"status": "revoked", "revoked_at": "2026-12-03T00:00:00Z", "revocation_reason": "lost"}, "revocation_reason"},
		{map[string]any{"revocation_reason": "rotated"}, "revocation_reason set on a trusted identity"},
		{map[string]any{"unknown": true}, `field "unknown" is not known to this release; a newer release`},
	} {
		if _, err := identityRoot(t, c.change); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: error %v, want %q", c.change, err, c.want)
		}
	}
	for _, c := range []struct{ doc, want string }{
		{`{"keys":[],"identities":[]}`, "no keys and no identities"},
		{`{"identities":[{"id":"a","issuer":"i","source_repository":"https://h/o/r","ref":"x","status":"trusted"},
		   {"id":"a","issuer":"i","source_repository":"https://h/o/r","ref":"x","status":"trusted"}]}`, "duplicate id"},
	} {
		if _, err := Parse([]byte(c.doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.doc, err, c.want)
		}
	}
	// An identity and a key may not share a name: evidence names its signer by either.
	b, err := os.ReadFile(filepath.Join("testdata", "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	keyid := doc["keys"].([]any)[0].(map[string]any)["keyid"].(string)
	doc["identities"] = []any{map[string]any{"id": keyid, "issuer": "i", "source_repository": "https://h/o/r", "ref": "x", "status": "trusted"}}
	b, _ = json.Marshal(doc)
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "also a keyid") {
		t.Errorf("collision: %v", err)
	}
}

func TestKeyRevocationReason(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	k := doc["keys"].([]any)[0].(map[string]any)
	// No revocation_reason: compromised.
	k["status"], k["revoked_at"] = "revoked", "2026-11-01T00:00:00Z"
	b, _ = json.Marshal(doc)
	r, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason, ok := r.Revocation(k["keyid"].(string)); !ok || reason != Compromised {
		t.Fatalf("default: got %v %v", reason, ok)
	}
	k["revocation_reason"] = "rotated"
	b, _ = json.Marshal(doc)
	r, err = Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason, ok := r.Revocation(k["keyid"].(string)); !ok || reason != Rotated {
		t.Fatalf("got %v %v", reason, ok)
	}
	k["revocation_reason"] = "stolen"
	b, _ = json.Marshal(doc)
	if _, err := Parse(b); err == nil || !strings.Contains(err.Error(), "revocation_reason") {
		t.Fatalf("got %v", err)
	}
}

// precedenceRoot builds a root of identities that all match release, except
// for their id, signer_workflow, status, revoked_at and revocation_reason.
func precedenceRoot(t *testing.T, ids ...map[string]any) *Root {
	t.Helper()
	var list []map[string]any
	for _, x := range ids {
		id := map[string]any{"issuer": "https://token.actions.githubusercontent.com",
			"source_repository": "https://github.com/Vdtry-06/origin-trace", "ref": "refs/tags/v.*"}
		for k, v := range x {
			id[k] = v
		}
		list = append(list, id)
	}
	b, _ := json.Marshal(map[string]any{"identities": list})
	r, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Rejection wins: when several identities match one certificate, a
// compromised one always wins, then a trusted one, then the other revoked
// ones (compromised before rotated, earliest revoked_at first).
func TestMatchIdentityPrecedence(t *testing.T) {
	release_yml := "Vdtry-06/origin-trace/.github/workflows/release.yml"
	for _, c := range []struct {
		name string
		ids  []map[string]any
		want string
	}{
		// Scenario A: a broad trusted identity must not hide the revocation
		// of a narrower one that also matches.
		{"A: compromised beats a broader trusted identity", []map[string]any{
			{"id": "any-workflow", "status": "trusted"},
			{"id": "release", "signer_workflow": release_yml, "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "compromised"},
		}, "release"},
		{"A, compromised listed first", []map[string]any{
			{"id": "release", "signer_workflow": release_yml, "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"},
			{"id": "any-workflow", "status": "trusted"},
		}, "release"},
		// Rotation: the new trusted identity wins over the rotated old one.
		{"trusted beats rotated", []map[string]any{
			{"id": "old", "status": "revoked", "revoked_at": "2026-12-01T00:00:00Z", "revocation_reason": "rotated"},
			{"id": "new", "status": "trusted"},
		}, "new"},
		// Scenario B: signed 11-15; the rotated revocation (12-01) would grant
		// the exception, the compromised one (11-01) must win.
		{"B: compromised before rotated", []map[string]any{
			{"id": "rotated", "status": "revoked", "revoked_at": "2026-12-01T00:00:00Z", "revocation_reason": "rotated"},
			{"id": "compromised", "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "compromised"},
		}, "compromised"},
		{"same reason: earliest revoked_at (compromised)", []map[string]any{
			{"id": "late", "status": "revoked", "revoked_at": "2026-12-01T00:00:00Z"},
			{"id": "early", "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"},
		}, "early"},
		{"same reason: earliest revoked_at (rotated)", []map[string]any{
			{"id": "late", "status": "revoked", "revoked_at": "2026-12-01T00:00:00Z", "revocation_reason": "rotated"},
			{"id": "early", "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "rotated"},
		}, "early"},
		{"a compromised identity that does not match is ignored", []map[string]any{
			{"id": "ci", "signer_workflow": "Vdtry-06/origin-trace/.github/workflows/ci.yml", "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"},
			{"id": "any-workflow", "status": "trusted"},
		}, "any-workflow"},
	} {
		t.Run(c.name, func(t *testing.T) {
			id, why := precedenceRoot(t, c.ids...).MatchIdentity(release)
			if id == nil || id.ID != c.want {
				t.Fatalf("got %+v (%v), want %s", id, why, c.want)
			}
		})
	}
}

func TestWarnings(t *testing.T) {
	r, err := identityRoot(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := r.Warnings(); len(w) != 0 {
		t.Fatalf("pinned identity: %q", w)
	}
	if r, err = identityRoot(t, map[string]any{"source_repository_id": nil}); err != nil {
		t.Fatal(err)
	}
	w := r.Warnings()
	if len(w) != 1 || !strings.Contains(w[0], "origin-trace-release") || !strings.Contains(w[0], "no source_repository_id") {
		t.Fatalf("got %q", w)
	}
	if w := (*Root)(nil).Warnings(); len(w) != 0 {
		t.Fatalf("nil root: %q", w)
	}
}

// A revoked identity matches whatever runner signed: deny_self_hosted_runners
// narrows what is trusted, never what is revoked.
func TestRevokedIgnoresRunner(t *testing.T) {
	r, err := identityRoot(t, map[string]any{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	cert := release
	cert.RunnerEnvironment = "self-hosted"
	if id, why := r.MatchIdentity(cert); id == nil || id.ID != "origin-trace-release" {
		t.Fatalf("revoked identity not matched on a self-hosted runner: %v", why)
	}
	if r, err = identityRoot(t, nil); err != nil {
		t.Fatal(err)
	}
	if id, _ := r.MatchIdentity(cert); id != nil {
		t.Fatalf("trusted identity matched a self-hosted runner")
	}
}

// A compromised identity whose ref is narrower than ".*" does not match a
// certificate for another ref, which may then match a trusted identity.
func TestWarnsNarrowCompromisedRef(t *testing.T) {
	for _, c := range []struct {
		change map[string]any
		warn   bool
	}{
		{map[string]any{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z"}, true},
		{map[string]any{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "ref": ".*"}, false},
		{map[string]any{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "ref": "^.*$"}, false},
		{map[string]any{"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "rotated"}, false},
		{nil, false},
	} {
		r, err := identityRoot(t, c.change)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Contains(strings.Join(r.Warnings(), "\n"), `compromised with ref "refs/tags/v.*"`)
		if got != c.warn {
			t.Errorf("%v: warnings %q", c.change, r.Warnings())
		}
	}
}
