package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// scopedRoot is a v1 root with key "ed" scoped to scope, and key "ec"
// unscoped, using k's public keys.
// allowSubjects lets a test load subject patterns: their matching is kept
// for the deferred design of RFC 0004, though Parse refuses them.
func allowSubjects(t *testing.T) {
	subjectsSupported = true
	t.Cleanup(func() { subjectsSupported = false })
}

// Subjects are refused at load, for keys and keyless identities, with the
// entry: a subject name does not bind the artifact (RFC 0004, deferred).
func TestSubjectsRefused(t *testing.T) {
	k := newKeys(t)
	doc, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted",
			"scope": map[string]any{"evidence": []string{"execution"}, "subjects": []string{"models/*"}}}}})
	_, err := Parse(doc)
	if want := `key "ed": scope: subjects is not supported in this release: a subject name does not bind the artifact; see RFC 0004`; err == nil || err.Error() != want {
		t.Errorf("key: %v, want %s", err, want)
	}
	if !errors.Is(err, ErrSubjectsUnsupported) {
		t.Error("not ErrSubjectsUnsupported")
	}
	id := `{"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*","status":"trusted","scope":{"subjects":["models/*"]}}`
	_, err = Parse([]byte(`{"version":"origin-trace/trust/v1","identities":[` + id + `]}`))
	if err == nil || !strings.HasPrefix(err.Error(), `identity "release": scope: subjects is not supported in this release`) {
		t.Errorf("identity: %v", err)
	}
}

func scopedRoot(t *testing.T, k *testKeys, scope map[string]any) *Root {
	t.Helper()
	doc, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted", "scope": scope},
		{"keyid": "ec", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(t, &k.ec.PublicKey), "status": "trusted"},
	}})
	r, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSubjectPatterns(t *testing.T) {
	allowSubjects(t)
	k := newKeys(t)
	r := scopedRoot(t, k, map[string]any{"subjects": []string{"s3://example-raw/*", "models/*", "photos-clean.tar", "s3://exact-bucket"}})
	s := r.ScopeOf("ed")
	cases := map[string]bool{
		"s3://example-raw/a/b":        true,
		"S3://EXAMPLE-RAW/a":          true,
		"s3://example-raw/a%2Fb":      false, // an escaped separator: no prefix pattern
		"s3://example-raw/a%2fb":      false,
		"s3://example-raw-evil/x":     false,
		"s3://example-raw/../other/x": false,
		"s3://example-raw/./a":        false,
		"s3://example-raw/a?x=1":      false,
		"s3://example-raw/a#f":        false,
		"s3://u:p@example-raw/a":      false,
		"s3://example-raw":            false,
		"s3://example-raw/":           false,
		"s3://exact-bucket":           true,
		"s3://exact-bucket/":          true,
		"s3://exact-bucket/x":         false,
		"models/resnet.safetensors":   true,
		"models/a/b":                  true,
		"models/../secrets":           false,
		"models/":                     false,
		"Models/x":                    false,
		"photos-clean.tar":            true,
		"photos-clean.tar.gz":         false,
		"example-raw/a":               false, // not a URI: URI patterns never match it
	}
	for sub, want := range cases {
		got := s.Check(Claim{Subjects: []string{sub}}) == ""
		if got != want {
			t.Errorf("%q: in scope %v, want %v", sub, got, want)
		}
	}
	// All subjects must match.
	if why := s.Check(Claim{Subjects: []string{"models/a", "s3://example-raw-evil/x"}}); !strings.Contains(why, "s3://example-raw-evil/x") {
		t.Errorf("one subject outside: %q", why)
	}
	if why := s.Check(Claim{}); !strings.Contains(why, "names no subject") {
		t.Errorf("no subject: %q", why)
	}
	// A non-URI pattern never matches a URI subject.
	r2 := scopedRoot(t, k, map[string]any{"subjects": []string{"s3/*"}})
	if r2.ScopeOf("ed").Check(Claim{Subjects: []string{"s3://x/y"}}) == "" {
		t.Error("non-URI pattern matched a URI")
	}
}

// TestSubjectPatternsTricks: the subjects of the self-review of RFC 0004,
// against prefix patterns for s3, gs, Azure, https and plain names. An
// escaped separator (%2F, %5C) matches no prefix pattern, nor does a "."
// or ".." segment, a query, a fragment, user information, or a bucket or
// host that only looks the same.
func TestSubjectPatternsTricks(t *testing.T) {
	allowSubjects(t)
	k := newKeys(t)
	r := scopedRoot(t, k, map[string]any{"subjects": []string{"s3://example-raw/*", "models/*", "https://hf.co/org/*", "gs://b/p/*",
		"abfss://c@acct.dfs.core.windows.net/d/*", "s3://exact/a%2Fb"}})
	s := r.ScopeOf("ed")
	cases := map[string]bool{
		"s3://example-raw/a":                        true,
		"S3://EXAMPLE-RAW/a":                        true,
		"s3://example-raw//x":                       true, // an empty segment, not a dot segment: still in the bucket
		"s3://example-raw/%2e%2e/other":             false,
		"s3://example-raw/%2E%2E/x":                 false,
		"s3://example-raw/a/%2e%2e/%2e%2e/x":        false,
		"s3://example-raw/./x":                      false,
		"s3://example-raw/a%2F..%2Fb":               false,
		"s3://example-raw/..%2Fother":               false,
		"s3://example-raw/a%2f..%2fb":               false,
		"s3://example-raw/a%5C..%5Cb":               false,
		"s3://example-raw/a%5c..%5cb":               false,
		"s3://example-raw/a%2Fb":                    false,
		"s3://example-raw-evil/x":                   false,
		"s3://example-raw%2fevil/x":                 false,
		"s3://example-raw.evil/x":                   false,
		"s3://example-raw:443/x":                    false,
		"s3://u@example-raw/x":                      false,
		"s3://example-raw/x?y":                      false,
		"s3://example-raw/x#f":                      false,
		"s3://example-raw":                          false,
		"s3://example-raw/":                         false,
		"s3://exact/a%2Fb":                          true, // an exact pattern can name it
		"models/a":                                  true,
		"models//x":                                 true,
		"models/../d":                               false,
		"models/a/..":                               false,
		"models/%2e%2e/d":                           true, // a plain name is compared byte for byte: %2e%2e is not ".."
		"models/a%2F..%2Fd":                         false,
		"models/a%5C..%5Cd":                         false,
		`models/..\secret`:                          false, // a backslash: no prefix pattern
		`models/a\..\..\secret`:                     false,
		`models/a\b`:                                false,
		"Models/a":                                  false,
		"./models/a":                                false,
		"https://hf.co/org/m":                       true,
		"https://HF.CO/org/m":                       true,
		"https://hf.co:443/org/m":                   true,
		"https://hf.co/org/%2e%2e/evil":             false,
		"https://hf.co/org/..%2fevil":               false,
		"https://hf.co/org/..%2Fevil":               false,
		"https://hf.co/org%2f..%2fevil/m":           false,
		"https://hf.co/ORG/m":                       false,
		"gs://b/p/x":                                true,
		"gs://b/p%2fx":                              false,
		"gs://b/p/../q":                             false,
		"abfss://c@acct.dfs.core.windows.net/d/x":   true,
		"abfss://C@acct.dfs.core.windows.net/d/x":   false,
		"abfss://c@acct.dfs.core.windows.net/d%2fx": false,
	}
	for sub, want := range cases {
		if got := s.Check(Claim{Subjects: []string{sub}}) == ""; got != want {
			t.Errorf("%q: in scope %v, want %v", sub, got, want)
		}
	}
}

func TestScopeDimensions(t *testing.T) {
	k := newKeys(t)
	r := scopedRoot(t, k, map[string]any{
		"evidence": []string{"execution", "integrity"},
		"builders": []string{"https://ci.example/runner"},
	})
	s := r.ScopeOf("ed")
	ok := Claim{Evidence: []lineage.EvidenceType{lineage.Execution, lineage.Integrity}, Builder: "https://ci.example/runner"}
	if why := s.Check(ok); why != "" {
		t.Errorf("in scope: %q", why)
	}
	for name, c := range map[string]Claim{
		"influence":     {Evidence: []lineage.EvidenceType{lineage.Influence}, Builder: "https://ci.example/runner"},
		"other builder": {Evidence: ok.Evidence, Builder: "https://gpu.example"},
		"no builder":    {Evidence: ok.Evidence},
	} {
		if s.Check(c) == "" {
			t.Errorf("%s: in scope", name)
		}
	}
	m := scopedRoot(t, k, map[string]any{"methods": []string{"tracin"}}).ScopeOf("ed")
	if m.Check(Claim{Method: "tracin"}) != "" || m.Check(Claim{Method: "shapley"}) == "" || m.Check(Claim{}) == "" {
		t.Error("methods")
	}
	if why := r.OutOfScope("ed", Claim{Evidence: ok.Evidence, Builder: "https://gpu.example"}); why != "ed is trusted for builders https://ci.example/runner, not https://gpu.example" {
		t.Errorf("reason %q", why)
	}
	if r.OutOfScope("ec", Claim{}) != "" || r.OutOfScope("missing", Claim{}) != "" {
		t.Error("unscoped or unknown key reported out of scope")
	}
}

func TestScopeLoadErrors(t *testing.T) {
	allowSubjects(t) // its pattern cases; TestSubjectsRefused checks the refusal
	k := newKeys(t)
	key := func(scope any) map[string]any {
		return map[string]any{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted", "scope": scope}
	}
	parse := func(version string, scope any) error {
		doc := map[string]any{"keys": []map[string]any{key(scope)}}
		if version != "" {
			doc["version"] = version
		}
		b, _ := json.Marshal(doc)
		_, err := Parse(b)
		return err
	}
	cases := map[string]struct {
		version string
		scope   any
		want    string
	}{
		"v0 with scope":       {Version, map[string]any{"methods": []string{"m"}}, "must say"},
		"no version":          {"", map[string]any{"methods": []string{"m"}}, "must say"},
		"empty scope":         {VersionV1, map[string]any{}, "no dimension"},
		"empty list":          {VersionV1, map[string]any{"builders": []string{}}, "builders is empty"},
		"bad evidence":        {VersionV1, map[string]any{"evidence": []string{"declared"}}, "evidence \"declared\""},
		"empty builder":       {VersionV1, map[string]any{"builders": []string{""}}, "empty builder"},
		"star in middle":      {VersionV1, map[string]any{"subjects": []string{"s3://b/*/x"}}, "only at the end"},
		"star not after /":    {VersionV1, map[string]any{"subjects": []string{"photos-clean-*.tar"}}, "only at the end"},
		"suffix glob":         {VersionV1, map[string]any{"subjects": []string{"*.safetensors"}}, "only at the end"},
		"prefix without /":    {VersionV1, map[string]any{"subjects": []string{"s3://example-raw*"}}, "only at the end"},
		"question mark":       {VersionV1, map[string]any{"subjects": []string{"models/?"}}, "exact string or a prefix"},
		"dot segment":         {VersionV1, map[string]any{"subjects": []string{"s3://b/../x/*"}}, ". or .."},
		"not normal":          {VersionV1, map[string]any{"subjects": []string{"S3://Example-Raw/*"}}, `write "s3://example-raw/*"`},
		"query":               {VersionV1, map[string]any{"subjects": []string{"s3://b/x?y=1"}}, "exact string or a prefix"},
		"fragment":            {VersionV1, map[string]any{"subjects": []string{"s3://b/x#f"}}, "not a plain location"},
		"no host":             {VersionV1, map[string]any{"subjects": []string{"s3:///*"}}, "no host"},
		"unknown scope field": {VersionV1, map[string]any{"kinds": []string{"model"}}, "not known to this release"},
	}
	for name, c := range cases {
		err := parse(c.version, c.scope)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want it to mention %q", name, err, c.want)
		}
	}
	if err := parse(VersionV1, map[string]any{"subjects": []string{"s3://example-raw/", "s3://example-raw/*", "photos-clean.tar"}}); err == nil || !strings.Contains(err.Error(), "not in normal form") {
		// "s3://example-raw/" normalizes to "s3://example-raw": the bucket
		// itself is written without the trailing "/".
		t.Errorf("bucket with trailing /: %v", err)
	}
	if err := parse(VersionV1, map[string]any{"subjects": []string{"s3://example-raw", "s3://example-raw/*", "photos-clean.tar"}}); err != nil {
		t.Errorf("valid patterns: %v", err)
	}
	// v1 without any scope is fine.
	if err := parse(VersionV1, nil); err != nil {
		t.Errorf("v1 without scope: %v", err)
	}
}

func TestVerifyClaimScope(t *testing.T) {
	k := newKeys(t)
	r := scopedRoot(t, k, map[string]any{"methods": []string{"tracin"}})
	edSig := Signature{KeyID: "ed", Sig: b64(ed25519.Sign(k.ed, PAE(pt, body)))}
	ecSig := Signature{KeyID: "ec", Sig: k.ecDER(t)}
	in, out := &Claim{Method: "tracin"}, &Claim{Method: "shapley"}

	if res := r.VerifyClaim(pt, body, []Signature{edSig}, in); res.Status != lineage.SignatureValid || res.KeyID != "ed" {
		t.Errorf("in scope: %+v", res)
	}
	res := r.VerifyClaim(pt, body, []Signature{edSig}, out)
	if res.Status != lineage.OutOfScope || res.KeyID != "ed" || !strings.Contains(res.Reason, "ed is trusted for methods tracin, not shapley") {
		t.Errorf("out of scope: %+v", res)
	}
	// Verify (no claim) ignores scopes.
	if res := r.Verify(pt, body, []Signature{edSig}); res.Status != lineage.SignatureValid {
		t.Errorf("no claim: %+v", res)
	}
	// Another signature by a key whose scope covers the claim makes it valid.
	if res := r.VerifyClaim(pt, body, []Signature{edSig, ecSig}, out); res.Status != lineage.SignatureValid || res.KeyID != "ec" {
		t.Errorf("second signer in scope: %+v", res)
	}
}

// With several signatures the best counts: valid > revoked_key >
// out_of_scope > invalid_signature > unknown_key (RFC 0004 §2: the results
// that keep a measurement from clearing rank above those that do not).
// Every pair, in both orders.
func TestVerifyClaimRank(t *testing.T) {
	k := newKeys(t)
	_, rv, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	doc, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted",
			"scope": map[string]any{"methods": []string{"tracin"}}},
		{"keyid": "ec", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(t, &k.ec.PublicKey), "status": "trusted"},
		{"keyid": "rv", "algorithm": "ed25519", "public_key_pem": pemOf(t, rv.Public()), "status": "revoked",
			"revoked_at": "2026-01-01T00:00:00Z", "revocation_reason": "compromised"},
	}})
	r, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	msg := PAE(pt, body)
	sigs := []struct {
		want lineage.Verification
		sig  Signature
	}{ // best first
		{lineage.SignatureValid, Signature{KeyID: "ec", Sig: k.ecDER(t)}},
		{lineage.RevokedKey, Signature{KeyID: "rv", Sig: b64(ed25519.Sign(rv, msg))}},
		{lineage.OutOfScope, Signature{KeyID: "ed", Sig: b64(ed25519.Sign(k.ed, msg))}},
		{lineage.InvalidSignature, Signature{KeyID: "ec", Sig: b64([]byte("not a signature"))}},
		{lineage.UnknownKey, Signature{KeyID: "x", Sig: b64(ed25519.Sign(stranger, msg))}},
	}
	claim := &Claim{Method: "shapley"}
	for i, s := range sigs {
		if res := r.VerifyClaim(pt, body, []Signature{s.sig}, claim); res.Status != s.want {
			t.Fatalf("%s alone: %+v", s.want, res)
		}
		for _, w := range sigs[i+1:] {
			for _, pair := range [][]Signature{{s.sig, w.sig}, {w.sig, s.sig}} {
				if res := r.VerifyClaim(pt, body, pair, claim); res.Status != s.want || res.KeyID != s.sig.KeyID {
					t.Errorf("%s with %s: %+v", s.want, w.want, res)
				}
			}
		}
	}
}

// An unscoped root gives the same result with and without a claim.
func TestUnscopedRootIgnoresClaim(t *testing.T) {
	k := newKeys(t)
	sigs := [][]Signature{
		{{KeyID: "ed", Sig: b64(ed25519.Sign(k.ed, PAE(pt, body)))}},
		{{KeyID: "old", Sig: b64(ed25519.Sign(k.revoked, PAE(pt, body)))}},
		{{KeyID: "ec", Sig: "AAAA"}},
	}
	for i, s := range sigs {
		a, b := k.root.Verify(pt, body, s), k.root.VerifyClaim(pt, body, s, &Claim{Method: "x", Subjects: []string{"s3://a/b"}})
		if a != b {
			t.Errorf("case %d: %+v vs %+v", i, a, b)
		}
	}
	if k.root.HasScopes() {
		t.Error("HasScopes on an unscoped root")
	}
}

func TestIdentityScope(t *testing.T) {
	allowSubjects(t)
	id := `{"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","ref":"refs/tags/v.*","status":"trusted","scope":%s}`
	r, err := Parse([]byte(`{"version":"origin-trace/trust/v1","identities":[` + strings.Replace(id, "%s", `{"subjects":["models/*"]}`, 1) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.HasScopes() || r.OutOfScope("release", Claim{Subjects: []string{"models/a"}}) != "" ||
		r.OutOfScope("release", Claim{Subjects: []string{"data/a"}}) != "release is trusted for subjects models/*, not data/a" {
		t.Error("identity scope")
	}
	_, err = Parse([]byte(`{"version":"origin-trace/trust/v1","identities":[` + strings.Replace(id, "%s", `{"subjects":["models*"]}`, 1) + `]}`))
	if err == nil || !strings.Contains(err.Error(), `identity "release": scope: subject pattern "models*"`) {
		t.Errorf("bad identity pattern: %v", err)
	}
}

func TestScopeWarnings(t *testing.T) {
	k := newKeys(t)
	cases := []struct {
		scope map[string]any
		want  string
	}{
		{map[string]any{"builders": []string{"b"}, "methods": []string{"m"}}, "both builders and methods"},
		{map[string]any{"evidence": []string{"influence"}, "builders": []string{"b"}}, "lists builders, which only a provenance names"},
		{map[string]any{"evidence": []string{"execution"}, "methods": []string{"m"}}, "lists methods, which only an influence report names"},
		{map[string]any{"builders": []string{"b"}}, ""},
		{map[string]any{"methods": []string{"m"}, "evidence": []string{"influence", "integrity"}}, ""},
	}
	for _, c := range cases {
		r := scopedRoot(t, k, c.scope) // key "ed" scoped, "ec" not
		w := r.ScopeWarnings()
		switch {
		case c.want == "" && len(w) != 0:
			t.Errorf("%v: warnings %q", c.scope, w)
		case c.want != "" && (len(w) != 1 || !strings.HasPrefix(w[0], "key ed: scope: ") || !strings.Contains(w[0], c.want)):
			t.Errorf("%v: warnings %q, want %q", c.scope, w, c.want)
		}
		// Warnings, which origin-trace-keyless prints, includes them.
		if c.want != "" && !slices.Contains(r.Warnings(), w[0]) {
			t.Errorf("%v: not in Warnings", c.scope)
		}
	}
	r, err := Parse([]byte(`{"version":"origin-trace/trust/v1","identities":[{"id":"release","issuer":"https://i","source_repository":"https://github.com/o/r","source_repository_id":"1","ref":"refs/tags/v.*","status":"trusted","scope":{"builders":["b"],"methods":["m"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if w := r.ScopeWarnings(); len(w) != 1 || !strings.HasPrefix(w[0], "identity release: scope: ") {
		t.Errorf("identity: %q", w)
	}
	if (*Root)(nil).ScopeWarnings() != nil || k.root.ScopeWarnings() != nil {
		t.Error("warnings without scopes")
	}
}

// EvidenceScope, from the graph, gives the same answer and reason for
// execution and integrity evidence as verify gives for the provenance they
// came from: a scope trusting the key for one of the two covers neither.
func TestEvidenceScopeMatchesRecord(t *testing.T) {
	k := newKeys(t)
	r := scopedRoot(t, k, map[string]any{"evidence": []string{"execution"}})
	record := r.OutOfScope("ed", Claim{Evidence: []lineage.EvidenceType{lineage.Execution, lineage.Integrity}, Subjects: []string{"x"}})
	if record == "" {
		t.Fatal("record in scope")
	}
	for _, typ := range []lineage.EvidenceType{lineage.Execution, lineage.Integrity} {
		if got := r.EvidenceScope(lineage.Evidence{Type: typ, Signer: "ed", Verification: lineage.SignatureValid}); got != record {
			t.Errorf("%s: %q, want verify's %q", typ, got, record)
		}
	}
	r = scopedRoot(t, k, map[string]any{"evidence": []string{"influence"}})
	want := r.OutOfScope("ed", Claim{Evidence: []lineage.EvidenceType{lineage.Execution, lineage.Integrity}})
	for _, typ := range []lineage.EvidenceType{lineage.Execution, lineage.Integrity} {
		if got := r.EvidenceScope(lineage.Evidence{Type: typ, Signer: "ed"}); got != want || !strings.Contains(got, "not execution") {
			t.Errorf("%s: %q, want %q", typ, got, want)
		}
	}
}

// A revoked key is checked against its scope too: out of it, the
// signature is out_of_scope, not revoked_key, so that it never counts as
// signed before the revocation. Within it, revoked_key as before.
func TestVerifyClaimScopeRevokedKey(t *testing.T) {
	k := newKeys(t)
	doc, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "ed", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "revoked",
			"revoked_at": "2026-12-02T00:00:00Z", "revocation_reason": "rotated", "scope": map[string]any{"methods": []string{"tracin"}}}}})
	r, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig := []Signature{{KeyID: "ed", Sig: b64(ed25519.Sign(k.ed, PAE(pt, body)))}}
	res := r.VerifyClaim(pt, body, sig, &Claim{Method: "shapley"})
	if res.Status != lineage.OutOfScope || res.KeyID != "ed" || res.Reason != "ed is trusted for methods tracin, not shapley" {
		t.Errorf("out of scope: %+v", res)
	}
	if res := r.VerifyClaim(pt, body, sig, &Claim{Method: "tracin"}); res.Status != lineage.RevokedKey || res.KeyID != "ed" {
		t.Errorf("in scope: %+v", res)
	}
}

// One public key under two key IDs, old revoked and new trusted with a
// scope: a signature by it verifies under both. Out of new's scope it is
// revoked_key with signer old, as two signatures by old and new would be
// (rank); in scope, valid by new. The trust root warns.
func TestVerifyOneSharedKey(t *testing.T) {
	k := newKeys(t)
	doc, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "old", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "revoked",
			"revoked_at": "2026-12-02T00:00:00Z", "revocation_reason": "compromised"},
		{"keyid": "new", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted",
			"scope": map[string]any{"methods": []string{"tracin"}}}}})
	r, err := Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, hint := range []string{"old", "new", ""} {
		sig := []Signature{{KeyID: hint, Sig: b64(ed25519.Sign(k.ed, PAE(pt, body)))}}
		if res := r.VerifyClaim(pt, body, sig, &Claim{Method: "shapley"}); res.Status != lineage.RevokedKey || res.KeyID != "old" {
			t.Errorf("hint %q, out of new's scope: %+v", hint, res)
		}
		if res := r.VerifyClaim(pt, body, sig, &Claim{Method: "tracin"}); res.Status != lineage.SignatureValid || res.KeyID != "new" {
			t.Errorf("hint %q, in scope: %+v", hint, res)
		}
	}
	if w := r.KeyWarnings(); len(w) != 1 || !strings.Contains(w[0], "keys old and new: the same public key") {
		t.Errorf("warnings %q", w)
	}
	if w := r.Warnings(); !slices.ContainsFunc(w, func(s string) bool { return strings.Contains(s, "the same public key") }) {
		t.Errorf("Warnings leaves out the shared key: %q", w)
	}
	one, _ := json.Marshal(map[string]any{"version": VersionV1, "keys": []map[string]any{
		{"keyid": "a", "algorithm": "ed25519", "public_key_pem": pemOf(t, k.ed.Public()), "status": "trusted"},
		{"keyid": "b", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(t, k.ec.Public()), "status": "trusted"}}})
	if r, err := Parse(one); err != nil || len(r.KeyWarnings()) != 0 {
		t.Errorf("distinct keys: %v, %q", err, r.KeyWarnings())
	}
}
