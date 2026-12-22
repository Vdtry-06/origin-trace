package trust

// Sigstore certificate identities (keyless signing).
//
// A Fulcio certificate binds a short-lived key to the OIDC identity of the
// signer. For GitHub Actions, the identity is the workflow that ran, and the
// certificate carries it as its Subject Alternative Name (SAN) and as X.509
// extensions. Sources, read 2026-12-03:
//
//   - Fulcio OID extensions, sigstore/fulcio v1.10.2, docs/oid-info.md:
//     1.3.6.1.4.1.57264.1.8 Issuer (V2), .11 Runner Environment,
//     .12 Source Repository URI, .14 Source Repository Ref,
//     .15 Source Repository Identifier, .17 Source Repository Owner Identifier.
//   - How gh attestation verify binds an identity, cli/cli v2.106.0,
//     pkg/cmd/attestation/verify/policy.go and verification/extensions.go:
//     the SAN pattern for a workflow is anchored at both ends, because
//     sigstore-go matches SAN regexps unanchored (a pin on release.yml
//     would otherwise admit release.yml.attacker.yml, and a ref pin on
//     refs/heads/main would admit a branch named main@refs/heads/x); URIs
//     compare case-insensitively, refs case-sensitively.
//
// This file only matches a certificate's identity against the trust root.
// It does not parse or verify certificates: origin-trace-keyless does that
// with sigstore-go and passes the result here as a CertIdentity.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// GitHubHosted is the Runner Environment extension of a GitHub-hosted runner.
const GitHubHosted = "github-hosted"

// Identity is one trusted (or revoked) signer identity of the trust root:
//
//	{"id": "origin-trace-release",
//	 "issuer": "https://token.actions.githubusercontent.com",
//	 "source_repository": "https://github.com/Vdtry-06/origin-trace",
//	 "source_repository_id": "1093822735", "source_repository_owner_id": "123456",
//	 "signer_workflow": "Vdtry-06/origin-trace/.github/workflows/release.yml",
//	 "ref": "refs/tags/v.*", "deny_self_hosted_runners": true, "status": "trusted"}
type Identity struct {
	ID string `json:"id"`
	// Issuer is the OIDC issuer, compared exactly.
	Issuer string `json:"issuer"`
	// SourceRepository is the repository the workflow ran for, as a URL
	// (https://github.com/owner/repo), compared case-insensitively.
	SourceRepository string `json:"source_repository"`
	// SourceRepositoryID and SourceRepositoryOwnerID, when set, must equal
	// the certificate's numeric identifiers. A name can be taken over by
	// whoever registers it after a rename or deletion; an ID cannot.
	SourceRepositoryID      string `json:"source_repository_id,omitempty"`
	SourceRepositoryOwnerID string `json:"source_repository_owner_id,omitempty"`
	// SignerWorkflow is the workflow file that signed, as
	// owner/repo/.github/workflows/file.yml on SourceRepository's host. Empty
	// means any workflow of SourceRepository.
	SignerWorkflow string `json:"signer_workflow,omitempty"`
	// Ref is a regular expression the source ref (refs/heads/main,
	// refs/tags/v1.0.0) must match whole: it is anchored at both ends. When
	// the signer workflow is in SourceRepository, the SAN's ref must match too.
	Ref string `json:"ref"`
	// DenySelfHostedRunners rejects certificates from self-hosted runners.
	DenySelfHostedRunners bool   `json:"deny_self_hosted_runners,omitempty"`
	Status                Status `json:"status"`
	RevokedAt             string `json:"revoked_at,omitempty"`
	RevocationReason      Reason `json:"revocation_reason,omitempty"`
	// Scope limits what the identity is trusted to attest; nil: everything.
	Scope *Scope `json:"scope,omitempty"`

	revokedAt time.Time
	ref       *regexp.Regexp
	san       *regexp.Regexp
}

// CertIdentity is what a verified Fulcio certificate says about its signer.
type CertIdentity struct {
	SAN                     string
	Issuer                  string
	SourceRepositoryURI     string
	SourceRepositoryID      string
	SourceRepositoryOwnerID string
	SourceRepositoryRef     string
	RunnerEnvironment       string
}

func (id *Identity) reason() Reason {
	if id.RevocationReason == "" {
		return Compromised
	}
	return id.RevocationReason
}

// RevocationTime returns when the identity was revoked; ok is false for
// trusted identities.
func (id *Identity) RevocationTime() (t time.Time, ok bool) {
	return id.revokedAt, id.Status == Revoked
}

func (id *Identity) init() error {
	t, err := checkStatus("identity", id.Status, id.RevokedAt, id.RevocationReason)
	if err != nil {
		return err
	}
	id.revokedAt = t
	if id.Issuer == "" {
		return fmt.Errorf("empty issuer")
	}
	repo, err := url.Parse(id.SourceRepository)
	if err != nil || repo.Scheme != "https" || repo.Host == "" || repo.User != nil ||
		repo.RawQuery != "" || repo.Fragment != "" || strings.Count(strings.Trim(repo.Path, "/"), "/") != 1 ||
		strings.HasSuffix(repo.Path, "/") {
		return fmt.Errorf("source_repository %q is not https://<host>/<owner>/<repo>", id.SourceRepository)
	}
	for name, v := range map[string]string{"source_repository_id": id.SourceRepositoryID, "source_repository_owner_id": id.SourceRepositoryOwnerID} {
		if v != "" && strings.Trim(v, "0123456789") != "" {
			return fmt.Errorf("%s %q is not a number", name, v)
		}
	}
	// The ref is matched whole; anchors written out are accepted and dropped.
	id.Ref = strings.TrimPrefix(id.Ref, "^")
	if strings.HasSuffix(id.Ref, "$") && !strings.HasSuffix(id.Ref, `\$`) {
		id.Ref = strings.TrimSuffix(id.Ref, "$")
	}
	if id.Ref == "" {
		return fmt.Errorf("empty ref: give the refs to trust, e.g. refs/tags/v.* or refs/heads/main")
	}
	// Compiled alone first: a ref that is not a whole expression, such as
	// "main)|(.*", would close the group below and escape the anchors.
	if _, err = regexp.Compile(id.Ref); err != nil {
		return fmt.Errorf("ref: %w", err)
	}
	if id.ref, err = regexp.Compile("^(?:" + id.Ref + ")$"); err != nil {
		return fmt.Errorf("ref: %w", err)
	}
	host := "https://" + repo.Host + "/"
	var san string
	switch {
	case id.SignerWorkflow == "":
		// Any workflow file of the source repository, at the source ref.
		san = "(?i:" + regexp.QuoteMeta(id.SourceRepository+"/.github/workflows/") + `)[^/]+\.ya?ml@(?:` + id.Ref + ")"
	default:
		w := id.SignerWorkflow
		parts := strings.Split(w, "/")
		if len(parts) != 5 || parts[2] != ".github" || parts[3] != "workflows" || parts[0] == "" || parts[1] == "" ||
			!(strings.HasSuffix(parts[4], ".yml") || strings.HasSuffix(parts[4], ".yaml")) || strings.Contains(w, "@") {
			return fmt.Errorf("signer_workflow %q is not <owner>/<repo>/.github/workflows/<file>.yml (without @ref)", w)
		}
		ownRepo := strings.EqualFold(parts[0]+"/"+parts[1], strings.Trim(repo.Path, "/"))
		ref := `refs/.*|[0-9a-fA-F]+` // a reusable workflow's own ref
		if ownRepo {
			ref = id.Ref
		}
		san = "(?i:" + regexp.QuoteMeta(host+parts[0]+"/"+parts[1]+"/") + ")" + regexp.QuoteMeta(".github/workflows/"+parts[4]) + "@(?:" + ref + ")"
	}
	id.san = regexp.MustCompile("^" + san + "$")
	return nil
}

// Identity returns the identity with the given ID.
func (r *Root) Identity(id string) (*Identity, bool) {
	if r == nil {
		return nil, false
	}
	i, ok := r.identByID[id]
	if !ok {
		return nil, false
	}
	return &r.Identities[i], true
}

// CompromisedIdentities returns the IDs of the identities revoked as
// compromised, in trust-root order.
func (r *Root) CompromisedIdentities() []string {
	if r == nil {
		return nil
	}
	var ids []string
	for i := range r.Identities {
		if id := &r.Identities[i]; id.Status == Revoked && id.reason() == Compromised {
			ids = append(ids, id.ID)
		}
	}
	return ids
}

// Warnings lists what the trust root allows but should not: identities
// that do not pin source_repository_id, so a repository created later under
// the same name (after a rename or deletion) would match them; and
// compromised identities limited to some refs, so a certificate for another
// ref escapes them; keys that share a public key (KeyWarnings); and scopes
// that cover no record (ScopeWarnings).
func (r *Root) Warnings() []string {
	if r == nil {
		return nil
	}
	var w []string
	for _, id := range r.Identities {
		if id.SourceRepositoryID == "" {
			w = append(w, fmt.Sprintf("identity %s: no source_repository_id: a repository created later as %s would match; pin its numeric ID (gh api repos/<owner>/<repo> -q .id)",
				id.ID, id.SourceRepository))
		}
		if id.Status == Revoked && id.reason() == Compromised && id.Ref != ".*" {
			w = append(w, fmt.Sprintf("identity %s: compromised with ref %q: a certificate for another ref is not matched by it, and may match a trusted identity instead; use \".*\" unless only those refs were compromised",
				id.ID, id.Ref))
		}
	}
	w = append(w, r.KeyWarnings()...)
	return append(w, r.ScopeWarnings()...)
}

// mismatch returns why c is not this identity, or "" if it is.
func (id *Identity) mismatch(c CertIdentity) string {
	switch {
	case c.Issuer != id.Issuer:
		return fmt.Sprintf("issuer %q, want %q", c.Issuer, id.Issuer)
	case !strings.EqualFold(c.SourceRepositoryURI, id.SourceRepository):
		return fmt.Sprintf("source repository %q, want %q", c.SourceRepositoryURI, id.SourceRepository)
	case id.SourceRepositoryID != "" && c.SourceRepositoryID != id.SourceRepositoryID:
		return fmt.Sprintf("source repository ID %q, want %q (renamed, or another repository under the same name?)", c.SourceRepositoryID, id.SourceRepositoryID)
	case id.SourceRepositoryOwnerID != "" && c.SourceRepositoryOwnerID != id.SourceRepositoryOwnerID:
		return fmt.Sprintf("source repository owner ID %q, want %q", c.SourceRepositoryOwnerID, id.SourceRepositoryOwnerID)
	case !id.ref.MatchString(c.SourceRepositoryRef):
		return fmt.Sprintf("ref %q does not match %q", c.SourceRepositoryRef, id.Ref)
	case !id.san.MatchString(c.SAN):
		return fmt.Sprintf("signer %q is not the workflow %s", c.SAN, id.wantSigner())
	// deny_self_hosted_runners narrows what is trusted, never what is
	// revoked: an entry revoked as a copy of a trusted one must still match
	// a certificate from a self-hosted runner.
	case id.DenySelfHostedRunners && id.Status == Trusted && c.RunnerEnvironment != GitHubHosted:
		return fmt.Sprintf("runner environment %q, want %s", c.RunnerEnvironment, GitHubHosted)
	}
	return ""
}

func (id *Identity) wantSigner() string {
	if id.SignerWorkflow == "" {
		return "of " + id.SourceRepository
	}
	return id.SignerWorkflow
}

// MatchIdentity returns the identity of the trust root that certificate
// identity c matches. When several match, rejection wins:
//
//  1. a revoked identity whose reason is compromised, whatever else matches:
//     a broader trusted identity must not hide that a narrower one was
//     compromised;
//  2. else a trusted identity (so a rotated identity's successor applies);
//  3. else a revoked (rotated) identity.
//
// Among revoked identities, compromised comes before rotated, and for the
// same reason the earliest revoked_at wins. The order of identities in the
// trust root never matters. When none matches it returns nil and why each
// identity did not.
func (r *Root) MatchIdentity(c CertIdentity) (*Identity, []string) {
	if r == nil {
		return nil, []string{"no trust root"}
	}
	var trusted, revoked *Identity
	var why []string
	for i := range r.Identities {
		id := &r.Identities[i]
		if m := id.mismatch(c); m != "" {
			why = append(why, id.ID+": "+m)
			continue
		}
		switch {
		case id.Status == Trusted:
			if trusted == nil {
				trusted = id
			}
		case revoked == nil || rejectsFirst(id, revoked):
			revoked = id
		}
	}
	switch {
	case revoked != nil && revoked.reason() == Compromised:
		return revoked, nil
	case trusted != nil:
		return trusted, nil
	case revoked != nil:
		return revoked, nil
	}
	if len(r.Identities) == 0 {
		why = append(why, "the trust root lists no identities")
	}
	return nil, why
}

// rejectsFirst reports whether revoked identity a takes precedence over
// revoked identity b: compromised before rotated, then the earliest
// revoked_at.
func rejectsFirst(a, b *Identity) bool {
	if ac, bc := a.reason() == Compromised, b.reason() == Compromised; ac != bc {
		return ac
	}
	return a.revokedAt.Before(b.revokedAt)
}
