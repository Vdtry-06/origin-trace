package trust

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Scope limits what a key or identity is trusted to attest (RFC 0004). An
// absent dimension means any; a present one is a non-empty list of
// alternatives, and every present dimension must match. Each is matched
// against signed content only, never against graph.json:
//
//   - evidence: the evidence types the record produces (an in-toto
//     statement gives execution and integrity, a signed influence report
//     influence);
//   - builders: SLSA provenance runDetails.builder.id;
//   - subjects: every subject name of a statement, or every result's to of
//     an influence report; all must match;
//   - methods: an influence report's method.
//
// A subject pattern is an exact string, or a prefix ending in "/" followed
// by one "*", which matches everything below that "/" at any depth. A
// pattern with a scheme ("s3://…") is a URI pattern: it must be in the form
// lineage.NormalizeURI gives, and it only matches subjects that are URIs,
// compared in that form. A subject or pattern path with a "." or ".."
// segment never matches a prefix: object-store URIs keep such segments, so
// normalization cannot remove them.
type Scope struct {
	Evidence []lineage.EvidenceType `json:"evidence,omitempty"`
	Builders []string               `json:"builders,omitempty"`
	Subjects []string               `json:"subjects,omitempty"`
	Methods  []string               `json:"methods,omitempty"`

	subjects []pattern
}

// Claim is what a signed record says about itself, for a scope check. A
// zero value (empty Builder, Method) means the record does not say it: a
// dimension present in the scope then does not match.
type Claim struct {
	Evidence []lineage.EvidenceType
	Builder  string
	Subjects []string
	Method   string
}

// pattern is one parsed subject pattern.
type pattern struct {
	uri    bool
	value  string // the exact value, or the prefix (ending in "/")
	prefix bool
}

var schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

func isURI(s string) bool { return schemeRe.MatchString(s) }

// hasDotSegment reports whether s, a URI or a plain name, has a "." or ".."
// path segment.
func hasDotSegment(s string) bool {
	p := s
	if isURI(s) {
		if u, err := url.Parse(s); err == nil {
			p = u.EscapedPath()
		}
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// ErrSubjectsUnsupported refuses a scope with subjects. A subject name is
// chosen by the signer, while import joins the record to an artifact by
// digest (and to a place by its uri), so a subjects scope would not limit
// which artifacts a key vouches for. Binding subjects to the artifacts of
// the graph is deferred (RFC 0004, "Deferred: binding subjects to
// artifacts"); until then the dimension is refused at load rather than
// ignored, which would trust the key for everything.
var ErrSubjectsUnsupported = errors.New("subjects is not supported in this release: a subject name does not bind the artifact; see RFC 0004")

// subjectsSupported lets this package's tests load subject patterns, whose
// matching the deferred design keeps.
var subjectsSupported = false

// init validates the scope and parses its patterns.
func (s *Scope) init() error {
	if s.Subjects != nil && !subjectsSupported {
		return fmt.Errorf("scope: %w", ErrSubjectsUnsupported)
	}
	for _, d := range []struct {
		name string
		n    int
		nul  bool
	}{{"evidence", len(s.Evidence), s.Evidence == nil}, {"builders", len(s.Builders), s.Builders == nil},
		{"subjects", len(s.Subjects), s.Subjects == nil}, {"methods", len(s.Methods), s.Methods == nil}} {
		if !d.nul && d.n == 0 {
			return fmt.Errorf("scope: %s is empty; leave it out to allow any", d.name)
		}
	}
	if s.Evidence == nil && s.Builders == nil && s.Subjects == nil && s.Methods == nil {
		return fmt.Errorf("scope: no dimension; leave scope out to trust the signer for everything")
	}
	for _, t := range s.Evidence {
		switch t {
		case lineage.Execution, lineage.Integrity, lineage.Influence:
		default:
			return fmt.Errorf("scope: evidence %q (want execution, integrity or influence: the types a signed record produces)", t)
		}
	}
	for _, list := range [][]string{s.Builders, s.Methods} {
		if slices.Contains(list, "") {
			return fmt.Errorf("scope: empty builder or method")
		}
	}
	s.subjects = nil
	for _, p := range s.Subjects {
		pt, err := parsePattern(p)
		if err != nil {
			return fmt.Errorf("scope: subject pattern %q: %w", p, err)
		}
		s.subjects = append(s.subjects, pt)
	}
	return nil
}

func parsePattern(p string) (pattern, error) {
	if p == "" {
		return pattern{}, fmt.Errorf("empty")
	}
	if strings.ContainsAny(p, "?[]") {
		return pattern{}, fmt.Errorf("only an exact string or a prefix ending in /* is allowed")
	}
	pt := pattern{uri: isURI(p), value: p}
	switch n := strings.Count(p, "*"); {
	case n == 0:
	case n == 1 && strings.HasSuffix(p, "/*"):
		pt.prefix, pt.value = true, strings.TrimSuffix(p, "*")
	default:
		return pattern{}, fmt.Errorf("a * is allowed only at the end, after /")
	}
	if hasDotSegment(pt.value) {
		return pattern{}, fmt.Errorf("has a . or .. segment")
	}
	if !pt.uri {
		return pt, nil
	}
	loc := strings.TrimSuffix(pt.value, "/")
	norm, err := lineage.NormalizeURI(loc)
	if err != nil {
		return pattern{}, fmt.Errorf("not a plain location: %w", err)
	}
	if u, _ := url.Parse(norm); u == nil || u.Host == "" {
		return pattern{}, fmt.Errorf("names no host or bucket")
	}
	want, shown := norm, norm
	if pt.prefix {
		want, shown = norm+"/", norm+"/*"
	}
	if want != pt.value {
		return pattern{}, fmt.Errorf("not in normal form; write %q", shown)
	}
	return pt, nil
}

// hasEncodedSeparator reports whether s has an escaped "/" or "\" (%2F,
// %5C, in either case). A tool that decodes them reads more path segments,
// perhaps "..", than the scope check sees, so such a subject matches no
// prefix pattern. An exact pattern can still name it.
func hasEncodedSeparator(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "%2f") || strings.Contains(l, "%5c")
}

// hasBackslash reports whether s has a "\". A tool that reads it as a path
// separator (Windows paths, some archive formats) sees segments the scope
// check does not, perhaps "..", so such a subject matches no prefix
// pattern either.
func hasBackslash(s string) bool { return strings.ContainsRune(s, '\\') }

// matches reports whether subject s matches the pattern.
func (pt pattern) matches(s string) bool {
	if isURI(s) != pt.uri {
		return false
	}
	if pt.uri {
		n, err := lineage.NormalizeURI(s)
		if err != nil {
			return false
		}
		s = n
	}
	if !pt.prefix {
		return s == pt.value
	}
	return !hasDotSegment(s) && !hasEncodedSeparator(s) && !hasBackslash(s) && len(s) > len(pt.value) && strings.HasPrefix(s, pt.value)
}

// Check returns "" when the claim is within the scope, and otherwise why it
// is not. A nil scope allows everything.
func (s *Scope) Check(c Claim) string {
	if s == nil {
		return ""
	}
	if s.Evidence != nil {
		for _, t := range c.Evidence {
			if !slices.Contains(s.Evidence, t) {
				return fmt.Sprintf("evidence %s, not %s", joinTypes(s.Evidence), t)
			}
		}
	}
	if s.Builders != nil && !slices.Contains(s.Builders, c.Builder) {
		if c.Builder == "" {
			return fmt.Sprintf("builders %s, and the record names no builder", strings.Join(s.Builders, ", "))
		}
		return fmt.Sprintf("builders %s, not %s", strings.Join(s.Builders, ", "), c.Builder)
	}
	if s.Methods != nil && !slices.Contains(s.Methods, c.Method) {
		if c.Method == "" {
			return fmt.Sprintf("methods %s, and the record names no method", strings.Join(s.Methods, ", "))
		}
		return fmt.Sprintf("methods %s, not %s", strings.Join(s.Methods, ", "), c.Method)
	}
	if s.Subjects != nil {
		if len(c.Subjects) == 0 {
			return fmt.Sprintf("subjects %s, and the record names no subject", strings.Join(s.Subjects, ", "))
		}
		for _, sub := range c.Subjects {
			if !slices.ContainsFunc(s.subjects, func(pt pattern) bool { return pt.matches(sub) }) {
				return fmt.Sprintf("subjects %s, not %s", strings.Join(s.Subjects, ", "), sub)
			}
		}
	}
	return ""
}

func joinTypes(ts []lineage.EvidenceType) string {
	s := make([]string, len(ts))
	for i, t := range ts {
		s[i] = string(t)
	}
	return strings.Join(s, ", ")
}

// ScopeOf returns the scope of the key or identity named signer: nil when
// it has none or the root does not list it.
func (r *Root) ScopeOf(signer string) *Scope {
	if r == nil {
		return nil
	}
	if k, ok := r.Key(signer); ok {
		return k.Scope
	}
	if id, ok := r.Identity(signer); ok {
		return id.Scope
	}
	return nil
}

// OutOfScope returns why signer, which verified a record making claim c, is
// not trusted for it ("" when it is). The reason names the signer.
func (r *Root) OutOfScope(signer string, c Claim) string {
	if why := r.ScopeOf(signer).Check(c); why != "" {
		return fmt.Sprintf("%s is trusted for %s", signer, why)
	}
	return ""
}

// HasScopes reports whether any key or identity of the root has a scope.
func (r *Root) HasScopes() bool {
	if r == nil {
		return false
	}
	for i := range r.Keys {
		if r.Keys[i].Scope != nil {
			return true
		}
	}
	for i := range r.Identities {
		if r.Identities[i].Scope != nil {
			return true
		}
	}
	return false
}

// EvidenceScope says why the scope of ev's signer does not cover ev, judged
// from what the graph records ("" when it does, or cannot tell). It only
// downgrades, and checks the type of every evidence, the builder of
// execution evidence and the method of influence evidence. Subjects, and
// the builder behind integrity evidence, are not in the graph: verify and
// -reverify check them against the signed record.
func (r *Root) EvidenceScope(ev lineage.Evidence) string {
	ev = ev.Current()
	s := r.ScopeOf(ev.Signer)
	if s == nil {
		return ""
	}
	c := Claim{Evidence: []lineage.EvidenceType{ev.Type}}
	if ev.Type == lineage.Execution || ev.Type == lineage.Integrity {
		// A signed record gives these two only together (SLSA provenance),
		// and verify checks the scope against the whole record: judge each
		// as the record, so that both give verify's answer and reason.
		c.Evidence = []lineage.EvidenceType{lineage.Execution, lineage.Integrity}
	}
	part := Scope{Evidence: s.Evidence}
	switch ev.Type {
	case lineage.Execution:
		c.Builder, part.Builders = ev.Builder, s.Builders
	case lineage.Influence:
		c.Method, part.Methods = ev.Method, s.Methods
	}
	if why := part.Check(c); why != "" {
		return fmt.Sprintf("%s is trusted for %s", ev.Signer, why)
	}
	return ""
}

// coversNothing says why scope s can cover no record, or "" when it can
// cover one. All present dimensions must match, and a record carries only
// some: SLSA provenance gives execution and integrity evidence and a
// builder but no method; an influence report gives influence evidence and
// a method but no builder.
func (s *Scope) coversNothing() string {
	has := func(ts ...lineage.EvidenceType) bool {
		if s.Evidence == nil {
			return true
		}
		for _, t := range ts {
			if slices.Contains(s.Evidence, t) {
				return true
			}
		}
		return false
	}
	provenance := has(lineage.Execution, lineage.Integrity) && s.Methods == nil
	report := has(lineage.Influence) && s.Builders == nil
	if provenance || report {
		return ""
	}
	switch {
	case s.Builders != nil && s.Methods != nil:
		return "it lists both builders and methods, but a provenance names no method and an influence report no builder, so it covers no record; use one key or identity for each kind of record"
	case s.Builders != nil:
		return "it lists builders, which only a provenance names, but its evidence does not include execution or integrity, so it covers no record"
	default:
		return "it lists methods, which only an influence report names, but its evidence does not include influence, so it covers no record"
	}
}

// ScopeWarnings lists the scopes of r that can cover no record: a key or
// identity with such a scope signs nothing valid. They are loaded anyway,
// since out_of_scope is the safe answer.
func (r *Root) ScopeWarnings() []string {
	if r == nil {
		return nil
	}
	var w []string
	for i := range r.Keys {
		if s := r.Keys[i].Scope; s != nil {
			if why := s.coversNothing(); why != "" {
				w = append(w, fmt.Sprintf("key %s: scope: %s", r.Keys[i].KeyID, why))
			}
		}
	}
	for i := range r.Identities {
		if s := r.Identities[i].Scope; s != nil {
			if why := s.coversNothing(); why != "" {
				w = append(w, fmt.Sprintf("identity %s: scope: %s", r.Identities[i].ID, why))
			}
		}
	}
	return w
}
