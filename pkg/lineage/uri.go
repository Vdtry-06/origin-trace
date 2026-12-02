package lineage

// URI normalization, for joining records that name the same location.
//
// Specifications (checked 2026-12-01):
//
//	RFC 3986, Uniform Resource Identifier: Generic Syntax
//	  https://www.rfc-editor.org/rfc/rfc3986  §5.2.4 (remove_dot_segments),
//	  §6.2.2 (syntax-based normalization), §6.2.3 (scheme-based normalization)
//	in-toto ResourceURI: "MUST be case normalized as per section 6.2.2.1 of RFC 3986"
//	  https://github.com/in-toto/attestation/blob/main/spec/v1/field_types.md#ResourceURI

import (
	"errors"
	"net/url"
	"strings"
)

// defaultPorts are removed by scheme-based normalization (RFC 3986 §6.2.3).
var defaultPorts = map[string]string{"http": "80", "https": "443", "ftp": "21"}

// objectStoreSchemes name objects by key, not by a hierarchy of
// directories: "." and ".." are ordinary characters of a key, so dot
// segments are kept (s3://b/a/../c and s3://b/c are different objects).
var objectStoreSchemes = map[string]bool{"s3": true, "gs": true, "wasb": true, "wasbs": true, "abfs": true, "abfss": true}

// azureSchemes put the storage container in the user part of the authority
// (container@account.dfs.core.windows.net), so it is part of the location.
// Every other scheme's user information is treated as a possible credential
// (https://<token>@github.com/...): never kept, printed or stored.
var azureSchemes = map[string]bool{"wasbs": true, "wasb": true, "abfs": true, "abfss": true}

// Errors of NormalizeURI. They never contain the URI, which may hold a
// credential.
var (
	ErrURIInvalid  = errors.New("not a valid URI")
	ErrURIUserInfo = errors.New("has user information (possibly a credential); not recorded")
)

// NormalizeURI returns raw in a canonical form, so that two URIs naming the
// same location compare equal:
//
//   - scheme and host are lowercased (§6.2.2.1);
//   - percent-encoding is made canonical on the path as written, never on
//     a decoded one: only unreserved characters are decoded (§6.2.2.2),
//     other escapes get uppercase hex digits (§6.2.2.1), and reserved
//     characters stay as written, so "a%2Fb" and "a%2fb" are the same
//     path but "a/b" is not; a character not allowed in a URI is encoded;
//   - "." and ".." segments are removed (§6.2.2.3, §5.2.4), except for the
//     object stores in objectStoreSchemes, where they are part of a key;
//   - a default port is removed (§6.2.3);
//   - beyond RFC 3986, one trailing "/" is removed, because object stores
//     and OpenLineage name "bucket/prefix" and "bucket/prefix/" alike; a
//     path ending in "//" is kept as is, since "prefix//" names an empty
//     key segment, not "prefix".
//
// The result is normal: normalizing it again returns it unchanged. When in
// doubt, two URIs are kept apart: a missed join shows in coverage, a wrong
// one would not.
//
// A URI with no scheme, a query or a fragment is an error: such a URI is
// not a plain location and is never joined. So is one with user
// information, except the container name of Azure's wasbs, wasb, abfs and
// abfss (never with a password). Errors never repeat the URI.
func NormalizeURI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrURIInvalid // url.Parse errors quote the input
	}
	switch {
	case u.Scheme == "":
		return "", errors.New("no scheme")
	case u.User != nil && (hasPassword(u) || !azureSchemes[strings.ToLower(u.Scheme)]):
		return "", ErrURIUserInfo
	case u.RawQuery != "" || u.ForceQuery:
		return "", errors.New("has a query")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return "", errors.New("has a fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Opaque != "" {
		return scheme + ":" + u.Opaque, nil
	}
	host := strings.ToLower(u.Host) // keeps the brackets of an IPv6 literal

	if p := u.Port(); p != "" && p == defaultPorts[scheme] {
		host = strings.TrimSuffix(host, ":"+p)
	}
	// u.RawPath is the path as written whenever it differs from Go's own
	// encoding of the decoded u.Path; otherwise that encoding is the path
	// as written. Never work on u.Path: it has %2F decoded to "/".
	raw = u.RawPath
	if raw == "" {
		raw = u.EscapedPath()
	}
	p := canonicalEscapes(raw)
	if !objectStoreSchemes[scheme] {
		p = removeDotSegments(p)
	}
	if strings.HasSuffix(p, "/") && !strings.HasSuffix(p, "//") {
		p = p[:len(p)-1]
	}
	decoded, err := url.PathUnescape(p)
	if err != nil {
		return "", ErrURIInvalid
	}
	out := &url.URL{Scheme: scheme, Host: host, Path: decoded, RawPath: p}
	if u.User != nil { // an Azure container name, case-sensitive
		out.User = url.User(u.User.Username())
	}
	return out.String(), nil
}

// canonicalEscapes returns the escaped path p with every escape of an
// unreserved character decoded, every other escape in uppercase hex, and
// every byte not allowed in a path encoded. Reserved characters, escaped
// or not, are left as they are: decoding "%2F" would change the path.
func canonicalEscapes(p string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '%' && i+2 < len(p) && isHexDigit(p[i+1]) && isHexDigit(p[i+2]):
			d := unhex(p[i+1])<<4 | unhex(p[i+2])
			if isUnreserved(d) {
				b.WriteByte(d)
			} else {
				b.WriteByte('%')
				b.WriteByte(hex[d>>4])
				b.WriteByte(hex[d&15])
			}
			i += 2
		case isUnreserved(c) || strings.IndexByte("/!$&'()*+,;=:@", c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// isUnreserved reports whether c is an unreserved character (RFC 3986 §2.3).
func isUnreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// RedactURI returns raw for display: user information (except an Azure
// container name), query and fragment removed, so that a credential in a
// URI is never printed or stored. Unparseable input gives a placeholder.
func RedactURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable URI)"
	}
	if u.User != nil {
		if azureSchemes[strings.ToLower(u.Scheme)] {
			u.User = url.User(u.User.Username())
		} else {
			u.User = nil
		}
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	if u.Opaque != "" {
		return u.Scheme + ":" + u.Opaque
	}
	return u.String()
}

func hasPassword(u *url.URL) bool {
	if u.User == nil {
		return false
	}
	_, set := u.User.Password()
	return set
}

// removeDotSegments is RFC 3986 §5.2.4.
func removeDotSegments(in string) string {
	var out []string
	segs := strings.Split(in, "/")
	for i, s := range segs {
		switch s {
		case ".":
			if i == len(segs)-1 {
				out = append(out, "")
			}
		case "..":
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			if i == len(segs)-1 {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return strings.Join(out, "/")
}
