package lineage

// Warehouse table names, for joining an in-toto dependency that names a
// table to the OpenLineage dataset of that table.
//
// Specifications (checked 2026-12-03):
//
//	OpenLineage naming conventions, docs version 1.55.0
//	  https://openlineage.io/docs/spec/naming
//	  Postgres: namespace postgres://{host}:{port}, name {database}.{schema}.{table}.
//	  The page states no default port, no case rule and no single-URI form;
//	  namespace and name are separate fields.
//	in-toto ResourceURI (attestation repository, main at 50bf01716982)
//	  https://github.com/in-toto/attestation/blob/main/spec/v1/field_types.md#resourceuri
//	  "MUST be case normalized as per section 6.2.2.1 of RFC 3986, meaning
//	  that the scheme and authority MUST be in lowercase."
//
// Only Postgres is supported: MySQL, Snowflake, BigQuery and Redshift wait
// for a fixture of real events (docs/PLAN.md, Phase 14).

import (
	"errors"
	"net/url"
	"strings"
)

// ErrNotWarehouse is returned by WarehouseTable for a URI whose scheme names
// no supported warehouse.
var ErrNotWarehouse = errors.New("not a supported warehouse scheme")

// warehouses maps a lowercase scheme to the function that names a table of
// that warehouse canonically. Each connector has its own function and its
// own test table.
var warehouses = map[string]func(u *url.URL, rawPath string) (string, error){
	"postgres": postgresTable,
}

// WarehouseTable returns raw, a URI naming a warehouse table, in canonical
// form: namespace + "/" + name as the OpenLineage naming conventions write
// them, with the scheme and host in lowercase. Nothing else is changed: the
// conventions say nothing about case or default ports, so names that differ
// in anything but the scheme and host case are different tables.
//
// It returns ErrNotWarehouse for a scheme it does not know, and another
// error, which never repeats raw (it may hold a credential), when the URI
// does not follow the convention exactly. When in doubt it refuses: a
// missed join shows in coverage, a wrong one would not.
func WarehouseTable(raw string) (string, error) {
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return "", ErrNotWarehouse
	}
	f, ok := warehouses[strings.ToLower(scheme)]
	if !ok {
		return "", ErrNotWarehouse
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrURIInvalid
	}
	switch {
	case u.User != nil:
		return "", ErrURIUserInfo
	case u.RawQuery != "" || u.ForceQuery:
		return "", errors.New("has a query")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return "", errors.New("has a fragment")
	case u.Opaque != "":
		return "", errors.New("has no host")
	}
	p := u.RawPath
	if p == "" {
		p = u.EscapedPath()
	}
	return f(u, p)
}

// IsWarehouseTable reports whether s is a warehouse table URI in canonical
// form, as WarehouseTable returns it.
func IsWarehouseTable(s string) bool {
	c, err := WarehouseTable(s)
	return err == nil && c == s
}

// postgresTable: postgres://{host}:{port}/{database}.{schema}.{table}.
//
//   - The port is required and kept: the convention writes {port}, and
//     events from OpenLineage's own integrations carry :5432.
//   - The path is one segment of exactly three non-empty parts made of
//     letters, digits, "_", "$" and "-". A quoted Postgres identifier may
//     hold any character, a "." included; such names are not joined,
//     since a "." would make the three parts ambiguous and an escaped
//     character may be written differently on each side.
func postgresTable(u *url.URL, path string) (string, error) {
	host, port := u.Hostname(), u.Port()
	switch {
	case host == "":
		return "", errors.New("postgres: no host")
	case !hostChars(host):
		return "", errors.New("postgres: the host holds a character other than an ASCII letter, digit, \".\", \"-\" or, in an IPv6 literal, \":\"")
	case port == "":
		return "", errors.New("postgres: no port (the naming convention is postgres://{host}:{port})")
	case !validPort(port):
		return "", errors.New("postgres: port is not a number from 1 to 65535 without leading zeros")
	}
	seg, ok := strings.CutPrefix(path, "/")
	if !ok || seg == "" || strings.Contains(seg, "/") {
		return "", errors.New("postgres: the path is not one segment {database}.{schema}.{table}")
	}
	parts := strings.Split(seg, ".")
	if len(parts) != 3 {
		return "", errors.New("postgres: the name has not exactly three parts {database}.{schema}.{table}")
	}
	for _, p := range parts {
		if p == "" || !identifier(p) {
			return "", errors.New("postgres: a part of {database}.{schema}.{table} is empty or holds a character other than a letter, digit, _, $ or -")
		}
	}
	return "postgres://" + strings.ToLower(u.Host) + "/" + seg, nil
}

func validPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}

// hostChars allows a DNS name or an IPv4 address (letters, digits, "." and
// "-") and, for an IPv6 literal (host is then the part inside the
// brackets), ":" as well. No escape, no zone, nothing outside ASCII.
func hostChars(h string) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

func identifier(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '$' || c == '-') {
			return false
		}
	}
	return true
}

// PostgresHostLower returns s, which starts with a Postgres namespace
// (postgres://host[:port], then anything), with the scheme and host in
// lowercase. RFC 3986 makes both case-insensitive (sections 3.1 and 3.2.2)
// and normalizes them to lowercase (section 6.2.2.1), so
// postgres://DB.Example.com:5432 and postgres://db.example.com:5432 name the
// same server. The port and everything after the authority (database,
// schema, table, a version) are kept byte for byte: quoted Postgres
// identifiers are case-sensitive. Only ASCII letters are lowered.
//
// changed reports whether s was rewritten. A string with another scheme, or
// with user information in its authority, is returned as is.
func PostgresHostLower(s string) (out string, changed bool) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || !strings.EqualFold(scheme, "postgres") {
		return s, false
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	auth, tail := rest[:end], rest[end:]
	if strings.Contains(auth, "@") {
		return s, false
	}
	host, port := auth, ""
	if strings.HasPrefix(auth, "[") {
		if i := strings.Index(auth, "]"); i >= 0 {
			host, port = auth[:i+1], auth[i+1:]
		}
	} else if i := strings.LastIndex(auth, ":"); i >= 0 {
		host, port = auth[:i], auth[i:]
	}
	out = "postgres://" + asciiLower(host) + port + tail
	return out, out != s
}

// PostgresTableName splits s, the series of a Postgres dataset
// (postgres://host:port/{database}.{schema}.{table}, no version), into its
// namespace and its name. ok is false for any other scheme, or when s has
// no authority or no name.
func PostgresTableName(s string) (namespace, name string, ok bool) {
	scheme, rest, found := strings.Cut(s, "://")
	if !found || !strings.EqualFold(scheme, "postgres") {
		return "", "", false
	}
	auth, path, found := strings.Cut(rest, "/")
	if !found || auth == "" || path == "" {
		return "", "", false
	}
	return scheme + "://" + auth, path, true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
