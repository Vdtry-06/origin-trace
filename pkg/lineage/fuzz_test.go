package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// FuzzParse: Parse never panics; a graph it accepts builds without
// panicking and survives a JSON round trip unchanged.
//
//	go test ./pkg/lineage -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	seeds, _ := filepath.Glob(filepath.Join("..", "..", "examples", "*", "graph.json"))
	more, _ := filepath.Glob(filepath.Join("..", "*", "testdata", "graph.json"))
	for _, p := range append(seeds, more...) {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"version":"origin-trace/v1","artifacts":[{"id":"t@1","kind":"dataset","version":"1","series":"t","aliases":["t@2"]}],"edges":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil {
			return
		}
		Build(g)
		once, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		g2, err := Parse(once)
		if err != nil {
			t.Fatalf("a parsed graph does not parse again: %v\n%s", err, once)
		}
		twice, _ := json.Marshal(g2)
		if !bytes.Equal(once, twice) {
			t.Fatalf("round trip changed the graph:\n%s\n%s", once, twice)
		}
	})
}

// FuzzNormalizeURIIdempotent: NormalizeURI never panics, and a URI it
// returns is already normal: normalizing it again gives it back unchanged.
// RedactURI never panics either.
//
//	go test ./pkg/lineage -run '^$' -fuzz FuzzNormalizeURIIdempotent -fuzztime 3m
func FuzzNormalizeURIIdempotent(f *testing.F) {
	for _, s := range []string{
		"s3://Bucket/a/./b/../c/", "HTTPS://Example.COM:443/%7euser/%2f", "file:///tmp/x",
		"gs://b/k%20y", "wasbs://Container@acct.dfs.core.windows.net/p/", "hdfs://[::1]:8020/a//b",
		"urn:example:Thing", "s3://b/a/..", "http://h/%zz", "s3://tok@b/x", "s3://b/x?y#z", "",
		"s3://b/a//", "s3://b/a///", "s3://b/a/.//", "s3://b/a%2Fb/", "file:///x/a/./", "hdfs://h/a/b/..//",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_ = RedactURI(raw)
		u, err := NormalizeURI(raw)
		if err != nil {
			return
		}
		again, err := NormalizeURI(u)
		if err != nil {
			t.Fatalf("NormalizeURI(%q) = %q, which it then rejects: %v", raw, u, err)
		}
		if again != u {
			t.Fatalf("not idempotent: %q -> %q -> %q", raw, u, again)
		}
	})
}

// FuzzNormalizeURIKeepsDistinctPaths: NormalizeURI never joins two
// locations that differ. Two URIs it normalizes to the same string must be
// equal under an independent model of the rules (uriModel); and turning
// one "/" of an object-store path into "%2F" (an escaped "/", which is a
// character of the key, not a separator) always gives a different URI.
//
//	go test ./pkg/lineage -run '^$' -fuzz FuzzNormalizeURIKeepsDistinctPaths -fuzztime 3m
func FuzzNormalizeURIKeepsDistinctPaths(f *testing.F) {
	for _, s := range [][2]string{
		{"s3://b/a%2Fb", "s3://b/a/b"}, {"s3://b/a%2fb", "s3://b/a%2Fb"}, {"s3://b/a//", "s3://b/a"},
		{"S3://B/a/", "s3://b/a"}, {"file:///x/a/../b", "file:///x/b"}, {"s3://b/a/../c", "s3://b/c"},
		{"https://h:443/%7e", "https://h/~"}, {"gs://b/a(1)", "gs://b/a%281%29"}, {"hdfs://h/a/%2E%2E/", "hdfs://h/"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		na, errA := NormalizeURI(a)
		nb, errB := NormalizeURI(b)
		if errA == nil && errB == nil && na == nb {
			ma, okA := uriModel(a)
			mb, okB := uriModel(b)
			if okA && okB && ma != mb {
				t.Fatalf("%q and %q both normalize to %q, but differ: %q vs %q", a, b, na, ma, mb)
			}
		}
		// Object stores: an escaped "/" is never a separator.
		for _, scheme := range []string{"s3", "gs"} {
			base := scheme + "://bucket/" + a
			if _, err := NormalizeURI(base); err != nil {
				continue
			}
			for i, n := 0, 0; i < len(a) && n < 8; i++ {
				if a[i] != '/' {
					continue
				}
				n++
				esc := scheme + "://bucket/" + a[:i] + "%2F" + a[i+1:]
				x, err1 := NormalizeURI(base)
				y, err2 := NormalizeURI(esc)
				if err1 == nil && err2 == nil && x == y {
					t.Fatalf("%q and %q (one / escaped) both normalize to %q", base, esc, x)
				}
				low, err3 := NormalizeURI(scheme + "://bucket/" + a[:i] + "%2f" + a[i+1:])
				if err2 == nil && (err3 != nil || low != y) {
					t.Fatalf("%%2f and %%2F differ: %q vs %q (%v)", low, y, err3)
				}
			}
		}
	})
}

// uriModel is the normalization rule written independently of NormalizeURI,
// for FuzzNormalizeURIKeepsDistinctPaths: the path is split into segments
// at each literal "/", every escape of an unreserved character is decoded
// and every other escape kept (uppercase hex), dot segments are resolved
// unless the scheme is an object store, and one trailing "/" is removed
// unless the path ends in "//". ok is false for a URI it does not model
// (opaque, unparseable).
func uriModel(raw string) (key string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Scheme == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if port := u.Port(); port != "" && port == map[string]string{"http": "80", "https": "443", "ftp": "21"}[scheme] {
		host = strings.TrimSuffix(host, ":"+port)
	}
	user := ""
	if u.User != nil {
		user = u.User.Username()
	}
	written := u.RawPath
	if written == "" {
		written = u.EscapedPath()
	}
	var segs []string
	for _, seg := range strings.Split(written, "/") {
		var b strings.Builder
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c == '%' && i+2 < len(seg) {
				v, err := strconv.ParseUint(seg[i+1:i+3], 16, 8)
				if err != nil {
					return "", false
				}
				c, i = byte(v), i+2
				if !isModelUnreserved(c) {
					fmt.Fprintf(&b, "%%%02X", c)
					continue
				}
			} else if !isModelUnreserved(c) && !strings.ContainsRune("!$&'()*+,;=:@", rune(c)) {
				fmt.Fprintf(&b, "%%%02X", c)
				continue
			}
			b.WriteByte(c)
		}
		segs = append(segs, b.String())
	}
	path := strings.Join(segs, "/")
	if path != "" && !map[string]bool{"s3": true, "gs": true, "wasb": true, "wasbs": true, "abfs": true, "abfss": true}[scheme] {
		var out []string // segments after the leading ""
		rest := segs[1:]
		for i, seg := range rest {
			last := i == len(rest)-1
			switch seg {
			case ".":
			case "..":
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			default:
				out = append(out, seg)
				continue
			}
			if last {
				out = append(out, "")
			}
		}
		path = "/" + strings.Join(out, "/")
		if segs[0] != "" { // a relative path cannot follow an authority
			return "", false
		}
	}
	if strings.HasSuffix(path, "/") && !strings.HasSuffix(path, "//") {
		path = path[:len(path)-1]
	}
	return scheme + "|" + user + "|" + host + "|" + path, true
}

func isModelUnreserved(c byte) bool {
	return strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~", c) >= 0
}
