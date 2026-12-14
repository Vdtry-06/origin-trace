package lineage

import (
	"strings"
	"testing"
)

func TestNormalizeURI(t *testing.T) {
	for in, want := range map[string]string{
		"s3://example-raw/photos-2026-10/":          "s3://example-raw/photos-2026-10", // trailing slash
		"S3://Example-Raw/photos-2026-10":           "s3://example-raw/photos-2026-10", // scheme and host case
		"s3://bucket/Path/Case":                     "s3://bucket/Path/Case",           // path case is kept
		"s3://bucket/a/./b/../c":                    "s3://bucket/a/./b/../c",          // object store: dots are key characters
		"file:///data/a/./b/../c":                   "file:///data/a/c",                // dot segments
		"hdfs://nn:8020/a/./b/../c/":                "hdfs://nn:8020/a/c",
		"s3://bucket/%7Euser/%2a":                   "s3://bucket/~user/%2A", // unreserved decoded, hex uppercased
		"s3://bucket/with%20space":                  "s3://bucket/with%20space",
		"https://Host.example.com:443/x":            "https://host.example.com/x", // default port
		"https://host.example.com:8443/x":           "https://host.example.com:8443/x",
		"hdfs://namenode:8020/data/x":               "hdfs://namenode:8020/data/x",
		"file:///data/x/":                           "file:///data/x",
		"s3://bucket":                               "s3://bucket",
		"s3://bucket/":                              "s3://bucket",
		"https://[2001:DB8::1]:443/a":               "https://[2001:db8::1]/a",
		"pkg:pypi/torch@2.12.1":                     "pkg:pypi/torch@2.12.1", // opaque: scheme lowercased only
		"git+https://github.com/example/x@v1":       "git+https://github.com/example/x@v1",
		"wasbs://Data@Acct.dfs.core.windows.net/x/": "wasbs://Data@acct.dfs.core.windows.net/x", // user info kept, host lowercased
	} {
		got, err := NormalizeURI(in)
		if err != nil || got != want {
			t.Errorf("NormalizeURI(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"no-scheme/path",
		"s3://user:secret@bucket/x", // credentials
		"s3://bucket/x?versionId=3", // query
		"s3://bucket/x#frag",        // fragment
		"s3://bucket/x#",            // empty fragment
		"https://host/x?",           // empty query
		"%zz://bad",
	} {
		if got, err := NormalizeURI(bad); err == nil {
			t.Errorf("NormalizeURI(%q) = %q, want an error", bad, got)
		}
	}
}

// TestNormalizeURIIssue32 holds the cases of issue #32: a trailing "/" is
// removed once, never repeatedly, so normalizing is idempotent; and a
// reserved character stays escaped, so "%2F" is never "/".
func TestNormalizeURIIssue32(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"s3://b/a/", "s3://b/a"},
		{"s3://b/a//", "s3://b/a//"},
		{"s3://b/a///", "s3://b/a///"},
		{"s3://b/a/./", "s3://b/a/."},
		{"s3://b/a/.//", "s3://b/a/.//"},
		{"s3://b/", "s3://b"},
		{"s3://b//", "s3://b//"},
		{"s3://b/a%2Fb", "s3://b/a%2Fb"},
		{"s3://b/a%2fb", "s3://b/a%2Fb"},
		{"s3://b/a/b", "s3://b/a/b"},
		{"s3://b/a%2F", "s3://b/a%2F"}, // an escaped "/" is not a trailing "/"
		{"s3://b/%7euser/%41%2a", "s3://b/~user/A%2A"},
		{"s3://b/a(1)", "s3://b/a(1)"},         // reserved, as written
		{"s3://b/a%281%29", "s3://b/a%281%29"}, // ... and escaped: not the same path
		{"s3://b/a b", "s3://b/a%20b"},         // not allowed in a URI: encoded
		{"s3://b/caf%c3%a9", "s3://b/caf%C3%A9"},
		{"file:///x/a/./", "file:///x/a"},
		{"file:///x/a/.//", "file:///x/a//"},
		{"hdfs://nn/a%2F../b", "hdfs://nn/a%2F../b"}, // "a%2F.." is one segment, not ".."
		{"hdfs://nn/a/%2E%2E/b", "hdfs://nn/b"},      // "%2E%2E" is ".."
	} {
		got, err := NormalizeURI(c.in)
		if err != nil || got != c.want {
			t.Errorf("NormalizeURI(%q) = %q, %v; want %q", c.in, got, err, c.want)
			continue
		}
		if again, err := NormalizeURI(got); err != nil || again != got {
			t.Errorf("NormalizeURI(%q) = %q, %v; not idempotent", got, again, err)
		}
	}
	same := func(a, b string) bool {
		x, err1 := NormalizeURI(a)
		y, err2 := NormalizeURI(b)
		return err1 == nil && err2 == nil && x == y
	}
	if !same("s3://b/a%2Fb", "s3://b/a%2fb") {
		t.Error("a%2Fb and a%2fb differ")
	}
	for _, pair := range [][2]string{
		{"s3://b/a%2Fb", "s3://b/a/b"},
		{"s3://b/a//", "s3://b/a"},
		{"s3://b//", "s3://b"},
		{"s3://b/a/../c", "s3://b/c"},
		{"s3://b/a(1)", "s3://b/a%281%29"},
	} {
		if same(pair[0], pair[1]) {
			t.Errorf("%s and %s normalize to the same URI", pair[0], pair[1])
		}
	}
}

func TestNameJoinValidation(t *testing.T) {
	ok := Artifact{ID: "a", Kind: "dataset", Digests: DigestSet("sha256:ab"), URI: "s3://b/x", Names: []Name{{Name: "s3://b/x", Basis: "uri", Source: "openlineage", URI: "s3://b/x"}}}
	if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{ok}}); HasErrors(issues) {
		t.Fatal(issues)
	}
	for name, a := range map[string]Artifact{
		"missing dataset": {ID: "a", Kind: "dataset", URI: "s3://b/x", Names: []Name{{Name: "", Basis: "uri", Source: "openlineage", URI: "s3://b/x"}}},
		"other uri":       {ID: "a", Kind: "dataset", URI: "s3://b/x", Names: []Name{{Name: "d", Basis: "uri", Source: "openlineage", URI: "s3://b/y"}}},
		"no uri":          {ID: "a", Kind: "dataset", Names: []Name{{Name: "d", Basis: "uri", Source: "openlineage", URI: "s3://b/x"}}},
	} {
		if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{a}}); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
}

const secret = "ghp_secret"

func TestNormalizeURIUserInfo(t *testing.T) {
	// Azure keeps its container name; every other scheme's user part may be a token.
	for in, want := range map[string]string{
		"abfss://Data@acct.dfs.core.windows.net/x": "abfss://Data@acct.dfs.core.windows.net/x",
		"wasb://c@acct.blob.core.windows.net/y/":   "wasb://c@acct.blob.core.windows.net/y",
	} {
		if got, err := NormalizeURI(in); err != nil || got != want {
			t.Errorf("NormalizeURI(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"https://" + secret + "@github.com/org/repo",
		"git+https://" + secret + "@github.com/org/repo@refs/heads/main",
		"s3://" + secret + "@bucket/x",
		"wasbs://c:" + secret + "@acct.dfs.core.windows.net/x", // a password, even on Azure
		"%zz://" + secret, // unparseable: url.Parse would quote it
		"https://host/x?token=" + secret,
	} {
		got, err := NormalizeURI(in)
		if err == nil || got != "" || strings.Contains(err.Error(), secret) {
			t.Errorf("NormalizeURI(%q) = %q, %v", in, got, err)
		}
	}
}

func TestRedactURI(t *testing.T) {
	for in, want := range map[string]string{
		"git+https://" + secret + "@github.com/org/repo@refs/heads/main": "git+https://github.com/org/repo@refs/heads/main",
		"https://u:" + secret + "@host/p?token=" + secret + "#" + secret: "https://host/p",
		"wasbs://data:" + secret + "@acct.dfs.core.windows.net/x":        "wasbs://data@acct.dfs.core.windows.net/x",
		"%zz://" + secret:                  "(unparseable URI)",
		"s3://example-raw/photos-2026-10/": "s3://example-raw/photos-2026-10/", // nothing to remove: unchanged
		"pkg:pypi/torch@2.12.1":            "pkg:pypi/torch@2.12.1",
	} {
		if got := RedactURI(in); got != want || strings.Contains(got, secret) {
			t.Errorf("RedactURI(%q) = %q; want %q", in, got, want)
		}
	}
}
