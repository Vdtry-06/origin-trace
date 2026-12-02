package lineage

import "testing"

func TestNormalizeURI(t *testing.T) {
	for in, want := range map[string]string{
		"s3://example-raw/photos-2026-10/":          "s3://example-raw/photos-2026-10", // trailing slash
		"S3://Example-Raw/photos-2026-10":           "s3://example-raw/photos-2026-10", // scheme and host case
		"s3://bucket/Path/Case":                     "s3://bucket/Path/Case",           // path case is kept
		"s3://bucket/a/./b/../c":                    "s3://bucket/a/c",                 // dot segments
		"s3://bucket/%7Euser/%2a":                   "s3://bucket/~user/%2A",           // unreserved decoded, hex uppercased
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

func TestNameJoinValidation(t *testing.T) {
	ok := Artifact{ID: "a", Kind: "dataset", Digest: "sha256:ab", URI: "s3://b/x",
		NameJoins: []NameJoin{{Source: "openlineage", Dataset: "s3://b/x", URI: "s3://b/x"}}}
	if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{ok}}); HasErrors(issues) {
		t.Fatal(issues)
	}
	for name, a := range map[string]Artifact{
		"missing dataset": {ID: "a", Kind: "dataset", URI: "s3://b/x", NameJoins: []NameJoin{{Source: "openlineage", URI: "s3://b/x"}}},
		"other uri":       {ID: "a", Kind: "dataset", URI: "s3://b/x", NameJoins: []NameJoin{{Source: "openlineage", Dataset: "d", URI: "s3://b/y"}}},
		"no uri":          {ID: "a", Kind: "dataset", NameJoins: []NameJoin{{Source: "openlineage", Dataset: "d", URI: "s3://b/x"}}},
	} {
		if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{a}}); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
}
