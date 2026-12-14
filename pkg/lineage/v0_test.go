package lineage

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// v0Doc is a graph in format origin-trace/v0 with every field that format
// v1 changes: a digest, a version and its series, an alias, a name join.
const v0Doc = `{"version":"origin-trace/v0","artifacts":[
 {"id":"ns/t@1","kind":"dataset","kind_assumed":true,"name":"t","digest":"sha256:aa","series":"ns/t","version":"1","aliases":["ns/t@3"]},
 {"id":"ns/t@2","kind":"dataset","series":"ns/t","version":"2"},
 {"id":"s3://b/x","kind":"model","digest":"sha512:bb","uri":"s3://b/x","name_joins":[{"source":"openlineage","dataset":"s3://b/x","uri":"s3://b/x"}]},
 {"id":"odd","kind":"dataset","digest":"abcd"}
],"edges":[{"from":"ns/t@1","to":"s3://b/x","relation":"r","evidence":[{"type":"declared"}]}],
"policies":[{"id":"p","source":"ns/t@3","trigger":"use"}]}`

func TestParseV0Upgrades(t *testing.T) {
	g, err := Parse([]byte(v0Doc))
	if err != nil {
		t.Fatal(err)
	}
	if g.Version != Version || g.ReadFrom != VersionV0 {
		t.Errorf("version %q read from %q", g.Version, g.ReadFrom)
	}
	want := []Artifact{
		{ID: "ns/t@1", Kind: "dataset", KindAssumed: true, Name: "t", Digests: map[string]string{"sha256": "aa"},
			Series: []Membership{{Series: "ns/t", Version: "1", Basis: BasisDigest, Source: SourceGraphV0}, {Series: "ns/t", Version: "3", Basis: BasisDigest, Source: SourceGraphV0}}},
		{ID: "ns/t@2", Kind: "dataset", Series: []Membership{{Series: "ns/t", Version: "2", Basis: BasisName, Source: SourceGraphV0}}},
		// Content whose ID was its uri takes the ID of its digest, and is
		// a version of the place at the uri.
		{ID: "sha512:bb", Kind: "model", Digests: map[string]string{"sha512": "bb"}, URI: "s3://b/x",
			Names:  []Name{{Name: "s3://b/x", Basis: BasisName, Source: SourceGraphV0}, {Name: "s3://b/x", Basis: BasisURI, Source: SourceGraphV0, URI: "s3://b/x"}},
			Series: []Membership{{Series: "s3://b/x", Basis: BasisDigest, Source: SourceGraphV0}}},
		{ID: "odd", Kind: "dataset", Digests: map[string]string{"": "abcd"}},
	}
	if !reflect.DeepEqual(g.Artifacts, want) {
		t.Errorf("artifacts\n%+v\nwant\n%+v", g.Artifacts, want)
	}
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	// A digest without an algorithm is warned about, as format v0 did.
	if !strings.Contains(issuesString(issues), `digest "abcd" is not <alg>:<lowercase hex>`) {
		t.Errorf("issues %v", issues)
	}
	for target, want := range map[string]string{"ns/t@3": "ns/t@1", "ns/t": "ns/t@1 ns/t@2", "s3://b/x": "sha512:bb"} {
		if got := strings.Join(ix.Resolve(target), " "); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", target, got, want)
		}
	}
	if got := ix.Graph.Artifacts[2].NameJoins(); len(got) != 1 || got[0] != (NameJoin{Source: SourceGraphV0, Dataset: "s3://b/x", URI: "s3://b/x"}) {
		t.Errorf("name joins %+v", got)
	}

	// Written, it is format v1, and reads back the same.
	b, err := Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"version": "origin-trace/v1"`, `"digests"`, `"names"`} {
		if !bytes.Contains(b, []byte(s)) {
			t.Errorf("written graph has no %s:\n%s", s, b)
		}
	}
	for _, s := range []string{`"digest":`, `"aliases"`, `"name_joins"`} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("written graph still has %s:\n%s", s, b)
		}
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if back.ReadFrom != "" {
		t.Errorf("a v1 graph read from %q", back.ReadFrom)
	}
	again, _ := Marshal(back)
	if !bytes.Equal(b, again) {
		t.Errorf("v1 round trip differs:\n%s\n%s", b, again)
	}
}

// TestParseV0Strict: format v0 is read as strictly as before; a v1 field
// in a v0 graph, or a v0 field in a v1 graph, is refused.
func TestParseV0Strict(t *testing.T) {
	for name, doc := range map[string]string{
		"v1 field in v0":          `{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"x","digests":{"sha256":"aa"}}],"edges":[]}`,
		"v0 field in v1":          `{"version":"origin-trace/v1","artifacts":[{"id":"a","kind":"x","digest":"sha256:aa"}],"edges":[]}`,
		"v1 field and no version": `{"artifacts":[{"id":"a","kind":"x","series":[{"series":"s","basis":"name","source":"x"}]}],"edges":[]}`,
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: read", name)
		} else if name != "v1 field and no version" && !strings.Contains(err.Error(), "not known to this release") {
			t.Errorf("%s: %v", name, err)
		}
	}
	g, err := Parse([]byte(`{"artifacts":[{"id":"a","kind":"x","digest":"sha256:aa"}],"edges":[]}`))
	if err != nil || g.ReadFrom != VersionV0 || g.Version != "" || g.Artifacts[0].Digest() != "sha256:aa" {
		t.Fatalf("no version: %+v %v", g, err)
	}
	if _, issues := Build(g); !strings.Contains(issuesString(issues), "no version; read as origin-trace/v0") {
		t.Errorf("issues %v", issues)
	}
}

func TestArtifactDigests(t *testing.T) {
	a := Artifact{Digests: DigestSet("gitCommit:11", "sha512:22", "sha256:33")}
	if a.Digest() != "sha256:33" {
		t.Errorf("Digest %q: sha256 comes first", a.Digest())
	}
	for d, want := range map[string]bool{"sha512:22": true, "gitCommit:11": true, "sha256:34": false, "md5:33": false, "33": false, "": false} {
		if a.HasDigest(d) != want {
			t.Errorf("HasDigest(%q) = %v", d, !want)
		}
	}
	if (Artifact{Digests: DigestSet("zzz:1", "aaa:2")}).Digest() != "aaa:2" {
		t.Error("no accepted algorithm: the first by name")
	}
	var b Artifact
	b.SetDigest("sha256:ff")
	if b.Digest() != "sha256:ff" || len(b.Digests) != 1 {
		t.Errorf("SetDigest %+v", b)
	}
	b.SetDigest("")
	if b.Digest() != "" || b.Digests != nil {
		t.Errorf("SetDigest(\"\") %+v", b)
	}
}

func TestArtifactVersions(t *testing.T) {
	m := func(s, v string) Membership { return Membership{Series: s, Version: v, Basis: BasisName, Source: "x"} }
	for _, c := range []struct {
		a     Artifact
		first string
	}{
		{Artifact{ID: "x"}, ""},
		{Artifact{ID: "t@2", Series: []Membership{m("t", "1"), m("t", "2"), m("t", "3")}}, "t@1"},
		{Artifact{ID: "sha256:aa", Series: []Membership{m("t", "3"), m("t", "1"), m("u", "9")}}, "t@1"},
		{Artifact{ID: "sha256:aa", Series: []Membership{m("a", ""), m("t", "2")}}, "t@2"},
		{Artifact{ID: "sha256:aa", Series: []Membership{m("t", "")}}, ""},
	} {
		v, ok := c.a.Version()
		if ok != (c.first != "") || ok && v.Ref() != c.first {
			t.Errorf("%s: Version %q %v, want %q", c.a.ID, v.Ref(), ok, c.first)
		}
	}
	a := Artifact{Series: []Membership{m("t", "")}}
	if a.HasVersion() || !a.InSeries("t") || a.InSeries("u") {
		t.Errorf("unlabelled membership: %+v", a)
	}
	a.AddVersion(m("t", "1"))
	a.AddVersion(m("t", "1"))
	a.AddName(Name{Name: "n", Basis: BasisName, Source: "x"})
	a.AddName(Name{Name: "n", Basis: BasisName, Source: "x"})
	if !a.HasVersion() || len(a.Series) != 2 || len(a.Names) != 1 {
		t.Errorf("AddVersion and AddName are idempotent: %+v", a)
	}
}

// TestResolveOtherNames: a target resolves by a full digest and by the
// names records join an artifact by, together with an ID it also is.
func TestResolveOtherNames(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "sha256:aaaaaaaaaaaa", Kind: "dataset", Digests: DigestSet("sha256:"+strings.Repeat("a", 64), "sha512:bb"),
			URI: "s3://b/x", Names: []Name{{Name: "ns/x", Basis: BasisURI, Source: SourceOpenLineage, URI: "s3://b/x"}}},
		{ID: "ns/x", Kind: "dataset"},
		{ID: "m", Kind: "model", Names: []Name{{Name: "shared", Basis: BasisName, Source: "x"}}},
		{ID: "n", Kind: "model", Names: []Name{{Name: "shared", Basis: BasisName, Source: "x"}}},
	}}
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	for target, want := range map[string]string{
		"sha512:bb":                         "sha256:aaaaaaaaaaaa",
		"sha256:" + strings.Repeat("a", 64): "sha256:aaaaaaaaaaaa",
		"ns/x":                              "ns/x sha256:aaaaaaaaaaaa", // an ID and a name
		"shared":                            "m n",
		"sha256:ab":                         "",
	} {
		if got := strings.Join(ix.Resolve(target), " "); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestBuildMembershipsAndNames(t *testing.T) {
	ok := Membership{Series: "s", Version: "1", Basis: BasisName, Source: "x"}
	for name, a := range map[string]Artifact{
		"membership without series": {ID: "a", Kind: "d", Series: []Membership{{Version: "1", Basis: BasisName, Source: "x"}}},
		"membership without source": {ID: "a", Kind: "d", Series: []Membership{{Series: "s", Basis: BasisName}}},
		"basis not lowercase":       {ID: "a", Kind: "d", Series: []Membership{{Series: "s", Basis: "Name", Source: "x"}}},
		"name without name":         {ID: "a", Kind: "d", Names: []Name{{Basis: BasisName, Source: "x"}}},
		"name without basis":        {ID: "a", Kind: "d", Names: []Name{{Name: "n", Source: "x"}}},
		"name by uri without uri":   {ID: "a", Kind: "d", Names: []Name{{Name: "n", Basis: BasisURI, Source: "x"}}},
		"name by another uri":       {ID: "a", Kind: "d", URI: "u", Names: []Name{{Name: "n", Basis: BasisURI, Source: "x", URI: "v"}}},
		"series is a version":       {ID: "a", Kind: "d", Series: []Membership{ok, {Series: "s@1", Version: "2", Basis: BasisName, Source: "x"}}},
	} {
		if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{a}}); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
	// An open value a later release may write is read.
	later := Artifact{ID: "a", Kind: "d", Series: []Membership{{Series: "s", Basis: "measured_later", Source: "new_source"}},
		Names: []Name{{Name: "n", Basis: "measured_later", Source: "new_source"}}}
	if _, issues := Build(&Graph{Version: Version, Artifacts: []Artifact{later}}); HasErrors(issues) {
		t.Errorf("open values: %v", issues)
	}
	// Two artifacts can both be one version (one joined by digest, the
	// other by name, in a graph from format v0): the version names both.
	two := []Artifact{{ID: "s@1", Kind: "d", Series: []Membership{ok}}, {ID: "sha256:aa", Kind: "d", Series: []Membership{ok}}}
	ix, issues := Build(&Graph{Version: Version, Artifacts: two})
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	if got := strings.Join(ix.Resolve("s@1"), " "); got != "s@1 sha256:aa" {
		t.Errorf("Resolve(s@1) = %q", got)
	}
	if got := strings.Join(ix.Resolve("s"), " "); got != "s@1 sha256:aa" {
		t.Errorf("Resolve(s) = %q", got)
	}
}

func issuesString(issues []Issue) string {
	var b strings.Builder
	for _, i := range issues {
		b.WriteString(i.String() + "\n")
	}
	return b.String()
}

func TestInPlaceError(t *testing.T) {
	if InPlaceError("g.json", nil) != nil || InPlaceError("g.json", &Graph{Version: Version}) != nil {
		t.Error("a current graph is refused")
	}
	g, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[],"edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	err = InPlaceError("g.json", g)
	if !errors.Is(err, ErrOlderFormat) || !strings.Contains(err.Error(), "origin-trace migrate g.json -o") {
		t.Errorf("error %v", err)
	}
}
