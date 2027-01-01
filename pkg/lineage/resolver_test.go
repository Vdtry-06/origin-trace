package lineage

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestDigestHexLengths(t *testing.T) {
	if len(digestHexLen) != len(AcceptedDigestAlgorithms) {
		t.Errorf("%d algorithms have a length, %d are accepted", len(digestHexLen), len(AcceptedDigestAlgorithms))
	}
	for _, alg := range AcceptedDigestAlgorithms {
		if len(DigestHexLengths(alg)) == 0 {
			t.Errorf("%s has no length", alg)
		}
		for _, n := range DigestHexLengths(alg) {
			if d, ok := FullDigest(alg + ":" + strings.Repeat("A", n)); !ok || d != alg+":"+strings.Repeat("a", n) {
				t.Errorf("%s of %d digits: %q %v", alg, n, d, ok)
			}
			for _, bad := range []string{strings.Repeat("a", n-1), strings.Repeat("a", n+1), strings.Repeat("g", n), ""} {
				if _, ok := FullDigest(alg + ":" + bad); ok {
					t.Errorf("%s:%s is a full digest", alg, bad)
				}
			}
		}
	}
	for _, s := range []string{"md5:" + strings.Repeat("a", 32), "sha1:" + strings.Repeat("a", 40), "SHA256:" + strings.Repeat("a", 64), strings.Repeat("a", 64), ""} {
		if _, ok := FullDigest(s); ok {
			t.Errorf("%q is a full digest", s)
		}
	}
}

func TestResolver(t *testing.T) {
	a, b, c := digestOf("a"), digestOf("b"), digestOf("c")
	sha512 := "sha512:" + strings.Repeat("e", 128)
	name := func(n string) []Name { return []Name{{Name: n, Basis: BasisName, Source: SourceID}} }
	ol := func(n string) []Name { return []Name{{Name: n, Basis: BasisName, Source: SourceOpenLineage}} }
	r := NewResolver([]Artifact{
		{ID: "sha256:aaaaaaaaaaaa", Digests: DigestSet(a, sha512), Series: []Membership{{Series: "ns/t", Version: "5"}}, Names: name("x")},
		{ID: "x", Names: name("shared")},
		{ID: "y", Names: append(name("shared"), Name{Name: a}, Name{Name: digestOf("d")})},
		{ID: b},                        // a digest as ID, no digests
		{ID: c, Digests: DigestSet(b)}, // a digest as ID, other content
		{ID: digestOf("f")},
		{ID: "short", Digests: DigestSet("sha256:12ab"), Names: name("sha256:34cd")}, {ID: "sha256:56ef", Digests: DigestSet("sha256:34cd")},
		{ID: "short2", Digests: DigestSet("sha256:56ef")},
		{ID: "twin1", Digests: DigestSet(digestOf("9"))}, {ID: "twin2", Digests: DigestSet(digestOf("9"))},
		{ID: "v0", Names: []Name{{Name: "was", Basis: BasisName, Source: SourceGraphV0}, {Name: "given", Basis: BasisDigest, Source: SourceInToto}}},
		{ID: "file:///a", Names: []Name{{Name: "file//a", Basis: BasisName, Source: SourceOpenLineage}}},
		{ID: "s3://b/k", Names: []Name{{Name: "s3://b//k", Basis: BasisName, Source: SourceOpenLineage}, {Name: "S3://b/k/", Basis: BasisName, Source: SourceOpenLineage}}},
		{ID: "s3://b/v@1", Series: []Membership{{Series: "s3://b/v", Version: "1"}}, Names: []Name{{Name: "s3://b//v@1", Basis: BasisName, Source: SourceOpenLineage}, {Name: "s3://b/v/@1", Basis: BasisName, Source: SourceOpenLineage}}},
		{ID: "content", Digests: DigestSet(digestOf("8")), Names: []Name{{Name: "file//b", Basis: BasisName, Source: SourceOpenLineage}}},
		{ID: "file:///c/d%20e@2", Series: []Membership{{Series: "file:///c/d%20e", Version: "2"}}},
		{ID: "hdfs://h:8020/d/x", Names: ol("hdfs://h:8020//d/x")},
		{ID: "file:///c/f"},
		{ID: "file:///s", Names: ol("file//s")}, {ID: "file:///s2", Names: ol("file//s")},
		{ID: "s3://b/a%20b", Names: ol("s3://b/a b")},
		{ID: "file:///p%20q", Names: append(ol("file//p%20q"), ol("file//p q")...)},
		{ID: "file:///v@1", Series: []Membership{{Series: "file:///v", Version: "1"}}, Names: ol("file//v@1")},
		{ID: "holder", Series: []Membership{{Series: "h", Version: "1"}}, Names: append(name("held"), ol("h@1")...), Digests: DigestSet("sha256:78ab")},
		{ID: "other", Names: append(append(ol("h@1"), ol("held")...), ol("sha256:78ab")...)},
		{ID: "held too", Names: ol("x")},
	})
	for _, k := range []struct {
		text, digest string
		want         int
		err          string
	}{
		{text: a, digest: a, want: 0}, // not y, which has it as a name
		{text: "sha256:" + strings.Repeat("A", 64), digest: a, want: 0},
		{text: sha512, digest: sha512, want: 0},
		{text: "sha256:aaaaaaaaaaaa", want: 0},
		{text: "ns/t@5", want: 0},
		{text: "x", want: 1}, // the ID, before the name of the first
		{text: b, digest: b, want: 4},
		{text: digestOf("f"), want: 5},
		{text: c, err: "ID of an artifact with other digests"},
		{text: digestOf("d"), err: "matches no artifact digest"},
		{text: digestOf("9"), err: "several artifacts (twin1, twin2)"},
		{text: "sha256:12AB", digest: "sha256:12ab", want: 6}, // not of its algorithm's length
		{text: "sha256:34cd", err: "a name of short and the digest of sha256:56ef"},
		{text: "sha256:56ef", err: "ID or a name of sha256:56ef and the digest of short2"},
		{text: "shared", err: "names several artifacts (x, y)"},
		{text: "ns/t", err: "matches no artifact"},
		{text: "given", err: "only a name that a record gave v0"},
		{text: "was", want: 11},
		{text: "file//a", want: 12},
		{text: "s3://b//k", err: "only a name that a record gave s3://b/k"}, // the object with key "/k"
		{text: "S3://b/k/", err: "only a name that a record gave s3://b/k"},
		{text: "s3://b//v@1", err: "only a name that a record gave s3://b/v@1"},
		{text: "s3://b/v/@1", err: "only a name that a record gave s3://b/v@1"},
		{text: "file///a", err: "matches no artifact"},
		{text: "file//a/", err: "matches no artifact"},
		{text: "file//%61", err: "matches no artifact"},
		{text: "file//c/d e@2", err: "matches no artifact"},
		{text: "file//c/f", err: "matches no artifact"}, // no record names it so
		{text: "file//s", err: "only a name that a record gave file:///s, file:///s2"},
		{text: "s3://b/a b", err: "only a name that a record gave s3://b/a%20b"}, // also the key "a%20b"
		{text: "file//p q", err: "only a name that a record gave file:///p%20q"},
		{text: "file//p%20q", err: "only a name that a record gave file:///p%20q"},
		{text: "file//v@1", want: 23},
		{text: "hdfs://h:8020//d/x", want: 17},
		{text: "hdfs://h:8020///d/x", err: "matches no artifact"},
		{text: "file//b", err: "only a name that a record gave content"},
		{text: "h@1", err: "names several artifacts (holder, other)"}, // as before v0.27.3: a version, and a name a record gave
		{text: "held", err: "names several artifacts (holder, other)"},
		{text: "sha256:78ab", err: "a name of other and the digest of holder"},
		{text: "", err: "matches no artifact"},
	} {
		i, d, err := r.Find(k.text)
		if k.err != "" {
			if err == nil || !strings.Contains(err.Error(), k.err) {
				t.Errorf("%q: %d %v, want error %q", k.text, i, err, k.err)
			}
			continue
		}
		if err != nil || i != k.want || d != k.digest {
			t.Errorf("%q: %d %q %v, want %d %q", k.text, i, d, err, k.want, k.digest)
		}
	}
}

// TestPropertyResolver: on random artifacts the order of the artifacts does
// not change what a text means, a full digest never means an artifact known
// by other digests only, and one that a single artifact has finds it.
func TestPropertyResolver(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 0x7265736f))
	dgs := []string{digestOf("a"), digestOf("b"), "sha512:" + strings.Repeat("a", 128)}
	const short = "sha384:12ab"
	texts := append([]string{"x", "y", "s@1", "n", short}, dgs...)
	found, refused := 0, 0
	for range 20000 {
		var as []Artifact
		for _, i := range r.Perm(len(texts))[:2+r.IntN(2)] {
			a := Artifact{ID: texts[i]}
			for _, d := range append([]string{short}, dgs...) {
				if r.IntN(4) == 0 {
					a.AddDigest(d)
				}
			}
			if r.IntN(3) == 0 {
				a.Names = []Name{{Name: texts[r.IntN(len(texts))]}}
			}
			if r.IntN(4) == 0 {
				a.Series = []Membership{{Series: "s", Version: "1"}}
			}
			as = append(as, a)
		}
		back := slices.Clone(as)
		slices.Reverse(back)
		for _, x := range texts {
			i, _, err := NewResolver(as).Find(x)
			j, _, err2 := NewResolver(back).Find(x)
			if (err == nil) != (err2 == nil) || err == nil && as[i].ID != back[j].ID {
				t.Fatalf("%q in %+v: %d %v, reversed %d %v", x, as, i, err, j, err2)
			}
			if err != nil {
				refused++
			} else {
				found++
			}
			if !slices.Contains(dgs, x) && x != short {
				continue
			}
			var has []string
			for _, a := range as {
				if a.HasDigest(x) {
					has = append(has, a.ID)
				}
			}
			if x == short {
				// Found: never another artifact than the one that has it.
				if err == nil && len(has) > 0 && (len(has) > 1 || as[i].ID != has[0]) {
					t.Fatalf("%q in %+v: %d; artifacts with it: %v", x, as, i, has)
				}
				continue
			}
			switch {
			case len(has) == 1 && (err != nil || as[i].ID != has[0]), len(has) > 1 && err == nil,
				len(has) == 0 && err == nil && (as[i].ID != x || len(as[i].Digests) > 0):
				t.Fatalf("%q in %+v: %d %v; artifacts with it: %v", x, as, i, err, has)
			}
		}
	}
	if found == 0 || refused == 0 {
		t.Errorf("found %d, refused %d", found, refused)
	}
}
