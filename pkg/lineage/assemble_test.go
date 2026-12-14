package lineage

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

func sha(c string) string    { return "sha256:" + strings.Repeat(c, 64) }
func sha512(c string) string { return "sha512:" + strings.Repeat(c, 128) }
func ver(s, v string) *VersionRef {
	return &VersionRef{Series: s, Version: v}
}

func TestAssembleJoinsKeys(t *testing.T) {
	a, err := Assemble([]Claim{
		{Digests: []string{sha("a")}, Versions: []VersionRef{*ver("ns/t", "1")}},
		{Versions: []VersionRef{*ver("ns/t", "2")}},
		{Digests: []string{sha("a")}, Versions: []VersionRef{*ver("ns/t", "2")}}, // issue #80: version 2 is content a
		{Digests: []string{sha512("e"), sha("b")}},
		{Digests: []string{sha512("e")}},
		{Versions: []VersionRef{*ver("ns/t", "3")}},
		{}, // says nothing
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []Cluster{
		{ID: "ns/t@3", Versions: []VersionRef{{"ns/t", "3"}}},
		{ID: "sha256:aaaaaaaaaaaa", Digests: []string{sha("a")}, Versions: []VersionRef{{"ns/t", "1"}, {"ns/t", "2"}}},
		{ID: "sha256:bbbbbbbbbbbb", Digests: []string{sha("b"), sha512("e")}},
	}
	if !reflect.DeepEqual(a.Clusters, want) {
		t.Errorf("clusters\n%+v\nwant\n%+v", a.Clusters, want)
	}
	for key, id := range map[string]string{"d " + sha512("e"): "sha256:bbbbbbbbbbbb", "v ns/t@2": "sha256:aaaaaaaaaaaa", "v ns/t@3": "ns/t@3"} {
		var got string
		var ok bool
		if d, isD := strings.CutPrefix(key, "d "); isD {
			got, ok = a.ByDigest(d)
		} else {
			s, v, _ := strings.Cut(strings.TrimPrefix(key, "v "), "@")
			got, ok = a.ByVersion(VersionRef{s, v})
		}
		if !ok || got != id {
			t.Errorf("%s: %q %v, want %s", key, got, ok, id)
		}
	}
	if _, ok := a.ByDigest(sha("c")); ok {
		t.Error("an unknown digest has a cluster")
	}
}

// TestAssembleIDAlgorithm: without sha256, the ID is in the first accepted
// algorithm the cluster has.
func TestAssembleIDAlgorithm(t *testing.T) {
	a, err := Assemble([]Claim{{Digests: []string{"gitCommit:" + strings.Repeat("1", 40), sha512("f")}}})
	if err != nil {
		t.Fatal(err)
	}
	if id := a.Clusters[0].ID; id != "sha512:ffffffffffff" {
		t.Errorf("ID %s", id)
	}
}

func TestAssembleErrors(t *testing.T) {
	for name, claims := range map[string][]Claim{
		// One version given two contents, the second time without the first.
		"version with two digests": {
			{Digests: []string{sha("a")}, Versions: []VersionRef{*ver("ns/t", "1")}},
			{Versions: []VersionRef{*ver("ns/t", "2")}},
			{Digests: []string{sha("b")}, Versions: []VersionRef{*ver("ns/t", "1")}},
		},
		"record with two digests in one algorithm": {
			{Digests: []string{sha("a"), sha512("e")}},
			{Digests: []string{sha("b"), sha512("e")}},
		},
		"same 12 hex digits": {
			{Digests: []string{"sha256:" + strings.Repeat("a", 12) + strings.Repeat("0", 52)}},
			{Digests: []string{"sha256:" + strings.Repeat("a", 12) + strings.Repeat("1", 52)}},
		},
	} {
		want := ""
		r := rand.New(rand.NewPCG(1, 1))
		for i := 0; i < 20; i++ {
			p := append([]Claim(nil), claims...)
			r.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
			_, err := Assemble(p)
			if err == nil {
				t.Errorf("%s: no error", name)
				break
			}
			if want == "" {
				want = err.Error()
			} else if err.Error() != want {
				t.Errorf("%s: error depends on the order: %q / %q", name, err, want)
			}
		}
	}
}

// TestPropertyAssembleOrderFree: random claims over a few digests and
// versions give the same clusters, or the same error, in every order.
func TestPropertyAssembleOrderFree(t *testing.T) {
	for seed := uint64(1); seed <= 500; seed++ {
		r := rand.New(rand.NewPCG(seed, 7))
		var claims []Claim
		for i, n := 0, 1+r.IntN(8); i < n; i++ {
			var c Claim
			for k := 0; k < r.IntN(3); k++ {
				if r.IntN(3) == 0 {
					c.Digests = append(c.Digests, sha512(string("ef"[r.IntN(2)])))
				} else {
					c.Digests = append(c.Digests, sha(string("abcd"[r.IntN(4)])))
				}
			}
			if r.IntN(2) == 0 {
				c.Versions = append(c.Versions, *ver(fmt.Sprintf("ns/t%d", r.IntN(2)), fmt.Sprint(1+r.IntN(3))))
			}
			if r.IntN(4) == 0 {
				c.Names = append(c.Names, fmt.Sprintf("ns/p%d", r.IntN(2)))
			}
			claims = append(claims, c)
		}
		want, wantErr := Assemble(claims)
		for k := 0; k < 10; k++ {
			p := append([]Claim(nil), claims...)
			r.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
			got, gotErr := Assemble(p)
			switch {
			case (wantErr == nil) != (gotErr == nil):
				t.Fatalf("seed %d: error %v / %v", seed, wantErr, gotErr)
			case wantErr != nil && wantErr.Error() != gotErr.Error():
				t.Fatalf("seed %d: errors differ: %v / %v", seed, wantErr, gotErr)
			case wantErr == nil && !reflect.DeepEqual(want, got):
				t.Fatalf("seed %d: clusters differ:\n%+v\n%+v", seed, want.Clusters, got.Clusters)
			}
		}
	}
}

// TestAssembleNames: a name is a key of its own, joined to digests and
// versions only by a claim that gives both; without a digest or a version,
// the cluster's ID is its smallest name.
func TestAssembleNames(t *testing.T) {
	a, err := Assemble([]Claim{
		{Names: []string{"ns/p"}},
		{Names: []string{"ns/p", "ns/q"}},
		{Digests: []string{sha("a")}},
		{Versions: []VersionRef{*ver("ns/t", "1")}},
		{Versions: []VersionRef{*ver("ns/t", "2"), *ver("ns/t", "1")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := a.ByName("ns/q"); id != "ns/p" {
		t.Errorf("ns/q is in %q", id)
	}
	if id, _ := a.ByVersion(VersionRef{"ns/t", "2"}); id != "ns/t@1" {
		t.Errorf("ns/t@2 is in %q", id)
	}
	if len(a.Clusters) != 3 {
		t.Errorf("clusters %+v", a.Clusters)
	}
	if i := a.Cluster(Claim{Names: []string{"ns/q"}}); i < 0 || a.Clusters[i].ID != "ns/p" {
		t.Errorf("Cluster: %d", i)
	}
}

// TestAssembleVersionsWithAt: series "a@b" version "c" and series "a"
// version "b@c" both read a@b@c, but are two versions: they are not joined.
// Both clusters would have the ID a@b@c, which is an error, not a join.
func TestAssembleVersionsWithAt(t *testing.T) {
	x, y := VersionRef{Series: "a@b", Version: "c"}, VersionRef{Series: "a", Version: "b@c"}
	asm, err := Assemble([]Claim{{Versions: []VersionRef{x}}, {Versions: []VersionRef{y}}})
	if err == nil {
		t.Fatalf("joined: %+v", asm.Clusters)
	}
	if !strings.Contains(err.Error(), `ID "a@b@c" names two things`) {
		t.Errorf("error %v", err)
	}
	asm, err = Assemble([]Claim{{Versions: []VersionRef{x}, Digests: []string{"sha256:" + strings.Repeat("a", 64)}}, {Versions: []VersionRef{y}, Names: []string{"n"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(asm.Clusters) != 2 {
		t.Errorf("clusters %+v", asm.Clusters)
	}
	if id, ok := asm.ByVersion(y); !ok || id != "a@b@c" {
		t.Errorf("ByVersion(%v) = %q %v", y, id, ok)
	}
}
