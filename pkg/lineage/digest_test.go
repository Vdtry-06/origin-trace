package lineage

import (
	"reflect"
	"strings"
	"testing"
)

func TestAcceptedDigests(t *testing.T) {
	got, err := AcceptedDigests(map[string]string{
		"md5": "00", "sha1": "11", "gitCommit": "AB12", "sha256": "CD34", "blake3": "ff",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Preference order, lower-cased hex, unaccepted algorithms dropped.
	if want := []string{"sha256:cd34", "gitCommit:ab12"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, err := AcceptedDigests(map[string]string{"md5": "00"}); err != nil || len(got) != 0 {
		t.Fatalf("md5 only: %v %v", got, err)
	}
	for _, bad := range []string{"", "xyz", "12 34"} {
		if _, err := AcceptedDigests(map[string]string{"sha256": bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestClone(t *testing.T) {
	var nilGraph *Graph
	g, err := nilGraph.Clone()
	if err != nil || g.Version != Version || len(g.Artifacts) != 0 {
		t.Fatalf("nil clone: %+v %v", g, err)
	}
	score := 0.5
	orig := &Graph{Artifacts: []Artifact{{ID: "A"}, {ID: "B"}},
		Edges: []Edge{{From: "A", To: "B", Relation: "r", Evidence: []Evidence{{Type: Influence, Score: &score}}}}}
	c, err := orig.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != Version {
		t.Errorf("version %q", c.Version)
	}
	c.Artifacts[0].ID = "Z"
	*c.Edges[0].Evidence[0].Score = 0.9
	c.Edges[0].Evidence = append(c.Edges[0].Evidence, Evidence{Type: Declared})
	if orig.Artifacts[0].ID != "A" || *orig.Edges[0].Evidence[0].Score != 0.5 || len(orig.Edges[0].Evidence) != 1 {
		t.Fatal("clone shares memory with the original")
	}
}

func TestFullDigest(t *testing.T) {
	lengths := map[string]int{"sha384": 96, "sha3_384": 96, "sha512": 128, "sha3_512": 128,
		"gitCommit": 40, "gitTree": 40, "gitBlob": 40, "gitTag": 40}
	for _, alg := range AcceptedDigestAlgorithms {
		n := lengths[alg]
		if n == 0 {
			n = 64
		}
		if got, ok := FullDigest(alg + ":" + strings.Repeat("A", n)); !ok || got != alg+":"+strings.Repeat("a", n) {
			t.Errorf("%s with %d digits: %q %v", alg, n, got, ok)
		}
		for _, bad := range []string{strings.Repeat("a", 12), strings.Repeat("a", n+1), strings.Repeat("g", n), ""} {
			if got, ok := FullDigest(alg + ":" + bad); ok {
				t.Errorf("%s:%s is not a full digest, got %q", alg, bad, got)
			}
		}
	}
	for _, bad := range []string{"", "M", "md5:" + strings.Repeat("a", 32), strings.Repeat("a", 64)} {
		if _, ok := FullDigest(bad); ok {
			t.Errorf("%q is not a full digest", bad)
		}
	}
}
