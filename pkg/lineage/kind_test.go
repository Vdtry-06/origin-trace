package lineage

import (
	"fmt"
	"testing"
)

// TestKindOrderFree: two records give one content kinds; Reassemble gives
// the same kind in either order. A declared kind goes before an assumed
// one, an assumed one before "artifact" and none; two declared kinds that
// differ: model, then dataset, then byte order, with a warning.
func TestKindOrderFree(t *testing.T) {
	type k struct {
		kind    string
		assumed bool
	}
	kinds := []k{{"", false}, {KindArtifact, false}, {KindDataset, true}, {KindDataset, false}, {KindModel, false}, {"code", false}, {"weights", false}}
	want := func(x, y k) k {
		rank := func(a k) int { return kindRank(Artifact{Kind: a.kind, KindAssumed: a.assumed}) }
		switch {
		case rank(x) > rank(y):
			return x
		case rank(y) > rank(x):
			return y
		case preferKind(y.kind, x.kind):
			return y
		}
		return x
	}
	d := DigestSet("sha256:" + fmt.Sprintf("%064d", 1))
	for _, x := range kinds {
		for _, y := range kinds {
			for _, swap := range []bool{false, true} {
				a, b := x, y
				if swap {
					a, b = y, x
				}
				g := &Graph{Version: Version, Artifacts: []Artifact{
					{ID: "sha256:000000000000", Kind: a.kind, KindAssumed: a.assumed, Digests: d},
					{ID: "sha256:000000000000", Kind: b.kind, KindAssumed: b.assumed, Digests: d},
				}}
				_, issues := Reassemble(g, 1)
				w := want(x, y)
				if w.kind == KindArtifact || w.kind == "" {
					w.assumed = false
				}
				if len(g.Artifacts) != 1 || g.Artifacts[0].Kind != w.kind || g.Artifacts[0].KindAssumed != w.assumed {
					t.Errorf("%v then %v: %+v, want %v", a, b, g.Artifacts, w)
				}
				conflict := false
				for _, is := range issues {
					conflict = conflict || is.Code == CodeKindKept
				}
				both := !x.assumed && !y.assumed && x.kind != y.kind && kindRank(Artifact{Kind: x.kind}) == 3 && kindRank(Artifact{Kind: y.kind}) == 3
				if conflict != both {
					t.Errorf("%v then %v: conflict warned %v, want %v: %v", a, b, conflict, both, issues)
				}
			}
		}
	}
}
