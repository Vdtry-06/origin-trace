package lineage

import "testing"

type kindApply struct {
	kind     string
	declared bool
}

func TestApplyKind(t *testing.T) {
	cases := []struct {
		name        string
		kind        string
		assumed     bool
		apply       kindApply
		want        string
		wantAssumed bool
		wantChange  KindChange
	}{
		{"empty takes an assumed kind", "", false, kindApply{KindDataset, false}, KindDataset, true, KindSet},
		{"artifact takes an assumed kind", KindArtifact, false, kindApply{KindDataset, false}, KindDataset, true, KindSet},
		{"artifact takes a declared kind", KindArtifact, false, kindApply{KindModel, true}, KindModel, false, KindSet},
		{"declared replaces assumed", KindDataset, true, kindApply{KindModel, true}, KindModel, false, KindReplaced},
		{"declaring the assumed kind", KindDataset, true, kindApply{KindDataset, true}, KindDataset, false, KindSet},
		{"assumed never replaces declared", KindModel, false, kindApply{KindDataset, false}, KindModel, false, KindUnchanged},
		{"assumed never replaces assumed", KindDataset, true, kindApply{"table", false}, KindDataset, true, KindUnchanged},
		{"same declared kind", KindModel, false, kindApply{KindModel, true}, KindModel, false, KindUnchanged},
		{"two declared kinds conflict", KindModel, false, kindApply{KindDataset, true}, KindModel, false, KindConflict},
		// A graph written before kind_assumed: its dataset counts as declared.
		{"old graph dataset", KindDataset, false, kindApply{KindModel, true}, KindDataset, false, KindConflict},
		{"artifact never replaces", KindDataset, true, kindApply{KindArtifact, true}, KindDataset, true, KindUnchanged},
		{"empty kind never replaces", KindModel, false, kindApply{"", true}, KindModel, false, KindUnchanged},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := Artifact{ID: "x", Kind: c.kind, KindAssumed: c.assumed}
			got := ApplyKind(&a, c.apply.kind, c.apply.declared)
			if got != c.wantChange || a.Kind != c.want || a.KindAssumed != c.wantAssumed {
				t.Errorf("got %v kind %q assumed %v, want %v %q %v", got, a.Kind, a.KindAssumed, c.wantChange, c.want, c.wantAssumed)
			}
		})
	}
}

// TestApplyKindOrder: applying two kinds in either order gives the same
// kind, except for two different declared kinds, where the first is kept
// and a conflict is reported either way.
func TestApplyKindOrder(t *testing.T) {
	applies := []kindApply{
		{KindArtifact, false}, {KindDataset, false}, {KindDataset, true},
		{KindModel, true}, {"code", true}, {"", false},
	}
	for _, start := range []string{"", KindArtifact} {
		for _, x := range applies {
			for _, y := range applies {
				a := Artifact{Kind: start}
				b := Artifact{Kind: start}
				cx1, cy1 := ApplyKind(&a, x.kind, x.declared), ApplyKind(&a, y.kind, y.declared)
				cy2, cx2 := ApplyKind(&b, y.kind, y.declared), ApplyKind(&b, x.kind, x.declared)
				conflict := cx1 == KindConflict || cy1 == KindConflict
				if conflict != (cx2 == KindConflict || cy2 == KindConflict) {
					t.Errorf("start %q, %v then %v: a conflict in one order only", start, x, y)
				}
				if !conflict && (a.Kind != b.Kind || a.KindAssumed != b.KindAssumed) {
					t.Errorf("start %q, %v then %v: %+v, the other order %+v", start, x, y, a, b)
				}
			}
		}
	}
}
