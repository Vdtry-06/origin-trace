package impact

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestClearedNote: when a result is cleared, impact notes that it rests on
// influence, which is experimental, with the count; with nothing cleared,
// or in ancestry mode, there is no such note.
func TestClearedNote(t *testing.T) {
	ix := mustIndex(t, "../../examples/influence/graph.json")
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}
	has := func(r *Report) string {
		for _, n := range r.Notes {
			if strings.Contains(n, "experimental") {
				return n
			}
		}
		return ""
	}
	for _, c := range []struct {
		opt  Options
		want string
	}{
		{Options{}, "2 cleared results rest on influence measurements, which are experimental"},
		{Options{PolicyID: "lic-D"}, ""},
		{Options{Mode: ModeAncestry}, ""},
	} {
		r, err := Analyze(ix, ev, c.opt)
		if err != nil {
			t.Fatal(err)
		}
		if n := r.Count(Cleared); (n > 0) != (c.want != "") {
			t.Fatalf("%+v: %d cleared", c.opt, n)
		}
		if got := has(r); c.want == "" && got != "" || c.want != "" && !strings.HasPrefix(got, c.want) {
			t.Errorf("%+v: note %q, want %q", c.opt, got, c.want)
		}
	}
	if s := ClearedNote(1); !strings.HasPrefix(s, "1 cleared result rests on") || !strings.Contains(s, "docs/limits.md") {
		t.Errorf("note %q", s)
	}
}
