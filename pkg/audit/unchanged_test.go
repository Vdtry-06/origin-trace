package audit_test

import (
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/audit"
	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
)

// TestAnalysesLeaveTheGraph: an index reads the artifacts and edges of its
// graph instead of copies, so no analysis may change them.
func TestAnalysesLeaveTheGraph(t *testing.T) {
	files, err := filepath.Glob("../../examples/*/graph.json")
	if err != nil || len(files) < 8 {
		t.Fatalf("found %d example graphs, %v", len(files), err)
	}
	for _, f := range files {
		g, err := lineage.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatalf("%s: %v", f, issues)
		}
		before, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		vr, err := reverify.Verify(g, reverify.Options{GraphDir: filepath.Dir(f)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reverify.Apply(g, vr); err != nil {
			t.Fatal(err)
		}
		cov := coverage.Compute(ix, coverage.Options{})
		for _, a := range g.Artifacts {
			for _, typ := range []lineage.EventType{lineage.DatasetRightRevoked, lineage.ArtifactRevoked} {
				ev := lineage.Event{Type: typ, Target: a.ID}
				rep, err := impact.Analyze(ix, ev, impact.Options{})
				if err != nil {
					continue // the event is not about this kind of artifact
				}
				r := audit.Build(audit.Input{Event: ev, Recorded: g, Impact: rep, Coverage: cov, Verify: vr,
					Gaps: impact.RankGaps(ix, rep, impact.Options{}, 3)})
				for _, write := range []func(io.Writer) error{r.Markdown, r.HTML, r.JSON} {
					if err := write(io.Discard); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		after, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("%s: an analysis changed the graph", f)
		}
	}
}
