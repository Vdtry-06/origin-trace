package tracebug

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestInfluenceByOpenLineageName (independent review of #84, finding 3):
// v0.21 gave the file dataset of e2e/events/shared-file.jsonl the ID
// file//data/shared.csv, and an influence report written against that
// graph names it so. Format v1 gives the place its uri and keeps
// file//data/shared.csv as a name: the report must still find it, without
// a version and with one (file//data/shared.csv@1).
func TestInfluenceByOpenLineageName(t *testing.T) {
	f, err := os.Open("../../e2e/events/shared-file.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, err := openlineage.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"", "1"} {
		evs := make([]openlineage.Event, len(events))
		for i, e := range events {
			e.Inputs = append([]openlineage.Dataset(nil), e.Inputs...)
			for j, d := range e.Inputs {
				if version != "" {
					facets := map[string]json.RawMessage{openlineage.VersionFacet: json.RawMessage(`{"datasetVersion":"` + version + `"}`)}
					d.Facets = facets
				}
				e.Inputs[j] = d
			}
			evs[i] = e
		}
		g, _ := importOL(t, nil, evs)
		from := "file//data/shared.csv"
		if version != "" {
			from += "@" + version
		}
		score := 0.5
		out, issues := influence.ToGraph([]influence.Report{{Method: "m", Source: "r.json",
			Results: []influence.Result{{From: from, To: "file//data/report.csv", Score: &score}}}}, g)
		if lineage.HasErrors(issues) {
			t.Errorf("from %s: %v", from, issues)
			continue
		}
		n := 0
		for _, e := range out.Edges {
			for _, ev := range e.Evidence {
				if ev.Type == lineage.Influence {
					n++
				}
			}
		}
		if n != 1 {
			t.Errorf("from %s: %d influence evidence, want 1", from, n)
		}
	}
}
