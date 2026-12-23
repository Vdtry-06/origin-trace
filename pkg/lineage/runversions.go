package lineage

import (
	"fmt"
	"slices"
	"strings"
)

// RunVersions is one run that names one dataset (a series: a table or a
// file location) with two or more of its versions on one side: it wrote
// two versions of an output, or read two versions of an input. A run
// writes one version of an output, so one of its records is wrong, or the
// run wrote several versions (a run that appends, say); which, the records
// do not say. Both are kept (#126).
type RunVersions struct {
	Run      string   `json:"run"`
	Dataset  string   `json:"dataset"`
	Side     string   `json:"side"`     // "output" or "input"
	Versions []string `json:"versions"` // artifact IDs, sorted
}

// Sides of RunVersions.
const (
	SideOutput = "output"
	SideInput  = "input"
)

// OpenLineageRecord reports whether ev is the record of an OpenLineage
// run: execution evidence, unsigned, with no source file or digest. Its
// Ref is the runId.
func OpenLineageRecord(ev Evidence) bool {
	return ev.Type == Execution && ev.Verification == Unsigned && ev.Source == "" && ev.SourceDigest == ""
}

// RunTwoVersions lists the runs of g whose OpenLineage records name two or
// more versions of one dataset on one side, sorted by run, side and
// dataset. It reads the graph only, so it does not depend on how the
// run's events were split across imports. A version is an artifact with a
// membership in the dataset's series; the dataset without a version (the
// place itself) is not one.
// Line is c for people: run, side, dataset and versions.
func (c RunVersions) Line() string {
	return fmt.Sprintf("run %s names %d versions of %s as %s: %s", c.Run, len(c.Versions), c.Dataset, c.Side, strings.Join(c.Versions, ", "))
}

func RunTwoVersions(g *Graph) []RunVersions {
	if g == nil {
		return nil
	}
	series := make(map[string][]string, len(g.Artifacts))
	for _, a := range g.Artifacts {
		for _, m := range a.Series {
			if !slices.Contains(series[a.ID], m.Series) {
				series[a.ID] = append(series[a.ID], m.Series)
			}
		}
	}
	type key struct{ run, side, dataset string }
	seen := map[key][]string{}
	add := func(k key, id string) {
		if !slices.Contains(seen[k], id) {
			seen[k] = append(seen[k], id)
		}
	}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			if !OpenLineageRecord(ev) || ev.Ref == "" {
				continue
			}
			for _, s := range series[e.To] {
				add(key{ev.Ref, SideOutput, s}, e.To)
			}
			for _, s := range series[e.From] {
				add(key{ev.Ref, SideInput, s}, e.From)
			}
		}
	}
	var out []RunVersions
	for k, ids := range seen {
		if len(ids) < 2 {
			continue
		}
		slices.Sort(ids)
		out = append(out, RunVersions{Run: k.run, Dataset: k.dataset, Side: k.side, Versions: ids})
	}
	slices.SortFunc(out, func(a, b RunVersions) int {
		if c := strings.Compare(a.Run, b.Run); c != 0 {
			return c
		}
		if c := strings.Compare(a.Side, b.Side); c != 0 {
			return c
		}
		return strings.Compare(a.Dataset, b.Dataset)
	})
	return out
}
