package lineage

import (
	"fmt"
	"slices"
	"strings"
	"sync"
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
	// NotRecorded lists the versions that are versions of more than one
	// dataset, on evidence that does not record which of them the run
	// named them as (from_datasets or to_datasets: a graph written before
	// v0.27.0). They count for each of their datasets, so that no conflict
	// is missed; such an entry may be no conflict at all.
	NotRecorded []string `json:"not_recorded,omitempty"`
}

// Sides of RunVersions.
const (
	SideOutput = "output"
	SideInput  = "input"
)

// Line is c for people: run, side, dataset and versions.
func (c RunVersions) Line() string {
	vs := make([]string, len(c.Versions))
	for i, v := range c.Versions {
		vs[i] = v
		if slices.Contains(c.NotRecorded, v) {
			vs[i] += " (dataset not recorded)"
		}
	}
	return fmt.Sprintf("run %s names %d versions of %s as %s: %s", c.Run, len(c.Versions), c.Dataset, c.Side, strings.Join(vs, ", "))
}

// OpenLineageRecord reports whether ev is the record of an OpenLineage
// run: execution evidence, unsigned, with no source file or digest. Its
// Ref is the runId.
func OpenLineageRecord(ev Evidence) bool {
	return ev.Type == Execution && ev.Verification == Unsigned && ev.Source == "" && ev.SourceDigest == ""
}

// SeriesByID returns, for each artifact ID in as, its series, sorted.
func SeriesByID(as []Artifact) map[string][]string {
	series := make(map[string][]string, len(as))
	for _, a := range as {
		for _, m := range a.Series {
			if !slices.Contains(series[a.ID], m.Series) {
				series[a.ID] = append(series[a.ID], m.Series)
			}
		}
	}
	for _, s := range series {
		slices.Sort(s)
	}
	return series
}

// RunDataset is a run naming a dataset on one side.
type RunDataset struct{ Run, Side, Dataset string }

// namedAt returns the datasets an OpenLineage record names one end of its
// edge as, and whether that is recorded: field (from_datasets or
// to_datasets) when set; else every dataset of the end (series), recorded
// only when there is at most one. Unlike NamedAs, it lists them all, so
// that a conflict is counted for each.
func namedAt(field, series []string) ([]string, bool) {
	switch {
	case len(field) > 0:
		return field, true
	case len(series) > 1:
		return series, false
	}
	return series, true
}

type twoVersionsOnce struct {
	once sync.Once
	m    map[RunDataset]RunVersions
}

// TwoVersions returns the entries of RunTwoVersions of the graph that
// OpenLineage record ev on edge e is part of: its run names e's output (or
// input) as a dataset of which it names two or more versions. Evidence that
// is not an OpenLineage record is part of none. Safe for concurrent use.
func (ix *Index) TwoVersions(e Edge, ev Evidence) []RunVersions {
	if !OpenLineageRecord(ev) || ev.Ref == "" {
		return nil
	}
	tv := ix.twoVersions
	if tv == nil {
		return nil
	}
	tv.once.Do(func() {
		tv.m = map[RunDataset]RunVersions{}
		for _, c := range RunTwoVersions(ix.Graph) {
			tv.m[RunDataset{c.Run, c.Side, c.Dataset}] = c
		}
	})
	if len(tv.m) == 0 {
		return nil
	}
	var out []RunVersions
	at := func(side, id string, field []string) {
		a := ix.artifacts[id]
		var series []string
		for _, m := range a.Series {
			if !slices.Contains(series, m.Series) {
				series = append(series, m.Series)
			}
		}
		ds, _ := namedAt(field, series)
		for _, d := range ds {
			if c, ok := tv.m[RunDataset{ev.Ref, side, d}]; ok && slices.Contains(c.Versions, id) {
				out = append(out, c)
			}
		}
	}
	at(SideOutput, e.To, ev.ToDatasets)
	at(SideInput, e.From, ev.FromDatasets)
	return out
}

// RunTwoVersions lists the runs of g whose OpenLineage records name two or
// more versions of one dataset on one side, sorted by run, side and
// dataset. It reads the graph only, so it does not depend on how the
// run's events were split across imports. A version is an artifact with a
// membership in the dataset's series; the dataset without a version (the
// place itself) is not one.
//
// The dataset a run named an end of an edge as is the one its evidence
// records (from_datasets, to_datasets) when that end is a version of more
// than one dataset, and the end's only dataset otherwise. Evidence that
// records none for such an end (a graph written before v0.27.0) counts it
// for every dataset it is a version of, as NotRecorded.
func RunTwoVersions(g *Graph) []RunVersions {
	if g == nil {
		return nil
	}
	return runVersions(g, 2)
}

// NamedVersions returns, for each run, side and dataset, the versions the
// run's OpenLineage records name, sorted: one or more (RunTwoVersions
// lists those with two or more).
func NamedVersions(g *Graph) map[RunDataset][]string {
	out := map[RunDataset][]string{}
	if g == nil {
		return out
	}
	for _, c := range runVersions(g, 1) {
		out[RunDataset{c.Run, c.Side, c.Dataset}] = c.Versions
	}
	return out
}

// runVersions lists, by run, side and dataset, the versions OpenLineage
// records name, when there are at least `least` of them.
func runVersions(g *Graph, least int) []RunVersions {
	series := SeriesByID(g.Artifacts)
	type key struct{ run, side, dataset string }
	seen := map[key][]string{}
	unknown := map[key][]string{}
	at := func(run, side, id string, field []string) {
		ds, recorded := namedAt(field, series[id])
		for _, s := range ds {
			k := key{run, side, s}
			if !slices.Contains(seen[k], id) {
				seen[k] = append(seen[k], id)
			}
			if !recorded && !slices.Contains(unknown[k], id) {
				unknown[k] = append(unknown[k], id)
			}
		}
	}
	for _, e := range g.RecordedEdges() {
		for _, ev := range e.Evidence {
			if !OpenLineageRecord(ev) || ev.Ref == "" {
				continue
			}
			at(ev.Ref, SideOutput, e.To, ev.ToDatasets)
			at(ev.Ref, SideInput, e.From, ev.FromDatasets)
		}
	}
	var out []RunVersions
	for k, ids := range seen {
		if len(ids) < least {
			continue
		}
		slices.Sort(ids)
		c := RunVersions{Run: k.run, Dataset: k.dataset, Side: k.side, Versions: ids}
		if u := unknown[k]; len(u) > 0 {
			slices.Sort(u)
			c.NotRecorded = u
		}
		out = append(out, c)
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

// datasetsUnknown stands, while an import joins evidence, for the
// datasets of an end that no record gives: the end was a version of more
// than one dataset and the evidence, from a graph written before v0.27.0,
// does not say which the run named. It never reaches a written graph
// (NormalizeDatasets writes no field for it).
const datasetsUnknown = "\x00"

// NamedAs returns the datasets an OpenLineage record names one end of its
// edge as: field when it is set; otherwise the end's only dataset (series),
// none when the end is a version of none, and "not recorded" when it is a
// version of more than one. series is the end's series as the graph was
// before the import at hand joined anything to it.
func NamedAs(field, series []string) []string {
	switch {
	case len(field) > 0:
		return field
	case len(series) == 1:
		return []string{series[0]}
	case len(series) == 0:
		return nil
	}
	return []string{datasetsUnknown}
}

// UnionDatasets returns the datasets of a and b, sorted, once each. A
// "not recorded" in either makes the union "not recorded": a record that
// does not say which dataset the run named may have named any.
func UnionDatasets(a, b []string) []string {
	if slices.Contains(a, datasetsUnknown) || slices.Contains(b, datasetsUnknown) {
		return []string{datasetsUnknown}
	}
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// NormalizeDatasets keeps from_datasets and to_datasets on the OpenLineage
// records of g only where they are needed, at an end that is a version of
// more than one dataset, and removes them elsewhere, so that a graph
// without such an end is the same, byte for byte, as before v0.27.0. "Not
// recorded" is written as no field.
func NormalizeDatasets(g *Graph) {
	series := SeriesByID(g.Artifacts)
	norm := func(field []string, id string) []string {
		if len(field) == 0 || len(series[id]) < 2 || slices.Contains(field, datasetsUnknown) {
			return nil
		}
		return slices.Compact(slices.Sorted(slices.Values(field)))
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		for j := range e.Evidence {
			ev := &e.Evidence[j]
			if !OpenLineageRecord(*ev) {
				continue
			}
			ev.FromDatasets = norm(ev.FromDatasets, e.From)
			ev.ToDatasets = norm(ev.ToDatasets, e.To)
		}
	}
}

// fillDatasets sets, on each OpenLineage record of g whose field is empty,
// the datasets it names that end of its edge as (NamedAs), from the
// series the end had before this import: the artifacts before fresh. A
// record this import wrote gives its datasets itself. It writes only empty
// fields; NormalizeDatasets then keeps them only where they are needed.
func fillDatasets(g *Graph, fresh int) {
	fresh = min(fresh, len(g.Artifacts))
	old, added := SeriesByID(g.Artifacts[:fresh]), SeriesByID(g.Artifacts[fresh:])
	seriesOf := func(id string) []string {
		if s, ok := old[id]; ok {
			return s
		}
		return added[id]
	}
	for i := range g.Edges {
		e := &g.Edges[i]
		for j := range e.Evidence {
			ev := &e.Evidence[j]
			if !OpenLineageRecord(*ev) {
				continue
			}
			if len(ev.FromDatasets) == 0 {
				ev.FromDatasets = NamedAs(nil, seriesOf(e.From))
			}
			if len(ev.ToDatasets) == 0 {
				ev.ToDatasets = NamedAs(nil, seriesOf(e.To))
			}
		}
	}
}
