package lineage

import (
	"fmt"
	"slices"
)

// TablesWithAndWithoutVersion returns, in graph order, the artifacts that
// are a table in the graph without a version (no series, no version) while
// other artifacts are versions of it (series equal to its ID, or to one it
// had before a record joined it to another artifact). Lineage
// recorded on the table and lineage recorded on a version do not meet: what
// derives from the table may have used any of the versions.
func TablesWithAndWithoutVersion(g *Graph) []string {
	if g == nil {
		return nil
	}
	versioned := map[string]bool{}
	for _, a := range g.Artifacts {
		for _, m := range a.Series {
			versioned[m.Series] = true
		}
	}
	var out []string
	for _, a := range g.Artifacts {
		earlier := slices.ContainsFunc(a.Names, func(n Name) bool { return n.Source == SourceID && versioned[n.Name] })
		if len(a.Series) == 0 && versioned[a.ID] || earlier {
			out = append(out, a.ID)
		}
	}
	return out
}

// NewTablesWithAndWithoutVersion returns the tables of
// TablesWithAndWithoutVersion(after) that are not in it for before: the
// tables an import mixed.
func NewTablesWithAndWithoutVersion(before, after *Graph) []string {
	old := map[string]bool{}
	for _, id := range TablesWithAndWithoutVersion(before) {
		old[id] = true
	}
	var out []string
	for _, id := range TablesWithAndWithoutVersion(after) {
		if !old[id] {
			out = append(out, id)
		}
	}
	return out
}

// MixedTableIssues returns a warning for each table an import mixed (see
// NewTablesWithAndWithoutVersion).
func MixedTableIssues(before, after *Graph) []Issue {
	var out []Issue
	for _, id := range NewTablesWithAndWithoutVersion(before, after) {
		out = append(out, Issue{Severity: "warning", Where: "graph", Code: CodeTableWithAndWithoutVersion,
			Message: fmt.Sprintf("%s is now in the graph both without a version and with versions; what derives from it without a version may have used any version, and impact marks it needs_review at least when an event reaches it or one of its versions", id)})
	}
	return out
}
