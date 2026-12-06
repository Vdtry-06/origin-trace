package lineage

import "fmt"

// TablesWithAndWithoutVersion returns, in graph order, the artifacts that
// are a table in the graph without a version (no series, no version) while
// other artifacts are versions of it (series equal to its ID). Lineage
// recorded on the table and lineage recorded on a version do not meet: what
// derives from the table may have used any of the versions.
func TablesWithAndWithoutVersion(g *Graph) []string {
	if g == nil {
		return nil
	}
	versioned := map[string]bool{}
	for _, a := range g.Artifacts {
		if a.Series != "" {
			versioned[a.Series] = true
		}
	}
	var out []string
	for _, a := range g.Artifacts {
		if a.Series == "" && a.Version == "" && versioned[a.ID] {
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
			Message: fmt.Sprintf("%s is now in the graph both without a version and with versions; what derives from it without a version may have used any version, and impact marks it needs_review at least when an event reaches the table or one of its versions", id)})
	}
	return out
}
