package openlineage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestImportWarnsTableWithAndWithoutVersion: the import that puts a table
// in the graph both without a version and with one warns once; an import
// into a graph where it already is does not warn again.
func TestImportWarnsTableWithAndWithoutVersion(t *testing.T) {
	g, issues, _ := ToGraph([]Event{complete("r1", []Dataset{ds("s3://raw", "a", "")}, []Dataset{ds("iceberg://lake", "sales.orders", "")})}, nil)
	if n := countCode(issues, lineage.CodeTableWithAndWithoutVersion); n != 0 {
		t.Fatalf("%d warnings without versions", n)
	}
	g, issues, _ = ToGraph([]Event{complete("r2", []Dataset{ds("iceberg://lake", "sales.orders", "5")}, []Dataset{ds("s3://out", "m", "")})}, g)
	if n := countCode(issues, lineage.CodeTableWithAndWithoutVersion); n != 1 || !strings.Contains(messages(issues), tbl+" is now in the graph both without a version and with versions") {
		t.Fatalf("issues %v", issues)
	}
	_, issues, _ = ToGraph([]Event{complete("r3", []Dataset{ds("iceberg://lake", "sales.orders", "6")}, []Dataset{ds("s3://out", "n", "")})}, g)
	if n := countCode(issues, lineage.CodeTableWithAndWithoutVersion); n != 0 {
		t.Errorf("warned again: %v", issues)
	}
}

func countCode(issues []lineage.Issue, c lineage.IssueCode) int {
	n := 0
	for _, is := range issues {
		if is.Code == c {
			n++
		}
	}
	return n
}
