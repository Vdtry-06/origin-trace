package openlineage

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestResolveNamespaceName: a file dataset's place is its normalized uri
// (file:///work/a.csv), and its OpenLineage name namespace/name
// (file//work/a.csv) stays a name of it. An event may name the dataset
// either way and reaches the same artifacts: the place and each version,
// or one version.
func TestResolveNamespaceName(t *testing.T) {
	const ns, name, uri = "file", "/work/a.csv", "file:///work/a.csv"
	g, issues, _ := ToGraph([]Event{
		complete("0190a000-0000-7000-8000-000000000001", []Dataset{ds(ns, name, "")}, []Dataset{ds("s3://b", "out1", "")}),
		complete("0190a000-0000-7000-8000-000000000002", []Dataset{ds(ns, name, "v1")}, []Dataset{ds("s3://b", "out2", "")}),
		complete("0190a000-0000-7000-8000-000000000003", []Dataset{ds(ns, name, "v2")}, []Dataset{ds("s3://b", "out3", "")}),
	}, nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	all := []string{uri, uri + "@v1", uri + "@v2"}
	for _, target := range []string{uri, ns + "/" + name} {
		got := ix.Resolve(target)
		slices.Sort(got)
		if !reflect.DeepEqual(got, all) {
			t.Errorf("Resolve(%q) = %v, want %v", target, got, all)
		}
	}
	for _, target := range []string{uri + "@v1", ns + "/" + name + "@v1"} {
		if got := ix.Resolve(target); !reflect.DeepEqual(got, []string{uri + "@v1"}) {
			t.Errorf("Resolve(%q) = %v", target, got)
		}
	}
}
