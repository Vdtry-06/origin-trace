package coverage

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// runs_with_two_versions counts the OpenLineage runs that name two versions
// of one dataset (#126); its total is the number of OpenLineage runs. An
// attestation that names two versions does not count: it is not an
// OpenLineage record.
func TestRunsWithTwoVersions(t *testing.T) {
	ol := func(run string) []lineage.Evidence {
		return []lineage.Evidence{{Type: lineage.Execution, Ref: run, Verification: lineage.Unsigned}}
	}
	version := func(id, v string) lineage.Artifact {
		return lineage.Artifact{ID: id, Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "s3://lake/t", Version: v, Basis: lineage.BasisName, Source: lineage.SourceOpenLineage}}}
	}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://lake/src", Kind: lineage.KindDataset}, version("s3://lake/t@1", "1"), version("s3://lake/t@2", "2"),
		{ID: "s3://lake/x", Kind: lineage.KindDataset},
	}, Edges: []lineage.Edge{
		{From: "s3://lake/src", To: "s3://lake/t@1", Relation: "j/load", Evidence: ol("r1")},
		{From: "s3://lake/src", To: "s3://lake/t@2", Relation: "j/load", Evidence: ol("r1")},
		{From: "s3://lake/t@1", To: "s3://lake/x", Relation: "j/copy", Evidence: ol("r2")},
		{From: "s3://lake/t@2", To: "s3://lake/x", Relation: "j/copy", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "att", Verification: lineage.Unverified, SourceDigest: "sha256:" + strings.Repeat("a", 64)}}},
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	r := Compute(ix, Options{})
	m := metricNamed(r, RunsWithTwoVersions)
	if m.N != 1 || !slices.Equal(m.Items, []string{"r1"}) || m.Total != 2 {
		t.Fatalf("metric %+v", m)
	}
	if len(r.RunsWithTwoVersions) != 1 || r.RunsWithTwoVersions[0].Side != lineage.SideOutput || !slices.Equal(r.RunsWithTwoVersions[0].Versions, []string{"s3://lake/t@1", "s3://lake/t@2"}) {
		t.Fatalf("details %+v", r.RunsWithTwoVersions)
	}
	if r.Metrics[len(r.Metrics)-1].Name != RunsWithTwoVersions || !slices.ContainsFunc(r.Shown(), func(x Metric) bool { return x.Name == RunsWithTwoVersions }) {
		t.Error("runs_with_two_versions is not the last metric, or not shown with a run")
	}
}
