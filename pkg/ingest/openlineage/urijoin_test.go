package openlineage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestDatasetURI(t *testing.T) {
	for _, c := range []struct {
		ns, name, want string
	}{
		{"s3://example-raw", "photos-2026-10", "s3://example-raw/photos-2026-10"},
		{"S3://Example-Raw/", "/photos-2026-10/", "s3://example-raw/photos-2026-10"},
		{"gs://bucket", "a/b.parquet", "gs://bucket/a/b.parquet"},
		{"hdfs://namenode:8020", "/data/x", "hdfs://namenode:8020/data/x"},
		{"file", "/data/x.csv", "file:///data/x.csv"},
		{"file://host", "/data/x.csv", "file://host/data/x.csv"},
		{"wasbs://c@svc.dfs.core.windows.net", "dir/x", "wasbs://c@svc.dfs.core.windows.net/dir/x"},
		{"file", "relative/x.csv", ""},                  // a local path must be absolute
		{"postgres://db:5432", "app.public.t", ""},      // a table, not a path
		{"bigquery", "project.dataset.table", ""},       // no scheme
		{"s3://bucket", "", ""},                         // no name
		{"s3://bucket", "x?versionId=1", ""},            // query: not a plain location
		{"s3://bucket", "a%2fb", "s3://bucket/a%2Fb"},   // an escaped "/" stays escaped (#32)
		{"s3://bucket", "a//", "s3://bucket/a//"},       // "//" at the end is kept (#32)
		{"s3://bucket", "a/../b", "s3://bucket/a/../b"}, // object store: dots are key characters
	} {
		got, ok := Dataset{Namespace: c.ns, Name: c.name}.URI()
		if got != c.want || ok != (c.want != "") {
			t.Errorf("URI(%q, %q) = %q, %v; want %q", c.ns, c.name, got, ok, c.want)
		}
	}
}

// attested is a graph with an artifact imported from in-toto: a digest and the
// uri of the export.
func attested(extra ...lineage.Artifact) *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version, Artifacts: append([]lineage.Artifact{
		{ID: "sha256:840bef319f51", Kind: "artifact", Digests: lineage.DigestSet("sha256:840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4"), URI: "s3://example-raw/photos-2026-10"}}, extra...)}
}

func exportEvents() []Event {
	return []Event{complete("r1", []Dataset{ds("postgres://db:5432", "app.public.photos", "")}, []Dataset{ds("s3://example-raw", "photos-2026-10", "")})}
}

// TestDatasetIsAPlace: a dataset without a digest facet at the uri of
// attested content is a place, an artifact of its own that never takes a
// digest; the run's edge goes to it, and the content is unchanged (format
// v1; before, the dataset joined the content by uri).
func TestDatasetIsAPlace(t *testing.T) {
	for _, opt := range []Options{{JoinByURI: true}, {}} {
		g, issues, _ := ToGraphWith(exportEvents(), attested(), opt)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		const place = "s3://example-raw/photos-2026-10"
		p := artifact(g, place)
		if p == nil || p.Digest() != "" || p.URI != place || len(p.NameJoins()) != 0 {
			t.Fatalf("place %+v", p)
		}
		if a := artifact(g, "sha256:840bef319f51"); a == nil || len(a.NameJoins()) != 0 || a.Kind != "artifact" {
			t.Fatalf("content %+v", a)
		}
		if edge(g, "postgres://db:5432/app.public.photos", place) == nil {
			t.Fatalf("edges %+v", g.Edges)
		}
		if strings.Contains(messages(issues), "joined to") {
			t.Errorf("%v", issues)
		}
		if _, berr := lineage.Build(g); lineage.HasErrors(berr) {
			t.Fatal(berr)
		}
		// The postgres table is not a path: no uri.
		if p := artifact(g, "postgres://db:5432/app.public.photos"); p == nil || p.URI != "" {
			t.Errorf("postgres artifact %+v", p)
		}
		again, _, _ := ToGraphWith(exportEvents(), g, opt)
		x, _ := json.Marshal(g)
		y, _ := json.Marshal(again)
		if string(x) != string(y) {
			t.Errorf("re-import with %+v changed the graph:\n%s\n%s", opt, x, y)
		}
	}
}

// TestDigestFacetAtAttestedURI: a dataset whose digest facet is other
// content is that content, a version of the dataset; the attested content
// is unchanged.
func TestDigestFacetAtAttestedURI(t *testing.T) {
	other := exportEvents()
	other[0].Outputs = []Dataset{withDigest(ds("s3://example-raw", "photos-2026-10", ""), strings.Repeat("ee", 32))}
	g, _, _ := ToGraphWith(other, attested(), Options{JoinByURI: true})
	if c := artifact(g, "sha256:eeeeeeeeeeee"); c == nil || !c.InSeries("s3://example-raw/photos-2026-10") {
		t.Errorf("content %+v", c)
	}
	if a := artifact(g, "sha256:840bef319f51"); a == nil || len(a.Series) != 0 {
		t.Errorf("attested %+v", a)
	}
}
