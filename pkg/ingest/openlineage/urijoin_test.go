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

func TestJoinByURI(t *testing.T) {
	g, issues, _ := ToGraphWith(exportEvents(), attested(), Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	a := artifact(g, "sha256:840bef319f51")
	want := lineage.NameJoin{Source: "openlineage", Dataset: "s3://example-raw/photos-2026-10", URI: "s3://example-raw/photos-2026-10"}
	if a == nil || len(a.NameJoins()) != 1 || a.NameJoins()[0] != want {
		t.Fatalf("artifact %+v", a)
	}
	if artifact(g, "s3://example-raw/photos-2026-10") != nil {
		t.Error("a separate artifact was created for the joined dataset")
	}
	if edge(g, "postgres://db:5432/app.public.photos", "sha256:840bef319f51") == nil {
		t.Fatalf("the run's edge does not reach the attested artifact: %+v", g.Edges)
	}
	if !strings.Contains(messages(issues), "joined to sha256:840bef319f51 by uri") {
		t.Errorf("no notice of the join: %v", issues)
	}
	if _, berr := lineage.Build(g); lineage.HasErrors(berr) {
		t.Fatal(berr)
	}
	// The postgres table is not a path: no uri.
	if p := artifact(g, "postgres://db:5432/app.public.photos"); p == nil || p.URI != "" {
		t.Errorf("postgres artifact %+v", p)
	}

	// Idempotent, also with joining off: the recorded join is reused.
	for _, opt := range []Options{{JoinByURI: true}, {}} {
		again, _, _ := ToGraphWith(exportEvents(), g, opt)
		x, _ := json.Marshal(g)
		y, _ := json.Marshal(again)
		if string(x) != string(y) {
			t.Errorf("re-import with %+v changed the graph:\n%s\n%s", opt, x, y)
		}
	}
}

func TestJoinByURIRefusals(t *testing.T) {
	separate := func(g *lineage.Graph) bool { return artifact(g, "s3://example-raw/photos-2026-10") != nil }

	// Off: a separate dataset, with its uri recorded for later.
	g, _, _ := ToGraphWith(exportEvents(), attested(), Options{})
	if !separate(g) || artifact(g, "s3://example-raw/photos-2026-10").URI != "s3://example-raw/photos-2026-10" {
		t.Error("joined although JoinByURI is off, or no uri recorded")
	}
	// Two candidates: no join, a warning.
	g, issues, _ := ToGraphWith(exportEvents(), attested(lineage.Artifact{ID: "other", Kind: "artifact", URI: "s3://example-raw/photos-2026-10"}), Options{JoinByURI: true})
	if !separate(g) || !strings.Contains(messages(issues), "matches 2 artifacts") {
		t.Errorf("ambiguous: %v", issues)
	}
	// A versioned dataset is never joined by name.
	ver := []Event{complete("r1", []Dataset{ds("postgres://db:5432", "app.public.photos", "")}, []Dataset{ds("s3://example-raw", "photos-2026-10", "7")})}
	g, _, _ = ToGraphWith(ver, attested(), Options{JoinByURI: true})
	if a := artifact(g, "sha256:840bef319f51"); len(a.NameJoins()) != 0 || artifact(g, "s3://example-raw/photos-2026-10@7") == nil {
		t.Error("joined a versioned dataset")
	}
	// Issue #32: a name whose "/" is escaped, or that ends in "//", is another
	// key, so it is never joined to the attested location.
	for _, name := range []string{"photos%2F2026-10", "photos-2026-10//"} {
		g := attested()
		g.Artifacts[0].URI = "s3://example-raw/photos/2026-10"
		if name == "photos-2026-10//" {
			g.Artifacts[0].URI = "s3://example-raw/photos-2026-10"
		}
		ev := []Event{complete("r1", []Dataset{ds("postgres://db:5432", "app.public.photos", "")}, []Dataset{ds("s3://example-raw", name, "")})}
		g, _, _ = ToGraphWith(ev, g, Options{JoinByURI: true})
		if a := artifact(g, "sha256:840bef319f51"); len(a.NameJoins()) != 0 {
			t.Errorf("%s joined to %s", name, a.URI)
		}
	}
	// A dataset whose digest facet matches nothing has other content: no join by name.
	other := exportEvents()
	other[0].Outputs = []Dataset{withDigest(ds("s3://example-raw", "photos-2026-10", ""), strings.Repeat("ee", 32))}
	g, _, _ = ToGraphWith(other, attested(), Options{JoinByURI: true})
	if !separate(g) {
		t.Error("joined by name a dataset whose digest differs")
	}
}
