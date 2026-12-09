package intoto

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const pgTable = "postgres://db.example.com:5432/shop.public.orders"

// trainStatement is SLSA provenance for model.bin built from dep (one
// resolvedDependencies entry, as JSON) and a digested training script.
func trainStatement(t *testing.T, dep string) []Statement {
	t.Helper()
	src := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1",
	 "subject":[{"name":"model.bin","digest":{"sha256":"%s"}}],
	 "predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/train/v1","externalParameters":{},
	   "resolvedDependencies":[%s,{"name":"train.py","digest":{"sha256":"%s"}}]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`,
		strings.Repeat("a", 64), dep, strings.Repeat("b", 64))
	stmts, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		stmts[i].Source = "train.json"
	}
	return stmts
}

// versionsGraph: the table at versions v1 and v2, as OpenLineage records them.
func versionsGraph(extra ...lineage.Artifact) *lineage.Graph {
	return &lineage.Graph{Version: lineage.Version, Artifacts: append([]lineage.Artifact{
		{ID: pgTable + "@v1", Kind: "dataset", Series: []lineage.Membership{{Series: pgTable, Version: "v1", Basis: "name", Source: "graph_v0"}}},
		{ID: pgTable + "@v2", Kind: "dataset", Series: []lineage.Membership{{Series: pgTable, Version: "v2", Basis: "name", Source: "graph_v0"}}},
	}, extra...)}
}

func find(g *lineage.Graph, id string) *lineage.Artifact {
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == id {
			return &g.Artifacts[i]
		}
	}
	return nil
}

func importOK(t *testing.T, stmts []Statement, g *lineage.Graph) (*lineage.Graph, string) {
	t.Helper()
	out, issues := ToGraphWith(stmts, g, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if _, berr := lineage.Build(out); lineage.HasErrors(berr) {
		t.Fatalf("invalid graph: %v", berr)
	}
	return out, messages(issues)
}

// edgeFrom returns the built_from edge from -> model.bin.
func edgeFrom(g *lineage.Graph, from string) *lineage.Edge {
	for i, e := range g.Edges {
		if e.From == from && e.To == "sha256:aaaaaaaaaaaa" {
			return &g.Edges[i]
		}
	}
	return nil
}

func TestTableWithoutVersion(t *testing.T) {
	stmts := trainStatement(t, `{"uri":"`+pgTable+`"}`)

	// The table has versions but no table-level artifact: it is created,
	// with the table as its uri, and is the dependency.
	g, msgs := importOK(t, stmts, versionsGraph())
	a := find(g, pgTable)
	byName := lineage.NameJoin{Source: lineage.SourceInToto, Dataset: pgTable, URI: pgTable}
	if a == nil || a.Kind != "dataset" || a.URI != pgTable || a.Digest() != "" || len(a.Series) > 0 ||
		len(a.NameJoins()) != 1 || a.NameJoins()[0] != byName {
		t.Fatalf("table artifact %+v", a)
	}
	e := edgeFrom(g, pgTable)
	if e == nil || len(e.Evidence) != 2 {
		t.Fatalf("edge %+v", e)
	}
	for _, ev := range e.Evidence {
		if ev.FromDigest != "" {
			t.Errorf("%s evidence binds from_digest %q; the dependency has none", ev.Type, ev.FromDigest)
		}
	}
	if !strings.Contains(msgs, "recorded as table "+pgTable+", by name only; no originTrace_datasetVersion annotation") {
		t.Errorf("warnings:\n%s", msgs)
	}

	// Importing again changes nothing.
	again, _ := importOK(t, stmts, g)
	if fmt.Sprint(again) != fmt.Sprint(g) {
		t.Error("a second import changed the graph")
	}

	// The table-level artifact from OpenLineage (no uri) has the same ID:
	// one artifact, with the in-toto name recorded.
	g, msgs = importOK(t, stmts, versionsGraph(lineage.Artifact{ID: pgTable, Kind: "dataset"}))
	a = find(g, pgTable)
	if a == nil || a.URI != pgTable || len(a.NameJoins()) != 1 || a.NameJoins()[0] != byName {
		t.Fatalf("joined artifact %+v", a)
	}
	if edgeFrom(g, pgTable) == nil || !strings.Contains(msgs, "recorded as table "+pgTable+", by name only") {
		t.Errorf("not joined:\n%s", msgs)
	}
}

func TestTableWithVersionAnnotation(t *testing.T) {
	stmts := trainStatement(t, `{"uri":"`+pgTable+`","annotations":{"originTrace_datasetVersion":"v1","other":1}}`)
	g, msgs := importOK(t, stmts, versionsGraph())
	a := find(g, pgTable+"@v1")
	if a == nil || a.URI != "" || len(a.NameJoins()) != 1 || a.NameJoins()[0] != (lineage.NameJoin{Source: lineage.SourceInToto, Dataset: pgTable + "@v1", URI: pgTable}) {
		t.Fatalf("version artifact %+v", a)
	}
	if find(g, pgTable) != nil || edgeFrom(g, pgTable+"@v1") == nil {
		t.Errorf("not joined to the version:\n%s", msgs)
	}
	if strings.Contains(msgs, "which version") {
		t.Errorf("a warning says the version is unknown:\n%s", msgs)
	}

	// OpenLineage without a version facet (#5 of the review): the version
	// is created in the table's series, next to the table-level artifact.
	g, _ = importOK(t, stmts, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: pgTable, Kind: "dataset"}}})
	a = find(g, pgTable+"@v1")
	if a == nil || len(a.Series) != 1 || a.Series[0].Ref() != pgTable+"@v1" || a.URI != "" {
		t.Fatalf("version artifact %+v", a)
	}
	if t0 := find(g, pgTable); t0 == nil || t0.URI != "" || len(t0.NameJoins()) != 0 {
		t.Errorf("the table-level artifact was changed: %+v", t0)
	}
	ix, _ := lineage.Build(g)
	if got := ix.Resolve(pgTable); len(got) != 2 {
		t.Errorf("the table resolves to %v, want the table and v1", got)
	}
}

func TestTableAnnotationNotAString(t *testing.T) {
	for _, v := range []string{`7`, `""`, `null`, `{"v":1}`} {
		stmts := trainStatement(t, `{"uri":"`+pgTable+`","annotations":{"originTrace_datasetVersion":`+v+`}}`)
		g, msgs := importOK(t, stmts, versionsGraph())
		if edgeFrom(g, pgTable) == nil || !strings.Contains(msgs, "annotation originTrace_datasetVersion is") ||
			!strings.Contains(msgs, "treated as no version") {
			t.Errorf("%s: not joined to the table as without a version:\n%s", v, msgs)
		}
	}
}

func TestTableRefusals(t *testing.T) {
	skipped := func(t *testing.T, dep string, g *lineage.Graph, opt Options, want string) {
		t.Helper()
		out, issues := ToGraphWith(trainStatement(t, dep), g, opt)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		for _, e := range out.Edges {
			if e.From != "sha256:bbbbbbbbbbbb" {
				t.Errorf("edge %s added", e.Key())
			}
		}
		if m := messages(issues); !strings.Contains(m, want) {
			t.Errorf("warnings do not contain %q:\n%s", want, m)
		}
	}
	on := Options{JoinByURI: true}
	dep := `{"uri":"` + pgTable + `"}`

	t.Run("join off", func(t *testing.T) {
		skipped(t, dep, versionsGraph(), Options{}, `resolvedDependencies[0] "`+pgTable+`" skipped: no digest with an accepted algorithm`)
	})
	t.Run("not a warehouse, join off", func(t *testing.T) {
		skipped(t, `{"uri":"s3://b/k"}`, nil, Options{}, `resolvedDependencies[0] "s3://b/k" skipped: no digest with an accepted algorithm`)
	})
	t.Run("not a warehouse", func(t *testing.T) {
		// A file or object without a digest is skipped (location_test.go).
		skipped(t, `{"uri":"s3://b/k"}`, nil, on, `resolvedDependencies[0] "s3://b/k" skipped: no digest with an accepted algorithm`)
	})
	t.Run("not named as OpenLineage does", func(t *testing.T) {
		skipped(t, `{"uri":"postgres://db.example.com/shop.public.orders"}`, nil, on, "its uri is not a table named as OpenLineage names it: postgres: no port")
		skipped(t, `{"uri":"postgres://db.example.com:5432/public.orders"}`, nil, on, "three parts")
		skipped(t, `{"uri":"postgres://u:pw@db.example.com:5432/shop.public.orders"}`, nil, on, "user information")
	})
}

// TestTableJoinsByKey: a table named without a digest is the artifact
// with its ID, or the one that is its version, whatever else is at its uri
// (format v1: before, several artifacts at the uri, an ID taken by content
// or a version with the content of another were refused). The edge from
// it is by name.
func TestTableJoinsByKey(t *testing.T) {
	v1 := `{"uri":"` + pgTable + `","annotations":{"originTrace_datasetVersion":"v1"}}`
	v2 := `{"uri":"` + pgTable + `","annotations":{"originTrace_datasetVersion":"v2"}}`
	for _, c := range []struct {
		name, dep string
		g         *lineage.Graph
		from      string
	}{
		{"another artifact at the uri", `{"uri":"` + pgTable + `"}`,
			versionsGraph(lineage.Artifact{ID: pgTable, Kind: "dataset"}, lineage.Artifact{ID: "legacy", Kind: "dataset", URI: pgTable}), pgTable},
		{"a version with an ID of its own", v1,
			versionsGraph(lineage.Artifact{ID: "copy", Kind: "dataset", Series: []lineage.Membership{{Series: pgTable, Version: "v1", Basis: "name", Source: "graph_v0"}}}), "copy"},
		{"the ID of content", `{"uri":"` + pgTable + `"}`,
			&lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: pgTable, Kind: "dataset", Digests: lineage.DigestSet("sha256:" + strings.Repeat("c", 64))}}}, pgTable},
		{"a version with the content of another", v2,
			&lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
				{ID: pgTable + "@v1", Kind: "dataset", Series: []lineage.Membership{{Series: pgTable, Version: "v1", Basis: "digest", Source: "graph_v0"}, {Series: pgTable, Version: "v2", Basis: "digest", Source: "graph_v0"}}, Digests: lineage.DigestSet("sha256:" + strings.Repeat("c", 64))}}},
			"sha256:cccccccccccc"},
	} {
		g, _ := importOK(t, trainStatement(t, c.dep), c.g)
		e := edgeFrom(g, c.from)
		if e == nil || !e.Evidence[0].ByName {
			t.Errorf("%s: no edge by name from %s: %+v", c.name, c.from, g.Edges)
		}
	}
}

// TestTableWithDigestIsUnchanged: a dependency with a digest is matched by
// digest as before, even when its uri names a table, and its uri never
// joins a table artifact by name.
func TestTableWithDigestIsUnchanged(t *testing.T) {
	stmts := trainStatement(t, `{"uri":"`+pgTable+`","digest":{"sha256":"`+strings.Repeat("d", 64)+`"}}`)
	g, _ := importOK(t, stmts, nil)
	if a := find(g, "sha256:dddddddddddd"); a == nil || a.URI != "" || !a.InSeries(pgTable) {
		t.Fatalf("artifact %+v", a)
	}
	// The table artifact an earlier digest-less dependency created does
	// not take the digest.
	g, _ = importOK(t, trainStatement(t, `{"uri":"`+pgTable+`"}`), nil)
	g, _ = importOK(t, stmts, g)
	if a := find(g, pgTable); a == nil || a.Digest() != "" {
		t.Fatalf("the table took a digest: %+v", a)
	}
}
