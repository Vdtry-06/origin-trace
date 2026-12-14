package tracebug

import (
	"fmt"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestV0PlaceTakesItsURI (independent review of #84, finding 1): v0.21
// gave a dataset at a uri the ID namespace/name (file//data/train.csv);
// format v1 gives it the normalized uri (file:///data/train.csv). A graph
// migrated from v0 must not split the place in two when a later import
// names it again: an event by either name reaches what derives from both
// imports. Namespaces with a trailing slash, names with a leading slash
// and hosts in upper case give an old ID that differs from the uri too.
func TestV0PlaceTakesItsURI(t *testing.T) {
	for _, c := range []struct{ ns, name, oldID, uri string }{
		{"file", "/data/train.csv", "file//data/train.csv", "file:///data/train.csv"},
		{"s3://c/", "y.csv", "s3://c//y.csv", "s3://c/y.csv"},
		{"s3://c", "/y.csv", "s3://c//y.csv", "s3://c/y.csv"},
		{"s3://B", "x.csv", "s3://B/x.csv", "s3://b/x.csv"},
	} {
		// The graph v0.21.1 writes for one run reading the dataset.
		g, err := lineage.Parse([]byte(fmt.Sprintf(`{"version":"origin-trace/v0","artifacts":[
		{"id":%q,"kind":"dataset","kind_assumed":true,"uri":%q},
		{"id":"s3://m/model-1","kind":"dataset","kind_assumed":true,"uri":"s3://m/model-1"}],
		"edges":[{"from":%q,"to":"s3://m/model-1","relation":"jobs/train","evidence":[{"type":"execution","ref":"r1","verification":"unsigned"}]}]}`,
			c.oldID, c.uri, c.oldID)))
		if err != nil {
			t.Fatal(err)
		}
		g, _ = importOL(t, g, run("r2", openlineage.Complete, []openlineage.Dataset{ds(c.ns, c.name, "", nil)}, []openlineage.Dataset{ds("s3://m", "model-2", "", nil)}))
		n := 0
		for _, a := range g.Artifacts {
			if a.ID == c.oldID || a.ID == c.uri {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s %s: %d artifacts for the place: %s", c.ns, c.name, n, ids(g))
		}
		for _, target := range []string{c.oldID, c.uri, c.ns + "/" + c.name} {
			r := analyze(t, cloneGraph(t, g), lineage.Event{Type: lineage.DatasetRightRevoked, Target: target})
			if !has(r, "s3://m/model-1") || !has(r, "s3://m/model-2") {
				t.Errorf("%s %s: event on %s: %s; want both models", c.ns, c.name, target, r.findings())
			}
		}
	}
}

// TestV0ContentAtURIIsAVersion: content v0.21 recorded with a digest and a
// uri becomes a version of the place at that uri, as import records it
// now, so an event on the place reaches what derives from the content.
func TestV0ContentAtURIIsAVersion(t *testing.T) {
	g, err := lineage.Parse([]byte(`{"version":"origin-trace/v0","artifacts":[
	{"id":"s3://d/z.csv","kind":"dataset","kind_assumed":true,"digest":"sha256:` + hex("a", 64) + `","uri":"s3://d/z.csv"}],"edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if a := g.Artifacts[0]; !a.InSeries("s3://d/z.csv") {
		t.Errorf("content: %+v; want a version of s3://d/z.csv", a)
	}
}
