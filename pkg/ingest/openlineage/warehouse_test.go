package openlineage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// intotoTable is a table artifact as import intoto creates it for a
// dependency without a digest: its uri is the table.
func intotoTable(id, series, version string) lineage.Artifact {
	uri := id
	if series != "" {
		uri = series
	}
	a := lineage.Artifact{ID: id, Kind: "dataset", URI: uri}
	if series != "" {
		a.Series = []lineage.Membership{{Series: series, Version: version, Basis: lineage.BasisName, Source: lineage.SourceInToto}}
	}
	return a
}

func tableEvent(ns, name, version string) []Event {
	facets := ""
	if version != "" {
		facets = `,"facets":{"version":{"datasetVersion":"` + version + `"}}`
	}
	src := `{"eventType":"COMPLETE","eventTime":"2026-12-01T00:00:00Z","run":{"runId":"r1"},"job":{"namespace":"j","name":"read"},
	 "inputs":[{"namespace":"` + ns + `","name":"` + name + `"` + facets + `}],"outputs":[{"namespace":"s3://out","name":"report"}]}`
	evs, err := Parse(strings.NewReader(src))
	if err != nil {
		panic(err)
	}
	return evs
}

// TestTableNamedByInToto: import intoto first, then OpenLineage. The
// dataset has the ID in-toto gave the table (or its version): one
// artifact, whether JoinByURI is on or off, and importing again changes
// nothing. The in-toto import recorded its name for it.
func TestTableNamedByInToto(t *testing.T) {
	const table = "postgres://db.example.com:5432/shop.public.orders"
	for _, c := range []struct {
		version string
		art     lineage.Artifact
	}{
		{"", intotoTable(table, "", "")},
		{"v1", intotoTable(table+"@v1", table, "v1")},
	} {
		for _, opt := range []Options{{JoinByURI: true}, {}} {
			existing := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{c.art}}
			events := tableEvent("postgres://db.example.com:5432", "shop.public.orders", c.version)
			g, issues, _ := ToGraphWith(events, existing, opt)
			if lineage.HasErrors(issues) {
				t.Fatal(issues)
			}
			if len(g.Artifacts) != 2 || g.Edges[0].From != c.art.ID || artifact(g, c.art.ID).URI != c.art.URI {
				t.Fatalf("version %q: %+v %+v", c.version, g.Artifacts, g.Edges)
			}
			again, _, _ := ToGraphWith(events, g, opt)
			x, _ := json.Marshal(g)
			y, _ := json.Marshal(again)
			if string(x) != string(y) {
				t.Errorf("version %q: a second import changed the graph", c.version)
			}
		}
	}
}

func TestTableNotNamedAsOpenLineage(t *testing.T) {
	for _, c := range []struct{ ns, name, want string }{
		{"postgres://db.example.com:5432", "shop.public.order items", "holds a character other than"},
		{"postgres://db.example.com", "shop.public.orders", "no port"},
		{"postgres://postgres:5432", "postgres.source_event", "three parts"},
	} {
		_, issues, _ := ToGraphWith(tableEvent(c.ns, c.name, ""), nil, Options{JoinByURI: true})
		var hits []string
		for _, is := range issues {
			if strings.Contains(is.Message, "not a table named as OpenLineage names it") {
				hits = append(hits, is.Message)
			}
		}
		if len(hits) != 1 || !strings.Contains(hits[0], c.want) {
			t.Errorf("%s/%s: %q", c.ns, c.name, hits)
		}
		if _, issues, _ := ToGraphWith(tableEvent(c.ns, c.name, ""), nil, Options{}); len(issues) != 0 {
			t.Errorf("%s/%s: warned with JoinByURI off: %v", c.ns, c.name, issues)
		}
	}
}
