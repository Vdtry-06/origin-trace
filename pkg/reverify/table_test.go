package reverify

import (
	"encoding/json"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestNamesTable: a record supports an edge from a warehouse table joined
// by name only when a digest-less dependency names that table, at the
// artifact's version (or none).
func TestNamesTable(t *testing.T) {
	const table = "postgres://db.example.com:5432/shop.public.orders"
	v := func(s string) map[string]json.RawMessage {
		return map[string]json.RawMessage{intoto.DatasetVersionAnnotation: json.RawMessage(s)}
	}
	tableArt := lineage.Artifact{ID: table, URI: table}
	v1 := lineage.Artifact{ID: table + "@v1", URI: table, Series: []lineage.Membership{{Series: table, Version: "v1", Basis: "name", Source: "graph_v0"}}}
	for _, c := range []struct {
		name string
		deps []intoto.ResourceDescriptor
		a    lineage.Artifact
		want bool
	}{
		{"table", []intoto.ResourceDescriptor{{URI: table}}, tableArt, true},
		{"host case", []intoto.ResourceDescriptor{{URI: "postgres://DB.example.com:5432/shop.public.orders"}}, tableArt, true},
		{"version", []intoto.ResourceDescriptor{{URI: table, Annotations: v(`"v1"`)}}, v1, true},
		{"other version", []intoto.ResourceDescriptor{{URI: table, Annotations: v(`"v2"`)}}, v1, false},
		{"version, table artifact", []intoto.ResourceDescriptor{{URI: table, Annotations: v(`"v1"`)}}, tableArt, false},
		{"no version, version artifact", []intoto.ResourceDescriptor{{URI: table}}, v1, false},
		{"annotation not a string", []intoto.ResourceDescriptor{{URI: table, Annotations: v(`1`)}}, tableArt, true},
		// A dependency with a digest is joined by digest, never by name.
		{"with a digest", []intoto.ResourceDescriptor{{URI: table, Digest: map[string]string{"sha256": "00"}}}, tableArt, false},
		{"unknown algorithm only", []intoto.ResourceDescriptor{{URI: table, Digest: map[string]string{"x-unknown": "00"}}}, tableArt, true},
		{"other table", []intoto.ResourceDescriptor{{URI: "postgres://db.example.com:5432/shop.public.items"}}, tableArt, false},
		{"artifact without uri", []intoto.ResourceDescriptor{{URI: table}}, lineage.Artifact{ID: table}, false},
		{"not a table", []intoto.ResourceDescriptor{{URI: "s3://b/k"}}, lineage.Artifact{ID: "s3://b/k", URI: "s3://b/k"}, false},
	} {
		if got := namesTable(c.deps, c.a); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
