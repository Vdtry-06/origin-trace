package coverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func sameNameOf(t *testing.T, arts ...lineage.Artifact) Report {
	t.Helper()
	return conflictsOf(t, &lineage.Graph{Version: lineage.Version, Artifacts: arts}, Options{})
}

func ds(id string) lineage.Artifact { return lineage.Artifact{ID: id, Kind: lineage.KindDataset} }

func dsVersion(series, v string) lineage.Artifact {
	return lineage.Artifact{ID: series + "@" + v, Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: series, Version: v, Basis: "name", Source: "graph_v0"}}}
}

// TestSameNameDifferentNamespace: one {database}.{schema}.{table} under two
// ports, or under a host spelled two ways by an older graph (#54), is listed;
// nothing is merged.
func TestSameNameDifferentNamespace(t *testing.T) {
	for _, c := range []struct {
		name  string
		arts  []lineage.Artifact
		items string
		total int
	}{
		{"ports 5432 and 5433", []lineage.Artifact{
			ds("postgres://db:5432/shop.public.orders"),
			ds("postgres://db:5433/shop.public.orders"),
			ds("postgres://db:5432/shop.public.items"),
		}, "postgres://db:5432/shop.public.orders,postgres://db:5433/shop.public.orders", 3},
		{"host case in an older graph", []lineage.Artifact{
			ds("postgres://DB:5432/shop.public.orders"),
			ds("postgres://db:5432/shop.public.orders"),
		}, "postgres://DB:5432/shop.public.orders,postgres://db:5432/shop.public.orders", 2},
		{"versions count with their series", []lineage.Artifact{
			dsVersion("postgres://db:5432/shop.public.orders", "v1"),
			ds("postgres://db:5433/shop.public.orders"),
		}, "postgres://db:5432/shop.public.orders@v1,postgres://db:5433/shop.public.orders", 2},
		{"versions of one table only", []lineage.Artifact{
			ds("postgres://db:5432/shop.public.orders"),
			dsVersion("postgres://db:5432/shop.public.orders", "v1"),
			dsVersion("postgres://db:5432/shop.public.orders", "v2"),
		}, "", 3},
		{"case of the table name differs: other tables", []lineage.Artifact{
			ds("postgres://db:5432/shop.public.orders"),
			ds("postgres://db:5432/shop.public.Orders"),
		}, "", 2},
		{"other schemes are not counted", []lineage.Artifact{
			ds("s3://a/shop.public.orders"),
			ds("s3://b/shop.public.orders"),
			{ID: "sha256:aaaa", Kind: lineage.KindModel},
		}, "", 0},
	} {
		r := sameNameOf(t, c.arts...)
		m := metricNamed(r, SameNameOtherNamespace)
		if strings.Join(m.Items, ",") != c.items || m.N != len(m.Items) || m.Total != c.total {
			t.Errorf("%s: %+v", c.name, m)
		}
		shown := false
		for _, s := range r.Shown() {
			shown = shown || s.Name == SameNameOtherNamespace
		}
		if shown != (m.N > 0) {
			t.Errorf("%s: shown in text %v with n=%d", c.name, shown, m.N)
		}
		b, _ := json.Marshal(r)
		if !strings.Contains(string(b), `"name":"`+SameNameOtherNamespace+`"`) {
			t.Errorf("%s: JSON lacks the metric", c.name)
		}
	}
}
