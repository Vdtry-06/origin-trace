package openlineage

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// hostCaseEvents is the chain of the e2e test's upper-host run (#54):
// Airflow lowercases the host it reports, dbt-ol copies it as configured.
func hostCaseEvents(t *testing.T) []Event {
	t.Helper()
	run := func(id, ns1, in, ns2, out string) string {
		return `{"eventType":"COMPLETE","eventTime":"2026-12-03T09:00:00Z","run":{"runId":"` + id + `"},"job":{"namespace":"j","name":"` + id + `"},` +
			`"inputs":[{"namespace":"` + ns1 + `","name":"` + in + `"}],"outputs":[{"namespace":"` + ns2 + `","name":"` + out + `"}]}` + "\n"
	}
	const lower, upper = "postgres://db.e2e.internal:5432", "postgres://DB.E2E.Internal:5432"
	src := run("airflow", lower, "shop.landing.orders", lower, "shop.raw.orders") +
		run("dbt-stg", upper, "shop.raw.orders", upper, "shop.analytics.stg_orders") +
		run("dbt-features", upper, "shop.analytics.stg_orders", "POSTGRES://DB.E2E.INTERNAL:5432", "shop.analytics.features") +
		// A quoted identifier in uppercase is another table: kept apart.
		run("quoted", upper, "shop.raw.Orders", lower, "shop.analytics.other")
	evs, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestPostgresHostCaseIsOneTable(t *testing.T) {
	g, issues, _ := ToGraph(hostCaseEvents(t), nil)
	var ids []string
	for _, a := range g.Artifacts {
		ids = append(ids, a.ID)
	}
	want := []string{
		"postgres://db.e2e.internal:5432/shop.landing.orders",
		"postgres://db.e2e.internal:5432/shop.raw.orders",
		"postgres://db.e2e.internal:5432/shop.analytics.stg_orders",
		"postgres://db.e2e.internal:5432/shop.analytics.features",
		"postgres://db.e2e.internal:5432/shop.raw.Orders",
		"postgres://db.e2e.internal:5432/shop.analytics.other",
	}
	if strings.Join(ids, "\n") != strings.Join(want, "\n") {
		t.Fatalf("artifacts:\n%s\nwant:\n%s", strings.Join(ids, "\n"), strings.Join(want, "\n"))
	}
	// landing reaches features through one raw.orders.
	ix, errs := lineage.Build(g)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	reached := map[string]bool{}
	var walk func(string)
	walk = func(id string) {
		for _, e := range ix.Out(id) {
			if !reached[e.To] {
				reached[e.To] = true
				walk(e.To)
			}
		}
	}
	walk(want[0])
	if !reached[want[3]] || reached[want[5]] {
		t.Errorf("reached from landing: %v", reached)
	}

	var warned []string
	for _, is := range issues {
		if strings.Contains(is.Message, "normalized to") {
			warned = append(warned, is.Message)
		}
	}
	if len(warned) != 2 ||
		!strings.Contains(warned[0], "namespace postgres://DB.E2E.Internal:5432 normalized to postgres://db.e2e.internal:5432 (RFC 3986") ||
		!strings.Contains(warned[1], "namespace POSTGRES://DB.E2E.INTERNAL:5432 normalized to") {
		t.Errorf("want one warning per rewritten namespace: %q", warned)
	}
}

// TestPostgresHostCaseOldGraph: a graph from an older release keeps its
// uppercase artifact; the import warns and suggests re-importing, and never
// merges.
func TestPostgresHostCaseOldGraph(t *testing.T) {
	old := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "postgres://DB.E2E.Internal:5432/shop.raw.orders", Kind: lineage.KindDataset},
		{ID: "postgres://DB.E2E.Internal:5432/shop.raw.orders@v1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "postgres://DB.E2E.Internal:5432/shop.raw.orders", Version: "v1", Basis: "name", Source: "graph_v0"}}},
		{ID: "postgres://db.e2e.internal:5432/shop.analytics.x", Kind: lineage.KindDataset},
	}}
	g, issues, _ := ToGraph(tableEvent("postgres://DB.E2E.Internal:5432", "shop.raw.orders", ""), old)
	if _, ok := find(g, "postgres://DB.E2E.Internal:5432/shop.raw.orders"); !ok {
		t.Error("the old artifact was removed or renamed")
	}
	if _, ok := find(g, "postgres://db.e2e.internal:5432/shop.raw.orders"); !ok {
		t.Error("the import did not use the lowercase namespace")
	}
	var hits []string
	for _, is := range issues {
		if strings.Contains(is.Message, "written by an older release") {
			hits = append(hits, is.Message)
		}
	}
	if len(hits) != 1 || !strings.Contains(hits[0], "postgres://DB.E2E.Internal:5432") || !strings.Contains(hits[0], "Re-import") {
		t.Errorf("want one warning for the old namespace: %q", hits)
	}
	// A graph without such artifacts: no warning.
	_, issues, _ = ToGraph(tableEvent("postgres://db.e2e.internal:5432", "shop.raw.orders", ""), nil)
	for _, is := range issues {
		if strings.Contains(is.Message, "older release") || strings.Contains(is.Message, "normalized") {
			t.Errorf("unexpected: %s", is.Message)
		}
	}
}

func find(g *lineage.Graph, id string) (lineage.Artifact, bool) {
	for _, a := range g.Artifacts {
		if a.ID == id {
			return a, true
		}
	}
	return lineage.Artifact{}, false
}
