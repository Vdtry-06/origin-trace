package openlineage

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var update = flag.Bool("update", false, "rewrite testdata/dbt-postgres/resolved.json from the upstream file")

const (
	dbtDir      = "testdata/dbt-postgres"
	dbtUpstream = "successful_run_ol_events.json"
	dbtResolved = "resolved.json"
	placeholder = "{{ any(result) }}"
)

// resolveDBT replaces the run IDs of the OpenLineage dbt test template
// (testdata/dbt-postgres/README.md): every run.runId and
// run.facets.parent.run.runId is "{{ any(result) }}", a json-unit matcher,
// so all 72 events would form one run. Each job gets a fixed UUID derived
// from its namespace and name. Nothing else changes; the other placeholder,
// processing_engine.openlineageAdapterVersion, is kept as written.
func resolveDBT(t *testing.T, upstream []byte) []byte {
	t.Helper()
	var events []map[string]any
	if err := json.Unmarshal(upstream, &events); err != nil {
		t.Fatal(err)
	}
	uuid := func(ns, name string) string {
		h := sha256.Sum256([]byte(ns + "/" + name))
		return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
	}
	replaced := 0
	for _, ev := range events {
		job := ev["job"].(map[string]any)
		run := ev["run"].(map[string]any)
		if run["runId"] != placeholder {
			t.Fatalf("runId %v is not the placeholder", run["runId"])
		}
		run["runId"] = uuid(job["namespace"].(string), job["name"].(string))
		replaced++
		if facets, ok := run["facets"].(map[string]any); ok {
			if p, ok := facets["parent"].(map[string]any); ok {
				pj, pr := p["job"].(map[string]any), p["run"].(map[string]any)
				if pr["runId"] != placeholder {
					t.Fatalf("parent runId %v is not the placeholder", pr["runId"])
				}
				pr["runId"] = uuid(pj["namespace"].(string), pj["name"].(string))
				replaced++
			}
		}
	}
	if replaced != 72+70 {
		t.Fatalf("replaced %d run IDs, want 142 (72 events, all but the two of the dbt-run job with a parent)", replaced)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(events); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestDBTFixtureResolved: resolved.json is the upstream template with only
// the run IDs replaced, and the upstream file is the one the README names.
func TestDBTFixtureResolved(t *testing.T) {
	up, err := os.ReadFile(filepath.Join(dbtDir, dbtUpstream))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(up)); got != "ce85d30625784d7913a2dd16857173c6350b596852c581c076c03c7eacbe60dc" {
		t.Fatalf("%s has sha256 %s, not the upstream file's (see README.md)", dbtUpstream, got)
	}
	want := resolveDBT(t, up)
	path := filepath.Join(dbtDir, dbtResolved)
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is not the upstream file with run IDs replaced; run go test ./pkg/ingest/openlineage -run TestDBTFixtureResolved -update", path)
	}
	if bytes.Contains(got, []byte(`"runId": "`+placeholder)) {
		t.Error("a runId placeholder is left")
	}
}

// TestDBTPostgresEvents: the Postgres connector on OpenLineage's dbt test
// events. Every table is named as the naming conventions say, so each
// dataset ID is a canonical table name, and no table is warned about.
func TestDBTPostgresEvents(t *testing.T) {
	f, err := os.Open(filepath.Join(dbtDir, dbtResolved))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	g, issues, st := ToGraphWith(events, nil, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	for _, is := range issues {
		if strings.Contains(is.Message, "not a table named") {
			t.Errorf("warned: %v", is)
		}
	}
	if st.Runs != 36 || st.Complete != 36 { // dbt-run, 5 models, 6 queries each
		t.Errorf("stats %+v", st)
	}
	var ids []string
	for _, a := range g.Artifacts {
		if !lineage.IsWarehouseTable(a.ID) || a.URI != "" || a.Kind != "dataset" {
			t.Errorf("artifact %+v", a)
		}
		ids = append(ids, strings.TrimPrefix(a.ID, "postgres://postgres:5432/postgres.public."))
	}
	sort.Strings(ids)
	if got := strings.Join(ids, " "); got != "customers orders raw_customers raw_orders raw_payments stg_customers stg_orders stg_payments" {
		t.Errorf("tables %s", got)
	}
	if len(g.Edges) != 8 {
		t.Errorf("%d edges, want 8", len(g.Edges))
	}
}

// intotoTable is a table artifact as import intoto creates it for a
// dependency without a digest: its uri is the table.
func intotoTable(id, series, version string) lineage.Artifact {
	uri := id
	if series != "" {
		uri = series
	}
	return lineage.Artifact{ID: id, Kind: "dataset", URI: uri, Series: series, Version: version}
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

// TestJoinTableCreatedByInToto: import intoto first, then OpenLineage. The
// dataset gets the ID in-toto gave the table, and the join is recorded.
func TestJoinTableCreatedByInToto(t *testing.T) {
	const table = "postgres://db.example.com:5432/shop.public.orders"
	for _, c := range []struct {
		version string
		art     lineage.Artifact
	}{
		{"", intotoTable(table, "", "")},
		{"v1", intotoTable(table+"@v1", table, "v1")},
	} {
		existing := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{c.art}}
		events := tableEvent("postgres://db.example.com:5432", "shop.public.orders", c.version)
		g, issues, _ := ToGraphWith(events, existing, Options{JoinByURI: true})
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		a := g.Artifacts[0]
		want := lineage.NameJoin{Source: "openlineage", Dataset: c.art.ID, URI: table}
		if len(g.Artifacts) != 2 || len(a.NameJoins) != 1 || a.NameJoins[0] != want || g.Edges[0].From != c.art.ID {
			t.Fatalf("version %q: %+v %+v", c.version, g.Artifacts, g.Edges)
		}
		var msgs []string
		for _, is := range issues {
			msgs = append(msgs, is.String())
		}
		if !strings.Contains(strings.Join(msgs, "\n"), "by table name only") {
			t.Errorf("no warning: %v", msgs)
		}
		again, _, _ := ToGraphWith(events, g, Options{JoinByURI: true})
		if len(again.Artifacts[0].NameJoins) != 1 {
			t.Error("a second import records the join again")
		}
		// Off: same ID, so the same artifact, but no join is recorded.
		off, _, _ := ToGraphWith(events, existing, Options{})
		if len(off.Artifacts[0].NameJoins) != 0 {
			t.Error("join recorded with JoinByURI off")
		}
	}
}

func TestTableNotNamedAsOpenLineage(t *testing.T) {
	for _, c := range []struct{ ns, name, want string }{
		{"postgres://DB.example.com:5432", "shop.public.orders", "canonical form postgres://db.example.com:5432/shop.public.orders differs"},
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
