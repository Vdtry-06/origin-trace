package openlineage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Events recorded from real Airflow and dbt runs by the end-to-end test;
// see testdata/real/README.md.
const realDir = "testdata/real"

var realFiles = map[string]string{
	"airflow-load-orders.jsonl":            "9ac54a233dadcb2fbe51fd3a1f54dac86cea796ee257e9a165eadcc3c7c3312e",
	"dbt-run.jsonl":                        "a0695a44f089d6a526c6c4d27d661a3089f96165c8ca67207a2ae89ffe724a42",
	"airflow-load-orders-upper-host.jsonl": "128719b1760240aaa54fe2f3d9c0e792e4b3f363886a6fb0832d342d48411666",
	"dbt-run-upper-host.jsonl":             "0bcae9441a70e60d6250e1aeab0aaa683b82cebe3a79d7f0cf7d2bb06d8ace93",
	"airflow-special-names.jsonl":          "46019f220799432d267f94c801b1ca0810e42315eec63643aec6e378494b58d1",
}

// TestRealFixturesUnchanged: the recorded events are the bytes the tools
// wrote, as the README lists them.
func TestRealFixturesUnchanged(t *testing.T) {
	for name, want := range realFiles {
		b, err := os.ReadFile(filepath.Join(realDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != want {
			t.Errorf("%s has sha256 %s, want %s (testdata/real/README.md)", name, got, want)
		}
	}
}

func realEvents(t *testing.T, names ...string) []Event {
	t.Helper()
	var all []Event
	for _, n := range names {
		f, err := os.Open(filepath.Join(realDir, n))
		if err != nil {
			t.Fatal(err)
		}
		evs, err := Parse(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		all = append(all, evs...)
	}
	return all
}

func issuesWith(issues []lineage.Issue, substr string) []string {
	var out []string
	for _, is := range issues {
		if strings.Contains(is.Message, substr) {
			out = append(out, is.Message)
		}
	}
	return out
}

func edgeList(g *lineage.Graph) string {
	var out []string
	for _, e := range g.Edges {
		out = append(out, e.From+" -> "+e.To)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

const realNS = "postgres://db.e2e.internal:5432/shop."

var realChain = strings.Join([]string{
	realNS + "analytics.stg_orders -> " + realNS + "analytics.features",
	realNS + "landing.orders -> " + realNS + "raw.orders",
	realNS + "raw.orders -> " + realNS + "analytics.stg_orders",
}, "\n")

// TestRealPostgresChain: Airflow's and dbt's events of one pipeline. Every
// table is named as the conventions say, with no warning, and the chain
// landing -> raw -> stg_orders -> features is connected. The parent runs
// (DAG and dbt invocation) have no datasets and give no edges.
func TestRealPostgresChain(t *testing.T) {
	g, issues, st := ToGraphWith(realEvents(t, "airflow-load-orders.jsonl", "dbt-run.jsonl"), nil, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if w := issuesWith(issues, "not a table named"); len(w) != 0 {
		t.Errorf("warned: %q", w)
	}
	if st.Runs != 5 || st.Complete != 5 { // DAG, task, dbt invocation, 2 models
		t.Errorf("stats %+v", st)
	}
	for _, a := range g.Artifacts {
		if !lineage.IsWarehouseTable(a.ID) || a.Kind != lineage.KindDataset || len(a.Series) > 0 {
			t.Errorf("artifact %+v", a)
		}
	}
	if got := edgeList(g); got != realChain {
		t.Errorf("edges:\n%s\nwant:\n%s", got, realChain)
	}
}

// TestRealUpperHost: the same pipeline with the host configured as
// DB.E2E.Internal. Airflow lowercases it, dbt-ol does not; import gives the
// same graph as with the lowercase host, and warns once (#54).
func TestRealUpperHost(t *testing.T) {
	g, issues, _ := ToGraphWith(realEvents(t, "airflow-load-orders-upper-host.jsonl", "dbt-run-upper-host.jsonl"), nil, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if got := edgeList(g); got != realChain {
		t.Errorf("edges:\n%s\nwant:\n%s", got, realChain)
	}
	w := issuesWith(issues, "normalized to")
	if len(w) != 1 || !strings.Contains(w[0], "namespace postgres://DB.E2E.Internal:5432 normalized to postgres://db.e2e.internal:5432") {
		t.Errorf("warnings %q", w)
	}
	if len(g.Artifacts) != 4 {
		t.Errorf("%d artifacts, want 4 (one per table)", len(g.Artifacts))
	}
}

// TestRealSpecialNames: tables with special names, as Airflow's SQL parser
// reports them. Names origin-trace accepts are joinable tables; the others
// get a warning saying why; runs whose parser reported no output give no
// edges, with a warning.
func TestRealSpecialNames(t *testing.T) {
	g, issues, _ := ToGraphWith(realEvents(t, "airflow-special-names.jsonl"), nil, Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	joinable := map[string]bool{}
	for _, a := range g.Artifacts {
		joinable[strings.TrimPrefix(a.ID, realNS)] = lineage.IsWarehouseTable(a.ID)
	}
	want := map[string]bool{
		"landing.orders":      true,
		"special.order-items": true,
		"special.price$":      true,
		"special.orders.v2":   false,
		"special.with space":  false,
		"special.Ünïcode":     false,
	}
	if fmt.Sprint(joinable) != fmt.Sprint(want) {
		t.Errorf("tables %v, want %v", joinable, want)
	}
	for name, ok := range want {
		w := issuesWith(issues, realNS+name+": not a table named as OpenLineage names it")
		if ok != (len(w) == 0) {
			t.Errorf("%s: warnings %q", name, w)
		}
	}
	for _, reason := range []string{"not exactly three parts", "holds a character other than"} {
		if len(issuesWith(issues, reason)) == 0 {
			t.Errorf("no warning gives the reason %q", reason)
		}
	}
	// quoted_upper and unquoted_mixed: an input and no output. The parent
	// DAG run has neither.
	if got := len(issuesWith(issues, "run has 1 inputs and 0 outputs; no edges")); got != 2 {
		t.Errorf("%d runs without outputs warned about, want 2", got)
	}
}
