package openlineage

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// ds is a dataset; version "" means no version facet, "<raw>…" a raw facet.
func ds(ns, name, version string) Dataset {
	d := Dataset{Namespace: ns, Name: name}
	switch {
	case version == "":
	case strings.HasPrefix(version, "<raw>"):
		d.Facets = map[string]json.RawMessage{VersionFacet: json.RawMessage(strings.TrimPrefix(version, "<raw>"))}
	default:
		b, _ := json.Marshal(map[string]string{"_producer": "test",
			"_schemaURL":     "https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet",
			"datasetVersion": version})
		d.Facets = map[string]json.RawMessage{VersionFacet: b}
	}
	return d
}

// complete is one COMPLETE run event.
func complete(runID string, in, out []Dataset) Event {
	return Event{EventType: Complete, EventTime: "2026-12-01T00:00:00Z", Run: &Run{RunID: runID},
		Job: &Job{Namespace: "airflow", Name: "daily"}, Inputs: in, Outputs: out}
}

const tbl = "iceberg://lake/sales.orders"

func TestVersionFacet(t *testing.T) {
	for name, c := range map[string]struct {
		version string
		want    string
		present bool
		err     bool
	}{
		"absent":        {"", "", false, false},
		"present":       {"42", "42", true, false},
		"extra fields":  {`<raw>{"datasetVersion":"7","snapshotTime":"x"}`, "7", true, false},
		"deleted":       {`<raw>{"_deleted":true}`, "", false, false},
		"empty":         {`<raw>{"datasetVersion":""}`, "", true, false},
		"not a string":  {`<raw>{"datasetVersion":7}`, "", true, true},
		"missing field": {`<raw>{"_producer":"x"}`, "", true, true},
		"null":          {`<raw>{"datasetVersion":null}`, "", true, true},
		"not an object": {`<raw>"7"`, "", true, true},
	} {
		v, present, err := ds("ns", "t", c.version).Version()
		if v != c.want || present != c.present || (err != nil) != c.err {
			t.Errorf("%s: got (%q, %v, %v)", name, v, present, err)
		}
	}
}

func TestVersionedIDs(t *testing.T) {
	// A daily job reads yesterday's version and writes today's: no cycle.
	events := []Event{
		complete("r1", []Dataset{ds("s3://raw", "orders", "")}, []Dataset{ds("iceberg://lake", "sales.orders", "1")}),
		complete("r2", []Dataset{ds("iceberg://lake", "sales.orders", "1")}, []Dataset{ds("iceberg://lake", "sales.orders", "2")}),
		complete("r3", []Dataset{ds("iceberg://lake", "sales.orders", "2")}, []Dataset{ds("iceberg://lake", "sales.orders", "3")}),
	}
	g, issues, _ := mustGraph(t, events, nil)
	for _, v := range []string{"1", "2", "3"} {
		a := artifact(g, tbl+"@"+v)
		if a == nil || len(a.Series) != 1 || a.Series[0].Ref() != tbl+"@"+v || a.Kind != "dataset" {
			t.Fatalf("version %s: %+v", v, a)
		}
	}
	if edge(g, tbl+"@1", tbl+"@2") == nil || edge(g, tbl+"@2", tbl+"@3") == nil {
		t.Fatalf("missing run edges between versions: %+v", g.Edges)
	}
	if artifact(g, tbl) != nil {
		t.Error("an unversioned artifact was created for the table")
	}
	ix, berr := lineage.Build(g)
	if lineage.HasErrors(berr) || lineage.HasErrors(issues) {
		t.Fatal(issues, berr)
	}
	if got := strings.Join(ix.Resolve(tbl), " "); got != tbl+"@1 "+tbl+"@2 "+tbl+"@3" {
		t.Errorf("Resolve(table) = %q", got)
	}

	// Idempotent: importing the same events again changes nothing.
	again, _, _ := mustGraph(t, events, g)
	a, _ := json.Marshal(g)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Error("re-import changed the graph")
	}
}

func TestSelfUpdateWithoutVersionStillCycles(t *testing.T) {
	events := []Event{
		complete("r1", []Dataset{ds("iceberg://lake", "sales.orders", "")}, []Dataset{ds("s3://out", "x", "")}),
		complete("r2", []Dataset{ds("s3://out", "x", "")}, []Dataset{ds("iceberg://lake", "sales.orders", "")}),
	}
	_, issues, _ := ToGraph(events, nil)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), `facet key "version"`) {
		t.Fatalf("issues %v", issues)
	}
}

func TestOldGraphPlusVersionedEvents(t *testing.T) {
	// A graph from before versions: the table as one unversioned artifact.
	old := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: tbl, Kind: "dataset"}, {ID: "m", Kind: "model"}},
		Edges:     []lineage.Edge{{From: tbl, To: "m", Relation: "train", Evidence: []lineage.Evidence{{Type: lineage.Declared}}}}}
	g, _, _ := mustGraph(t, []Event{complete("r", []Dataset{ds("s3://raw", "orders", "")}, []Dataset{ds("iceberg://lake", "sales.orders", "5")})}, old)
	if artifact(g, tbl) == nil || artifact(g, tbl+"@5") == nil {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	// The table name covers the old artifact and the new version.
	if got := strings.Join(ix.Resolve(tbl), " "); got != tbl+" "+tbl+"@5" {
		t.Errorf("Resolve = %q", got)
	}
}

func TestVersionCollisions(t *testing.T) {
	plain := ds("ns", "b@c", "")    // ID ns/b@c, unversioned
	versioned := ds("ns", "b", "c") // ID ns/b@c, version c of ns/b
	want := `ID "ns/b@c" names two things`

	// In one import.
	_, issues, _ := ToGraph([]Event{complete("r", []Dataset{plain}, []Dataset{versioned})}, nil)
	if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), want) {
		t.Fatalf("one import: %v", issues)
	}

	// Across imports, in both orders.
	for _, c := range [][2]Dataset{{plain, versioned}, {versioned, plain}} {
		g, _, _ := mustGraph(t, []Event{complete("r1", []Dataset{ds("src", "x", "")}, []Dataset{c[0]})}, nil)
		_, issues, _ := ToGraph([]Event{complete("r2", []Dataset{ds("src", "y", "")}, []Dataset{c[1]})}, g)
		if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), want) {
			t.Errorf("across imports: %v", issues)
		}
	}
}

func TestTwoVersionsInOneRun(t *testing.T) {
	start := Event{EventType: Start, EventTime: "2026-12-01T00:00:00Z", Run: &Run{RunID: "r"}, Job: &Job{Namespace: "j", Name: "n"},
		Inputs: []Dataset{ds("iceberg://lake", "sales.orders", "1")}}
	end := complete("r", []Dataset{ds("iceberg://lake", "sales.orders", "2")}, []Dataset{ds("s3://out", "x", "")})
	g, issues, _ := mustGraph(t, []Event{start, end}, nil)
	want := "run names 2 versions of iceberg://lake/sales.orders as input: iceberg://lake/sales.orders@1 (START at 2026-12-01T00:00:00Z); iceberg://lake/sales.orders@2 (COMPLETE at 2026-12-01T00:00:00Z)"
	if lineage.HasErrors(issues) || !strings.Contains(messages(issues), want) {
		t.Fatalf("issues %v", issues)
	}
	// Both versions keep their edges (#126).
	for _, v := range []string{"@1", "@2"} {
		if !slices.ContainsFunc(g.Edges, func(e lineage.Edge) bool { return e.From == tbl+v && e.To == "s3://out/x" }) {
			t.Errorf("no edge from %s%s: %+v", tbl, v, g.Edges)
		}
	}

	// The version given only on a later event of the run is kept.
	start.Inputs = []Dataset{ds("iceberg://lake", "sales.orders", "")}
	end.Inputs = []Dataset{ds("iceberg://lake", "sales.orders", "4")}
	g, _, _ = mustGraph(t, []Event{start, end}, nil)
	if artifact(g, tbl+"@4") == nil {
		t.Fatalf("artifacts %+v", g.Artifacts)
	}
}

func TestEmptyVersionIsUnversioned(t *testing.T) {
	in := []Dataset{ds("iceberg://lake", "sales.orders", `<raw>{"datasetVersion":""}`)}
	g, issues, _ := mustGraph(t, []Event{complete("r", in, []Dataset{ds("s3://out", "x", "")})}, nil)
	if a := artifact(g, tbl); a == nil || len(a.Series) > 0 || !strings.Contains(messages(issues), "empty datasetVersion") {
		t.Fatalf("artifact %+v issues %v", a, issues)
	}
	bad := []Dataset{ds("iceberg://lake", "sales.orders", `<raw>{"datasetVersion":7}`)}
	if _, issues, _ := ToGraph([]Event{complete("r", bad, []Dataset{ds("s3://out", "x", "")})}, nil); !lineage.HasErrors(issues) {
		t.Fatalf("non-string datasetVersion accepted: %v", issues)
	}
}

func TestDigestMatchRecordsVersion(t *testing.T) {
	digest := "sha256:" + strings.Repeat("cd", 32)
	existing := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: "sha256:cdcdcdcdcdcd", Kind: "artifact", Digests: lineage.DigestSet(digest)}}}
	out := ds("iceberg://lake", "sales.orders", "9")
	out.Facets[DigestFacet] = json.RawMessage(`{"sha256":"` + strings.Repeat("cd", 32) + `"}`)
	g, _, _ := mustGraph(t, []Event{complete("r", []Dataset{ds("s3://raw", "orders", "")}, []Dataset{out})}, existing)
	a := artifact(g, "sha256:cdcdcdcdcdcd")
	if a == nil || len(a.Series) != 1 || a.Series[0].Ref() != tbl+"@9" || artifact(g, tbl+"@9") != nil {
		t.Fatalf("artifact %+v, all %+v", a, g.Artifacts)
	}
}
