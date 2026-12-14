package main

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
)

// leakInputs writes OpenLineage events, in-toto statements, an influence
// report and a file that does not parse, every ID, name, URI, namespace,
// kind, method, ref, builder and path made of random tokens, into dir. It
// returns the tokens and the paths.
type leakInputs struct {
	tokens                          []string
	events, stmts, influence, junk  string
	subjectKind, dependencyKind     string
	dir                             string
	reportOL, reportIT, reportIF    string
	reportJunk, reportMissingInputs string
}

func newLeakInputs(t *testing.T, seed int64) *leakInputs {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	in := &leakInputs{}
	tok := func() string {
		const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
		b := make([]byte, 12+rng.Intn(9))
		for i := range b {
			b[i] = chars[rng.Intn(len(chars))]
		}
		s := string(b)
		in.tokens = append(in.tokens, s)
		return s
	}
	hex := func() string {
		const chars = "0123456789abcdef"
		b := make([]byte, 64)
		for i := range b {
			b[i] = chars[rng.Intn(len(chars))]
		}
		in.tokens = append(in.tokens, string(b))
		return string(b)
	}
	pick := func(xs ...string) string { return xs[rng.Intn(len(xs))] }

	in.dir = filepath.Join(t.TempDir(), tok())
	if err := os.MkdirAll(in.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := func(ext string) string { return filepath.Join(in.dir, tok()+ext) }

	// OpenLineage: runs ending in every way, static events, versions,
	// credentials in namespaces, streaming jobs.
	var ol bytes.Buffer
	enc := json.NewEncoder(&ol)
	hosts := []string{tok(), tok(), tok()}
	tables := []string{}
	for i := 0; i < 3; i++ {
		tables = append(tables, tok()+"."+tok()+"."+tok())
	}
	dataset := func() map[string]any {
		d := map[string]any{}
		switch rng.Intn(4) {
		case 0:
			d["namespace"], d["name"] = "postgres://"+hosts[rng.Intn(len(hosts))]+":5432", tables[rng.Intn(len(tables))]
		case 1:
			d["namespace"], d["name"] = "s3://"+tok(), tok()+"/"+tok()
		case 2:
			d["namespace"], d["name"] = "s3://"+tok()+":"+tok()+"@"+tok(), tok()
		default:
			d["namespace"], d["name"] = pick("s3://", "gs://", "bigquery")+tok(), tok()
		}
		if rng.Intn(2) == 0 {
			d["facets"] = map[string]any{"version": map[string]any{"datasetVersion": tok()}}
		}
		return d
	}
	for r := 0; r < 2+rng.Intn(5); r++ {
		job := map[string]any{"namespace": pick("airflow://", "spark://") + tok(), "name": tok() + "." + tok()}
		if rng.Intn(5) == 0 {
			job["facets"] = map[string]any{"jobType": map[string]any{"processingType": "STREAMING", "integration": tok(), "jobType": tok()}}
		}
		run := map[string]any{"runId": tok()}
		ins, outs := []any{}, []any{}
		for i := rng.Intn(3); i > 0; i-- {
			ins = append(ins, dataset())
		}
		for i := rng.Intn(3); i > 0; i-- {
			outs = append(outs, dataset())
		}
		for _, et := range [][]string{{"START", "COMPLETE"}, {"START", "FAIL"}, {"ABORT"}, {"START"}, {"COMPLETE", "FAIL"}, {"COMPLETE"}}[rng.Intn(6)] {
			enc.Encode(map[string]any{"eventType": et, "eventTime": pick("2026-11-28T01:00:00Z", tok()),
				"producer": "https://" + tok(), "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",
				"run": run, "job": job, "inputs": ins, "outputs": outs})
		}
	}
	enc.Encode(map[string]any{"eventTime": "2026-11-28T01:00:00Z", "producer": "https://" + tok(),
		"schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/DatasetEvent", "dataset": dataset()})
	enc.Encode(map[string]any{"eventTime": "2026-11-28T01:00:00Z", "producer": "https://" + tok(),
		"schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/JobEvent",
		"job":       map[string]any{"namespace": tok(), "name": tok()}, "inputs": []any{dataset()}, "outputs": []any{}})
	in.events = path(".jsonl")
	writeLeak(t, in.events, ol.Bytes())

	// in-toto: provenance with digests, URIs and table names, and a
	// statement of another predicate type.
	var it bytes.Buffer
	enc = json.NewEncoder(&it)
	subjects := []string{}
	for s := 0; s < 1+rng.Intn(3); s++ {
		var subj []any
		for i := 0; i < 1+rng.Intn(2); i++ {
			d := hex()
			subjects = append(subjects, "sha256:"+d)
			subj = append(subj, map[string]any{"name": tok() + ".onnx", "digest": map[string]any{"sha256": d}})
		}
		deps := []any{
			map[string]any{"name": tok(), "digest": map[string]any{"sha256": hex()}},
			map[string]any{"uri": "postgres://" + hosts[rng.Intn(len(hosts))] + ":5432/" + tables[rng.Intn(len(tables))]},
			map[string]any{"uri": "s3://" + tok() + "/" + tok(), "digest": map[string]any{"sha256": hex()}},
			map[string]any{"uri": "https://" + tok() + ":" + tok() + "@" + tok() + "/" + tok()},
			map[string]any{"name": tok(), "digest": map[string]any{"md5": hex()[:32]}},
		}
		rng.Shuffle(len(deps), func(i, j int) { deps[i], deps[j] = deps[j], deps[i] })
		enc.Encode(map[string]any{"_type": "https://in-toto.io/Statement/v1", "subject": subj,
			"predicateType": pick("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v1", "https://example.com/"+tok()),
			"predicate": map[string]any{
				"buildDefinition": map[string]any{"buildType": "https://" + tok(), "resolvedDependencies": deps[:rng.Intn(len(deps)+1)]},
				"runDetails": map[string]any{"builder": map[string]any{"id": "https://" + tok()},
					"metadata": map[string]any{"finishedOn": pick("2026-11-28T01:00:00Z", tok())}}}})
	}
	in.stmts = path(".intoto.jsonl")
	writeLeak(t, in.stmts, it.Bytes())
	in.subjectKind, in.dependencyKind = tok(), pick("dataset", tok())

	// Influence: results on edges the imports made, on unknown artifacts,
	// and twice the same.
	from := pick(subjects...)
	results := []any{
		map[string]any{"from": tok(), "to": from, "score": 0.5, "ref": tok()},
		map[string]any{"from": "sha256:" + hex(), "to": tok(), "score": 0.1},
	}
	in.influence = path(".json")
	writeLeak(t, in.influence, mustJSON(t, map[string]any{"version": "origin-trace/influence-report/v0", "method": tok(),
		"measured_at": "2026-11-20T09:00:00Z", "results": results}))

	// A file that does not parse; parsers quote what they read.
	in.junk = path(".jsonl")
	writeLeak(t, in.junk, []byte(`{"eventType":"COMPLETE","run":{"runId":"`+tok()+`"},"job":`+tok()+"\n"))

	in.reportOL, in.reportIT, in.reportIF, in.reportJunk, in.reportMissingInputs =
		path(".report.json"), path(".report.json"), path(".report.json"), path(".report.json"), path(".report.json")
	return in
}

func writeLeak(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// leaks returns the first token, or 8-character piece of one, that out
// contains, ignoring case.
func leaks(out string, tokens []string) string {
	low := strings.ToLower(out)
	for _, tok := range tokens {
		tok = strings.ToLower(tok)
		for i := 0; i+8 <= len(tok); i++ {
			if strings.Contains(low, tok[i:i+8]) {
				return tok
			}
		}
	}
	return ""
}

// checkNoLeak runs the imports with -report and then stats on random
// inputs, and fails if a report or the stats output holds any input string.
func checkNoLeak(t *testing.T, seed int64) []string {
	in := newLeakInputs(t, seed)
	graph := filepath.Join(in.dir, "graph.json")
	var sink bytes.Buffer
	run([]string{"import", "openlineage", in.events, "-into", graph, "-report", in.reportOL}, &sink, &sink)
	run([]string{"import", "intoto", in.stmts, "-into", graph, "-subject-kind", in.subjectKind,
		"-dependency-kind", in.dependencyKind, "-report", in.reportIT}, &sink, &sink)
	run([]string{"import", "influence", in.influence, "-into", graph, "-report", in.reportIF}, &sink, &sink)
	run([]string{"import", "openlineage", in.junk, "-into", graph, "-report", in.reportJunk}, &sink, &sink)
	missing := filepath.Join(in.dir, in.tokens[0]+"-missing.jsonl")
	run([]string{"import", "openlineage", missing, "-into", graph, "-report", in.reportMissingInputs}, &sink, &sink)

	var outputs []string
	args := []string{"stats", "-g", graph}
	for _, r := range []string{in.reportOL, in.reportIT, in.reportIF, in.reportJunk, in.reportMissingInputs} {
		b, err := os.ReadFile(r)
		if err != nil {
			t.Fatalf("seed %d: no report written: %v", seed, err)
		}
		outputs = append(outputs, string(b))
		args = append(args, "-import-report", r)
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	if _, err := os.Stat(graph); err == nil && code != 0 {
		t.Fatalf("seed %d: stats exit %d: %s", seed, code, stderr.String())
	}
	outputs = append(outputs, stdout.String(), stderr.String())
	reportSchema, err1 := os.ReadFile("../../docs/schemas/import-report-v2.json")
	statsSchema, err2 := os.ReadFile("../../docs/schemas/stats-v1.json")
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	for i, out := range outputs[:5] {
		if err := schemacheck.Validate(reportSchema, []byte(out)); err != nil {
			t.Fatalf("seed %d: report %d does not match its schema: %v", seed, i, err)
		}
	}
	if code == 0 {
		if err := schemacheck.Validate(statsSchema, stdout.Bytes()); err != nil {
			t.Fatalf("seed %d: stats does not match its schema: %v", seed, err)
		}
	}
	// The reports hold graph digests; stats copies none of them, nor the
	// digest of the graph it reads.
	digests := regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	var seen []string
	for _, out := range outputs[:5] {
		seen = append(seen, digests.FindAllString(out, -1)...)
	}
	if gb, err := os.ReadFile(graph); err == nil {
		seen = append(seen, importreport.Digest(gb))
	}
	if len(seen) == 0 {
		t.Fatalf("seed %d: no report holds a graph digest", seed)
	}
	for _, out := range outputs[5:] {
		if strings.Contains(out, "sha256:") {
			t.Fatalf("seed %d: stats output holds a digest:\n%s", seed, out)
		}
		for _, d := range seen {
			if strings.Contains(out, strings.TrimPrefix(d, "sha256:")[:16]) {
				t.Fatalf("seed %d: stats output holds part of digest %s:\n%s", seed, d, out)
			}
		}
	}
	for i, out := range outputs {
		if tok := leaks(out, in.tokens); tok != "" {
			t.Fatalf("seed %d: output %d holds input string %q:\n%s", seed, i, tok, out)
		}
	}
	// The console output of import does quote its input: the check above
	// must be able to see that.
	if leaks(sink.String(), in.tokens) == "" {
		t.Fatalf("seed %d: the leak check found nothing in import's own messages, which quote IDs", seed)
	}
	return outputs[:5]
}

func FuzzPilotOutputLeak(f *testing.F) {
	for seed := int64(0); seed < 25; seed++ {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seed int64) { checkNoLeak(t, seed) })
}

// TestLeakInputsCoverReasons: over the fuzz seeds, the random inputs reach
// the reasons and failures the reports count, so the leak check covers them.
func TestLeakInputsCoverReasons(t *testing.T) {
	seen := map[string]bool{}
	for seed := int64(0); seed < 25; seed++ {
		for _, out := range checkNoLeak(t, seed) {
			var r struct {
				Outcome   string         `json:"outcome"`
				ErrorKind string         `json:"error_kind"`
				Skipped   map[string]int `json:"skipped"`
				Warnings  map[string]int `json:"warnings"`
				Errors    map[string]int `json:"errors"`
			}
			if err := json.Unmarshal([]byte(out), &r); err != nil {
				t.Fatal(err)
			}
			seen["outcome:"+r.Outcome] = true
			seen["error_kind:"+r.ErrorKind] = true
			for _, m := range []map[string]int{r.Skipped, r.Warnings, r.Errors} {
				for k := range m {
					seen[k] = true
				}
			}
		}
	}
	for _, want := range []string{"outcome:ok", "outcome:error", "error_kind:parse", "error_kind:read", "error_kind:invalid_graph",
		"openlineage_run_failed", "openlineage_run_aborted", "openlineage_run_without_terminal_event",
		"openlineage_run_conflicting_terminal_events", "openlineage_run_streaming", "openlineage_dataset_event", "openlineage_job_event",
		"uri_credentials_removed", "intoto_not_provenance", "intoto_dependency_skipped", "claimed_at_not_rfc3339",
		"invalid_artifact"} {
		if !seen[want] {
			t.Errorf("no seed reaches %s", want)
		}
	}
}

// TestStatsErrorsQuoteNothing: a bad import report is refused without
// quoting it.
func TestStatsErrorsQuoteNothing(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	writeLeak(t, graph, []byte(`{"version":"origin-trace/v0","artifacts":[],"edges":[]}`))
	secret := "zz9secretvalue77"
	for name, body := range map[string]string{
		"unknown field": `{"schema":"origin-trace/import-report/v1","` + secret + `":1}`,
		"malformed code": `{"schema":"origin-trace/import-report/v1","tool_version":"v","format":"intoto","outcome":"ok","files":1,"records_read":0,` +
			`"artifacts":{"before":0,"after":0,"created":0},"edges":{"before":0,"after":0,"created":0,"existing_with_new_evidence":0},` +
			`"evidence_added":0,"verification":{},"skipped":{"` + secret + `-X":1},"warnings":{},"errors":{}}`,
		"not json": secret,
	} {
		r := filepath.Join(dir, "r.json")
		writeLeak(t, r, []byte(body))
		var stdout, stderr bytes.Buffer
		if code := run([]string{"stats", "-g", graph, "-import-report", r}, &stdout, &stderr); code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Errorf("%s: output quotes the report: %s", name, stderr.String())
		}
	}
}

// TestStatsImportNull: without -import-report, "import" is null; with
// reports, even of an import that skipped nothing, it is an object.
func TestStatsImportNull(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	events := filepath.Join(dir, "events.jsonl")
	writeLeak(t, events, []byte(`{"eventType":"COMPLETE","eventTime":"2026-11-28T01:00:00Z","producer":"p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"r"},"job":{"namespace":"n","name":"j"},"inputs":[{"namespace":"s3://a","name":"x"}],"outputs":[{"namespace":"s3://a","name":"y"}]}`+"\n"))
	report := filepath.Join(dir, "report.json")
	var sink bytes.Buffer
	if code := run([]string{"import", "openlineage", events, "-into", graph, "-report", report}, &sink, &sink); code != 0 {
		t.Fatalf("import: exit %d: %s", code, sink.String())
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "null"},
		{[]string{"-import-report", report}, "object"},
		{[]string{"-import-report", report, "-import-report", report}, "object"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"stats", "-g", graph}, c.args...), &stdout, &stderr); code != 0 {
			t.Fatalf("%v: exit %d: %s", c.args, code, stderr.String())
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		raw, ok := out["import"]
		if !ok {
			t.Fatalf("%v: no import field", c.args)
		}
		got := "object"
		if string(raw) == "null" {
			got = "null"
		}
		if got != c.want {
			t.Errorf("%v: import is %s, want %s", c.args, raw, c.want)
		}
		if !bytes.HasPrefix(stdout.Bytes(), []byte("{\n  \"schema\"")) {
			t.Errorf("%v: output is not indented JSON", c.args)
		}
	}
}

// TestImportReportUsage: -report may not name the graph or an input.
func TestImportReportUsage(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	events := filepath.Join(dir, "events.jsonl")
	writeLeak(t, events, []byte("\n"))
	for _, r := range []string{graph, events, filepath.Join(dir, ".", "graph.json")} {
		var sink bytes.Buffer
		if code := run([]string{"import", "openlineage", events, "-into", graph, "-report", r}, &sink, &sink); code != 2 {
			t.Errorf("-report %s: exit %d, want 2", r, code)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"stats"}, &stdout, &stderr); code != 2 {
		t.Errorf("stats without -g: exit %d, want 2", code)
	}
	if code := run([]string{"stats", "-g", graph, "extra"}, &stdout, &stderr); code != 2 {
		t.Errorf("stats with an argument: exit %d, want 2", code)
	}
	if code := run([]string{"stats", "-g", filepath.Join(dir, "none.json")}, &stdout, &stderr); code != 1 {
		t.Errorf("stats on a missing graph: exit %d, want 1", code)
	}

}

// TestStatsCountsNewerCodesAsOther: an import report with a reason code
// this release does not know (from a newer release) is read: stats exits 0
// and counts it under "other", without naming it.
func TestStatsCountsNewerCodesAsOther(t *testing.T) {
	dir := t.TempDir()
	graph := filepath.Join(dir, "graph.json")
	writeLeak(t, graph, []byte(`{"version":"origin-trace/v0","artifacts":[],"edges":[]}`))
	report := func(skipped string) string {
		return `{"schema":"origin-trace/import-report/v1","tool_version":"v","format":"intoto","outcome":"ok","files":1,"records_read":0,` +
			`"artifacts":{"before":0,"after":0,"created":0},"edges":{"before":0,"after":0,"created":0,"existing_with_new_evidence":0},` +
			`"evidence_added":0,"verification":{"a_newer_status":1},"skipped":{` + skipped + `},"warnings":{"zz9newercode77":2},"errors":{}}`
	}
	other := func(r string) (int, int, string) {
		p := filepath.Join(dir, "r.json")
		writeLeak(t, p, []byte(r))
		var stdout, stderr bytes.Buffer
		code := run([]string{"stats", "-g", graph, "-import-report", p}, &stdout, &stderr)
		var out struct {
			Import struct {
				Skipped  map[string]int `json:"skipped"`
				Warnings map[string]int `json:"warnings"`
			} `json:"import"`
		}
		json.Unmarshal(stdout.Bytes(), &out)
		return code, out.Import.Skipped["other"] + out.Import.Warnings["other"], stdout.String() + stderr.String()
	}
	code, before, _ := other(report(`"intoto_not_provenance":1`))
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	code, after, output := other(report(`"intoto_not_provenance":1,"zz9newercode77":3`))
	if code != 0 || after != before+3 {
		t.Errorf("exit %d, other %d, want %d", code, after, before+3)
	}
	if strings.Contains(output, "zz9newercode77") {
		t.Error("stats names a code it does not know")
	}
}
