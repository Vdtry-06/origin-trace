package main

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Scenarios of the final review of #78: an edge recorded only by name
// (by_name) closed a cycle and the import failed, or a join refused for a
// cycle lost lineage. v0.19.1 imported every one of them.

var (
	hexM = strings.Repeat("1", 64) // model m1, sha256:111111111111
	hexD = strings.Repeat("e", 64) // file d1, sha256:eeeeeeeeeeee
	hexZ = strings.Repeat("2", 64) // input z
)

func desc(name, uri, hex string) string {
	s := `{"name":"` + name + `"`
	if uri != "" {
		s += `,"uri":"` + uri + `"`
	}
	if hex != "" {
		s += `,"digest":{"sha256":"` + hex + `"}`
	}
	return s + "}"
}

// olRun writes the START and COMPLETE events of one run that reads in and
// writes out (OpenLineage dataset JSON) to path.
func olRun(t *testing.T, path, in, out string) {
	t.Helper()
	ev := func(typ string) string {
		return `{"eventType":"` + typ + `","eventTime":"2026-12-01T00:00:00Z","producer":"https://example.com/p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",` +
			`"run":{"runId":"0190a000-0000-7000-8000-000000000009"},"job":{"namespace":"jobs","name":"copy"},"inputs":[` + in + `],"outputs":[` + out + `]}`
	}
	write(t, path, []byte(ev("START")+"\n"+ev("COMPLETE")+"\n"))
}

func olDataset(name, hex string) string {
	s := `{"namespace":"s3://b","name":"` + name + `"`
	if hex != "" {
		s += `,"facets":{"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://example.com/digest.json","sha256":"` + hex + `"}}`
	}
	return s + "}"
}

// importAll imports each step into g, all with exit 0, then validates and
// verifies g. It returns the import output (stdout and stderr).
func importAll(t *testing.T, g, root string, steps [][]string) string {
	t.Helper()
	var all strings.Builder
	for _, s := range steps {
		args := append(append([]string(nil), s...), "-into", g)
		if s[1] == "intoto" {
			args = append(args, "-trust", root)
		}
		var o, e strings.Builder
		if code := run(args, &o, &e); code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, o.String(), e.String())
		}
		all.WriteString(o.String() + e.String())
	}
	runOK(t, 0, "validate", g)
	runOK(t, 0, "verify", "-g", g, "-trust", root)
	return all.String()
}

// reach is what an event on target reaches, sorted artifact IDs.
func reach(t *testing.T, g, target string) string {
	t.Helper()
	var o, e strings.Builder
	code := run([]string{"impact", "-g", g, "-e", "dataset_right_revoked:" + target, "-o", "json"}, &o, &e)
	if code != 0 && code != 3 {
		t.Fatalf("impact %s: exit %d\n%s", target, code, e.String())
	}
	var rep struct {
		Results []struct{ Findings []struct{ Artifact string } }
	}
	if err := json.Unmarshal([]byte(o.String()), &rep); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rep.Results {
		for _, f := range r.Findings {
			got = append(got, f.Artifact)
		}
	}
	sort.Strings(got)
	return strings.Join(got, " ")
}

// TestCycleF1: B1 builds m1 from s3://b/data.csv named without a digest
// (location L, edge L -> m1 by_name); B2 builds the file d1 at that uri
// from z, so L takes d1; B3 builds d1 (no uri) from m1: m1 -> L closes the
// cycle. B1, B2, B3 failed with "nothing written"; B1, B3, B2 worked.
func TestCycleF1(t *testing.T) {
	dir := t.TempDir()
	atts, root := signedStatements(t, dir, map[string][2]string{
		"b1": {desc("m1", "", hexM), desc("data", "s3://b/data.csv", "")},
		"b2": {desc("data", "s3://b/data.csv", hexD), desc("z", "", hexZ)},
		"b3": {desc("d1", "", hexD), desc("m1", "", hexM)},
	})
	for _, order := range []string{"b1 b2 b3", "b1 b3 b2"} {
		var steps [][]string
		for _, n := range strings.Fields(order) {
			steps = append(steps, []string{"import", "intoto", atts[n]})
		}
		out := importAll(t, filepath.Join(dir, strings.ReplaceAll(order, " ", "")+".json"), root, steps)
		if order == "b1 b2 b3" && !strings.Contains(out, "-[built_from]-> sha256:111111111111 removed: recorded only by records that name the input without a digest") {
			t.Errorf("%s: no cycle warning:\n%s", order, out)
		}
	}
}

// TestCycleF2: an OpenLineage run reads s3://b/x and writes s3://b/y (edge
// x -> y); a build of d1 from s3://b/y, named without a digest, gives the
// by_name edge y -> x. (a) x carries the digest facet d1, and the build's
// subject is d1 without a uri; (b) x has no facet, and the subject is d1 at
// s3://b/x, joined by URI. Each in both importer orders.
func TestCycleF2(t *testing.T) {
	for _, c := range []struct {
		name, facet, subject string
	}{
		{"a", hexD, desc("d1", "", hexD)},
		{"b", "", desc("x", "s3://b/x", hexD)},
	} {
		dir := t.TempDir()
		atts, root := signedStatements(t, dir, map[string][2]string{"b": {c.subject, desc("y", "s3://b/y", "")}})
		ol := filepath.Join(dir, "events.jsonl")
		olRun(t, ol, olDataset("x", c.facet), olDataset("y", ""))
		o := []string{"import", "openlineage", ol}
		b := []string{"import", "intoto", atts["b"]}
		for name, steps := range map[string][][]string{"OB": {o, b}, "BO": {b, o}} {
			out := importAll(t, filepath.Join(dir, name+".json"), root, steps)
			if !strings.Contains(out, "removed: recorded only by records that name the input without a digest") {
				t.Errorf("F2%s %s: no cycle warning:\n%s", c.name, name, out)
			}
		}
	}
}

// TestCycleF3: an OpenLineage run reads s3://b/x and writes s3://b/y; B1
// builds m1 from s3://b/x named without a digest (x -> m1 by_name); B3
// builds the file d1 at s3://b/x from m1. x takes d1, and B1's by_name
// edge yields. An event on m1 reaches x and y, as with v0.19.1 (which
// skipped B1); refusing the join (0feb2f3) reached neither.
func TestCycleF3(t *testing.T) {
	dir := t.TempDir()
	atts, root := signedStatements(t, dir, map[string][2]string{
		"b1": {desc("m1", "", hexM), desc("x", "s3://b/x", "")},
		"b3": {desc("x", "s3://b/x", hexD), desc("m1", "", hexM)},
	})
	ol := filepath.Join(dir, "events.jsonl")
	olRun(t, ol, olDataset("x", ""), olDataset("y", ""))
	g := filepath.Join(dir, "graph.json")
	importAll(t, g, root, [][]string{{"import", "openlineage", ol}, {"import", "intoto", atts["b1"]}, {"import", "intoto", atts["b3"]}})
	if got, want := reach(t, g, "sha256:111111111111"), "s3://b/x s3://b/y"; got != want {
		t.Errorf("event on m1 reaches %q, want %q", got, want)
	}
}
