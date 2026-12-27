package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// Scenario F2 of the final review of #78: an edge recorded only by name
// (by_name) closed a cycle and the import failed with "nothing written";
// v0.19.1 imported it. F1 and F3 named a file without a digest, which
// import intoto skips again (docs/limits.md).

var hexD = strings.Repeat("e", 64) // content d1, sha256:eeeeeeeeeeee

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

func olDataset(ns, name, hex string) string {
	s := `{"namespace":"` + ns + `","name":"` + name + `"`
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

// TestCycleF2: an OpenLineage run reads s3://b/x and writes the warehouse
// table T (edge x -> T); a build of d1 from T, named by table without a
// digest, gives the by_name edge T -> d1. (a) x carries the digest facet
// d1, and the build's subject is d1 without a uri: x is d1, so the by_name
// edge is left out with a cycle warning. (b) x has no facet, and the subject is
// d1 at s3://b/x: since format v1, d1 is a version of the place s3://b/x,
// not the place itself, so there is no cycle (before, the two were joined
// by URI). Each in both importer orders, and the import exits 0.
func TestCycleF2(t *testing.T) {
	for _, c := range []struct {
		name, facet, subject string
		cycle                bool
	}{
		{"a", hexD, desc("d1", "", hexD), true},
		{"b", "", desc("x", "s3://b/x", hexD), false},
	} {
		dir := t.TempDir()
		atts, root := signedStatements(t, dir, map[string][2]string{"b": {c.subject, desc("orders", whTable, "")}})
		ol := filepath.Join(dir, "events.jsonl")
		olRun(t, ol, olDataset("s3://b", "x", c.facet), olDataset("postgres://db.example.com:5432", "shop.public.orders", ""))
		o := []string{"import", "openlineage", ol}
		b := []string{"import", "intoto", atts["b"]}
		for name, steps := range map[string][][]string{"OB": {o, b}, "BO": {b, o}} {
			out := importAll(t, filepath.Join(dir, name+".json"), root, steps)
			if got := strings.Contains(out, "left out of edges: recorded only by records that name the input without a digest"); got != c.cycle {
				t.Errorf("F2%s %s: cycle warning %v, want %v:\n%s", c.name, name, got, c.cycle, out)
			}
		}
	}
}
