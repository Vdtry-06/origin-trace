package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// leftOutRun writes one run's event of type end that reads in and writes outs.
func leftOutRun(t *testing.T, path, end, run, job, in string, outs ...string) []string {
	t.Helper()
	write(t, path, []byte(`{"eventType":"`+end+`","eventTime":"2026-12-01T00:00:00Z","producer":"https://example.com/p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",`+
		`"run":{"runId":"0190a000-0000-7000-8000-0000000000`+run+`"},"job":{"namespace":"jobs","name":"`+job+`"},"inputs":[`+in+`],"outputs":[`+strings.Join(outs, ",")+`]}`+"\n"))
	return []string{"import", "openlineage", path}
}

// TestLeftOutEdgesAnyOrder: with uncertain edges on a cycle, every order of
// the imports writes the same graph, which records every edge, and the
// commands that read a graph read all of them.
func TestLeftOutEdgesAnyOrder(t *testing.T) {
	const tableNS, table = "postgres://db.example.com:5432", "shop.public.orders"
	model, other := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for _, c := range []struct {
		name   string
		trust  bool
		events []string // each: the events -e, and the exit code of impact
		steps  func(t *testing.T, dir string, att []string) [][]string
	}{
		{"by name and not complete, signed", true, []string{"dataset_right_revoked:" + tableNS + "/" + table, "key_revoked:ci", "dataset_right_revoked:sha256:" + model},
			func(t *testing.T, dir string, att []string) [][]string {
				return [][]string{att, leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", olDataset("file", "/m", model), olDataset(tableNS, table, ""))}
			}},
		{"by name and not complete, not checked", false, []string{"dataset_right_revoked:" + tableNS + "/" + table, "key_revoked:ci"},
			func(t *testing.T, dir string, att []string) [][]string {
				return [][]string{att, leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", olDataset("file", "/m", model), olDataset(tableNS, table, ""))}
			}},
		{"two runs that did not complete", false, []string{"dataset_right_revoked:s3://b/x", "dataset_right_revoked:s3://b/y"},
			func(t *testing.T, dir string, _ []string) [][]string {
				return [][]string{leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", olDataset("s3://b", "x", ""), olDataset("s3://b", "y", "")),
					leftOutRun(t, filepath.Join(dir, "b.jsonl"), "ABORT", "b2", "j2", olDataset("s3://b", "y", ""), olDataset("s3://b", "x", ""))}
			}},
		{"a run that names two versions", false, []string{"dataset_right_revoked:s3://b/x"},
			func(t *testing.T, dir string, _ []string) [][]string {
				return [][]string{leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", olDataset("s3://b", "x", ""), olDataset("s3://b", "y", model)),
					leftOutRun(t, filepath.Join(dir, "b.jsonl"), "COMPLETE", "b1", "j3", olDataset("s3://b", "x", ""), olDataset("s3://b", "y", other)),
					leftOutRun(t, filepath.Join(dir, "c.jsonl"), "COMPLETE", "b2", "j2", olDataset("s3://b", "y", model), olDataset("s3://b", "x", ""))}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			atts, root := signedStatements(t, dir, map[string][2]string{"m": {desc("m", "", model), desc("orders", whTable, "")}})
			att := []string{"import", "intoto", atts["m"]}
			if c.trust {
				att = append(att, "-trust", root)
			}
			steps := c.steps(t, dir, att)
			var want []byte
			for k, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
				if len(steps) == 2 && slices.Index(order, 2) != 2 {
					continue
				}
				g := filepath.Join(dir, "g"+string(rune('0'+k))+".json")
				for _, i := range order[:len(steps)] {
					runOK(t, 0, append(slices.Clone(steps[i]), "-into", g)...)
				}
				got, err := os.ReadFile(g)
				if err != nil {
					t.Fatal(err)
				}
				if want == nil {
					want = got
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("order %v writes another graph:\n%s\nwant\n%s", order, got, want)
				}
				for _, e := range c.events {
					// Needs review, never affected: no record on these paths is sure.
					if out := runOK(t, 3, "impact", "-g", g, "-e", e, "-format", "json"); strings.Contains(out, `"status": "affected"`) {
						t.Errorf("%s: %s", e, out)
					}
				}
			}
			var doc lineage.Graph
			if err := json.Unmarshal(want, &doc); err != nil || len(doc.LeftOutEdges) == 0 {
				t.Fatalf("no left out edges (%v):\n%s", err, want)
			}
			g := filepath.Join(dir, "g0.json")
			for args, text := range map[string]string{"validate " + g: "left out for a cycle", "coverage -g " + g: "left_out_edges", "dot " + g: "style=dotted",
				"stats -g " + g: `"left_out": `} {
				if out := runOK(t, 0, strings.Fields(args)...); !strings.Contains(out, text) {
					t.Errorf("%s lacks %q:\n%s", args, text, out)
				}
			}
			md := filepath.Join(dir, "audit.md")
			runOK(t, 3, "audit", "-g", g, "-e", c.events[0], "-trust", root, "-reverify", "-o", md)
			b, err := os.ReadFile(md)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "left out of edges for a cycle") {
				t.Errorf("audit does not name the left out edges:\n%s", b)
			}
		})
	}
}

// TestLeftOutEdgeComesBack: an edge returns to edges when a completed run
// records it, if that ends no sure cycle; the import report counts a move as
// neither new nor gone.
func TestLeftOutEdgeComesBack(t *testing.T) {
	dir := t.TempDir()
	g := filepath.Join(dir, "g.json")
	x, y, d := olDataset("s3://b", "x", ""), olDataset("s3://b", "y", ""), strings.Repeat("3", 64)
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", x, y), "-into", g)...)
	rep := func(name string) importreport.Report {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		r, err := importreport.Read(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		return *r
	}
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "b.jsonl"), "FAIL", "b2", "j2", y, x), "-into", g, "-report", filepath.Join(dir, "1.json"))...)
	if r := rep("1.json"); r.Edges != (importreport.Edges{Before: 1, After: 0, Created: 1, LeftOut: 2}) || r.EvidenceAdded != 1 {
		t.Errorf("report 1: %+v", r)
	}
	// Run j1 again, complete: its edge is sure, and j2's stays out.
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "c.jsonl"), "COMPLETE", "b1", "j1", x, y), "-into", g, "-report", filepath.Join(dir, "2.json"))...)
	if r := rep("2.json"); r.Edges != (importreport.Edges{Before: 0, After: 1, LeftOut: 1}) || r.EvidenceAdded != 0 {
		t.Errorf("report 2: %+v", r)
	}
	// Content of its own takes no part in the cycle.
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "d.jsonl"), "COMPLETE", "b3", "j3", x, olDataset("s3://b", "z", d)), "-into", g)...)
	runOK(t, 0, "validate", g)
}

// TestLeftOutEdgesValidated: a graph file whose left_out_edges an import
// would not write is refused.
func TestLeftOutEdgesValidated(t *testing.T) {
	arts := `"artifacts":[{"id":"a","kind":"dataset"},{"id":"b","kind":"dataset"},{"id":"c","kind":"dataset"}]`
	failed := `"evidence":[{"type":"execution","ref":"r","verification":"unsigned","outcome":"failed"}]`
	sure := `"evidence":[{"type":"execution","ref":"s","verification":"unsigned"}]`
	e := func(from, to, ev string) string {
		return `{"from":"` + from + `","to":"` + to + `","relation":"r",` + ev + `}`
	}
	for _, c := range []struct{ name, edges, left, want string }{
		{"ok", e("a", "b", sure), e("b", "a", failed), ""},
		{"sure edge", e("a", "b", sure), e("b", "a", sure), "can be left out"},
		{"no cycle", e("a", "b", sure), e("b", "c", failed), "not on a cycle"},
		{"recorded twice", e("a", "b", failed), e("b", "a", failed) + "," + e("a", "b", failed), "recorded twice"},
		{"unknown end", e("a", "b", sure), e("b", "x", failed), "unknown artifact"},
	} {
		g := filepath.Join(t.TempDir(), "g.json")
		write(t, g, []byte(`{"version":"origin-trace/v1",`+arts+`,"edges":[`+c.edges+`],"left_out_edges":[`+c.left+`]}`))
		code := 0
		if c.want != "" {
			code = 1
		}
		if out := runOK(t, code, "validate", g); !strings.Contains(out, c.want) {
			t.Errorf("%s: %s", c.name, out)
		}
	}
}

// TestAuditListsLeftOutEdgeOnPath: the one edge that leads to a finding is
// left out, and the audit lists it among the gaps on the event's paths.
func TestAuditListsLeftOutEdgeOnPath(t *testing.T) {
	dir := t.TempDir()
	g := filepath.Join(dir, "g.json")
	x, y := olDataset("s3://b", "x", ""), olDataset("s3://b", "y", "")
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "a.jsonl"), "FAIL", "b1", "j1", x, y), "-into", g)...)
	runOK(t, 0, append(leftOutRun(t, filepath.Join(dir, "b.jsonl"), "COMPLETE", "b2", "j2", y, x), "-into", g)...)
	out := filepath.Join(dir, "audit.json")
	runOK(t, 3, "audit", "-g", g, "-e", "artifact_revoked:s3://b/x", "-format", "json", "-o", out)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Coverage struct {
			OnPaths []struct{ Metric, Item string } `json:"on_paths"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, gap := range r.Coverage.OnPaths {
		if gap.Metric == "left_out_edges" {
			got = append(got, gap.Item)
		}
	}
	if want := []string{"s3://b/x -[jobs/j1]-> s3://b/y"}; !slices.Equal(got, want) {
		t.Errorf("left out edges on the paths: %q, want %q", got, want)
	}
}
