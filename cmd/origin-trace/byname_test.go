package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestVerifyByName: a dependency named without a digest, by warehouse
// table or by the uri of a file (independent review of #84, finding 4),
// verifies; a graph that drops by_name from its evidence claims more than
// the record, and verify exits 4.
func TestVerifyByName(t *testing.T) {
	for _, dep := range []string{`{"uri":"` + whTable + `"}`, `{"name":"train","uri":"file:///data/train.csv"}`, `{"uri":"s3://B/x.csv"}`} {
		dir := t.TempDir()
		att, root := signedTrain(t, dir, dep)
		g := filepath.Join(dir, "graph.json")
		runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model")
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(b), `"by_name": true`) != 2 {
			t.Fatalf("%s: graph:\n%s", dep, b)
		}
		runOK(t, 0, "verify", "-g", g, "-trust", root)

		stripped := strings.ReplaceAll(string(b), `"by_name": true,`, "")
		if err := os.WriteFile(g, []byte(stripped), 0o644); err != nil {
			t.Fatal(err)
		}
		// As a graph imported before v0.20.0 looks: verify says why, and how
		// to fix it, so the difference is not read as tampering only.
		out := runOK(t, 4, "verify", "-g", g, "-trust", root)
		for _, want := range []string{
			"by_name missing: the record names",
			"Releases before v0.20.0 did not write by_name",
			"import its attestations into a new graph",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: verify lacks %q:\n%s", dep, want, out)
			}
		}
		// Importing the attestation again adds evidence that has it, with
		// -trust or without, next to the old evidence, which verify still
		// reports. The edge has the cap again: impact does not say
		// affected.
		for _, args := range [][]string{{"-trust", root}, nil} {
			if err := os.WriteFile(g, []byte(stripped), 0o644); err != nil {
				t.Fatal(err)
			}
			runOK(t, 0, append([]string{"import", "intoto", att, "-into", g, "-subject-kind", "model"}, args...)...)
			runOK(t, 4, "verify", "-g", g, "-trust", root)
			out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+inputOf(t, g))
			if strings.Contains(out, "AFFECTED") || !strings.Contains(out, "input named without a digest") {
				t.Errorf("%s: impact after the second import:\n%s", dep, out)
			}
		}
	}
}

// inputOf returns the From of the graph's edge from an input known by name.
func inputOf(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g lineage.Graph
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			if ev.ByName {
				return e.From
			}
		}
	}
	t.Fatal("no edge by name")
	return ""
}

// TestVerifyByNameOnDigest: by_name on a record that binds the input by
// digest is a discrepancy too.
func TestVerifyByNameOnDigest(t *testing.T) {
	dir := t.TempDir()
	att, root := signedTrain(t, dir, `{"name":"data","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`)
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model")
	b, err := os.ReadFile(g)
	if err != nil {
		t.Fatal(err)
	}
	marked := strings.Replace(string(b), `"type": "execution",`, `"type": "execution", "by_name": true,`, 1)
	if err := os.WriteFile(g, []byte(marked), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := runOK(t, 4, "verify", "-g", g, "-trust", root); !strings.Contains(out, "by_name set, but the record names") {
		t.Errorf("verify:\n%s", out)
	}
}

// TestReverifyKeepsByNameCap (final review of #78): build B names the
// warehouse table whTable without a digest, and an influence measurement of
// 0.01 is on the same edge. impact gives needs_review: the input is known
// by name only. With -reverify, a source file replaced by other content
// makes B's records invalid_signature; they no longer count, but they
// still keep the measurement from clearing. Before, impact -reverify
// cleared the model and exited 0. A deleted source file makes them
// unverified, which keeps the cap as before.
func TestReverifyKeepsByNameCap(t *testing.T) {
	dir := t.TempDir()
	atts, root := signedBuilds(t, dir, map[string]string{"b": `{"name":"orders","uri":"` + whTable + `"}`})
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "intoto", atts["b"], "-into", g, "-trust", root, "-subject-kind", "model")
	b, err := os.ReadFile(g)
	if err != nil {
		t.Fatal(err)
	}
	var graph lineage.Graph
	if err := json.Unmarshal(b, &graph); err != nil {
		t.Fatal(err)
	}
	if len(graph.Edges) != 1 {
		t.Fatalf("edges: %d", len(graph.Edges))
	}
	score := 0.01
	graph.Edges[0].Evidence = append(graph.Edges[0].Evidence, lineage.Evidence{Type: lineage.Influence, Ref: "m", Score: &score, Method: "ablation", Verification: lineage.Unsigned})
	graph.Policies = append(graph.Policies, lineage.Policy{ID: "p", Source: whTable, Trigger: lineage.TriggerInfluence, Threshold: 0.05})
	out, _ := json.MarshalIndent(graph, "", "  ")
	write(t, g, out)

	ev := "dataset_right_revoked:" + whTable
	const model = "sha256:626262626262"
	check := func(what string, args ...string) {
		t.Helper()
		out := runOK(t, 3, append([]string{"impact", "-g", g, "-e", ev, "-trust", root}, args...)...)
		if !strings.Contains(out, model) || !strings.Contains(out, "needs_review") {
			t.Errorf("%s: %s is not needs_review:\n%s", what, model, out)
		}
	}
	check("impact")
	write(t, atts["b"], []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`+"\n"))
	check("impact -reverify, source replaced", "-reverify")
	if err := os.Remove(atts["b"]); err != nil {
		t.Fatal(err)
	}
	check("impact -reverify, source deleted", "-reverify")
}
