package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The action of a version_unknown gap read by an OpenLineage run, whole,
// in JSON and Markdown: with a digest, the version can be named by a facet
// with the digest or by an attestation that lists it; without one, only the
// run's event can name it, by its dataset version facet.
func TestVersionUnknownActionText(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	table := e2eTable.ns + "/" + e2eTable.name
	train := e2eOLEvent("COMPLETE", e2eRun(2), "shop.train", []e2eDataset{e2eTable}, []e2eDataset{e2eDY})
	for _, c := range []struct {
		name, sha, want string
	}{
		{"digest", e2eX, "record which version of " + table + " run " + e2eRun(2) +
			" read: a dataset version facet with a digest on that input, or an attestation that lists the digest"},
		{"no digest", "", "record which version of " + table + " run " + e2eRun(2) +
			" read: the dataset version facet of " + table + "@v1 on that input in the run's event, imported again"},
	} {
		e := newE2E(t)
		e.events(e2eVersionEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, "v1", c.sha), train)
		var actions []string
		for _, g := range e.gaps(e2eEvent, "builtin:default-use") {
			if g.Gap == "version_unknown" {
				actions = append(actions, g.Action)
			}
		}
		if len(actions) != 1 || actions[0] != c.want {
			t.Errorf("%s: JSON actions %q\nwant %q", c.name, actions, c.want)
		}
		md := runOK(t, 3, "audit", "-g", e.graph, "-e", e2eEvent, "-format", "md")
		if !strings.Contains(md, "| "+mdEscaped(c.want)+" |") {
			t.Errorf("%s: Markdown has no row ending in the action %q\n%s", c.name, c.want, md)
		}
	}
}

// mdEscaped is s as the Markdown report writes it in a table cell.
func mdEscaped(s string) string {
	return strings.NewReplacer("_", `\_`, "*", `\*`, "|", `\|`).Replace(s)
}

// examples/openlineage-versions: the audit of one version of the table
// ranks the version_unknown gaps of run 05, the weekly report, which read
// the table without a version. Importing run 05's event again with the
// dataset version facet of 101, as the action says, settles what the gap
// predicts.
func TestVersionFacetActionOnExample(t *testing.T) {
	src := filepath.Join("..", "..", "examples", "openlineage-versions")
	dir := t.TempDir()
	for _, f := range []string{"graph.json", "events.jsonl"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, f), b)
	}
	graph := filepath.Join(dir, "graph.json")
	const (
		v101   = "iceberg://lake.example.com/sales.orders@101"
		ev     = "dataset_right_revoked:" + v101
		run05  = "0193b2d0-6a1f-7c40-8e00-000000000005"
		report = "s3://reports/weekly/2026-w48.parquet"
	)
	want := "record which version of iceberg://lake.example.com/sales.orders run " + run05 +
		" read: the dataset version facet of " + v101 + " on that input in the run's event, imported again"

	var rep struct {
		Policies []struct {
			Gaps struct {
				Ranked []struct {
					Gap        string            `json:"gap"`
					At         map[string]string `json:"at"`
					Action     string            `json:"action"`
					IfConfirmd *int              `json:"settles_if_confirmed"`
					Findings   []string          `json:"findings"`
				} `json:"ranked"`
			} `json:"gaps"`
		} `json:"policies"`
	}
	if err := json.Unmarshal([]byte(runOK(t, 3, "audit", "-g", graph, "-e", ev, "-format", "json")), &rep); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range rep.Policies[0].Gaps.Ranked {
		if g.Gap != "version_unknown" || g.At["version"] != v101 {
			continue
		}
		found = true
		if g.Action != want {
			t.Errorf("action %q\nwant %q", g.Action, want)
		}
		if g.IfConfirmd == nil || *g.IfConfirmd != 1 || len(g.Findings) != 1 || g.Findings[0] != report {
			t.Errorf("predicted %v %v, want 1 [%s]", g.IfConfirmd, g.Findings, report)
		}
	}
	if !found {
		t.Fatalf("no version_unknown gap for %s: %+v", v101, rep.Policies[0].Gaps.Ranked)
	}
	if md := runOK(t, 3, "audit", "-g", graph, "-e", ev, "-format", "md"); !strings.Contains(md, "| "+mdEscaped(want)+" |") {
		t.Errorf("Markdown has no row ending in the action %q", want)
	}

	// The fill: run 05's event again, with the version facet on its input.
	b, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var fill string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, run05) && strings.Contains(line, `"COMPLETE"`) {
			fill = strings.Replace(line, `"name":"sales.orders"}`, `"name":"sales.orders","facets":{"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet","datasetVersion":"101"}}}`, 1)
		}
	}
	if fill == "" || !strings.Contains(fill, `"datasetVersion":"101"`) {
		t.Fatalf("could not add the facet to run 05's event:\n%s", fill)
	}
	before := statusOf(t, graph, ev, report)
	write(t, filepath.Join(dir, "fill.jsonl"), []byte(fill+"\n"))
	runOK(t, 0, "import", "openlineage", filepath.Join(dir, "fill.jsonl"), "-into", graph)
	after := statusOf(t, graph, ev, report)
	if before != "needs_review" || after != "affected" {
		t.Errorf("%s: %s before the fill, %s after; want needs_review, then affected", report, before, after)
	}
}

// statusOf is the status impact gives artifact a under the default policy.
func statusOf(t *testing.T, graph, ev, a string) string {
	t.Helper()
	var rep struct {
		Results []struct {
			Findings []struct {
				Artifact string `json:"artifact"`
				Status   string `json:"status"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(runOK(t, 3, "impact", "-g", graph, "-e", ev, "-format", "json")), &rep); err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Results[0].Findings {
		if f.Artifact == a {
			return f.Status
		}
	}
	return "not reached"
}
