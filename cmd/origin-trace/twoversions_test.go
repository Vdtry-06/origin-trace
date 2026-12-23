package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// #126 through the CLI: one run's output with two originTrace_digest
// facets. import exits 0 with a warning, in one file and in two; both
// versions keep their edge; coverage counts the run; audit lists it in
// coverage and says so in its limitations.
func TestRunTwoVersionsCommands(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	a := e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX})
	other := e2eDataset{e2eDX.ns, e2eDX.name, e2eY}
	b := e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{other})
	graphs := map[string]string{}
	for name, files := range map[string][]string{"one file": {a + "\n" + b + "\n"}, "two files": {a + "\n", b + "\n"}} {
		c := newE2E(t)
		var warned bool
		for i, f := range files {
			var out, errb bytes.Buffer
			if code := run([]string{"import", "openlineage", c.file(fmt.Sprintf("events%d.jsonl", i), f), "-into", c.graph}, &out, &errb); code != 0 {
				t.Fatalf("%s: import exit %d: %s", name, code, errb.String())
			}
			warned = warned || strings.Contains(errb.String(), "run names 2 versions of s3://lake/x as output")
		}
		if !warned {
			t.Errorf("%s: no warning", name)
		}
		b, err := os.ReadFile(c.graph)
		if err != nil {
			t.Fatal(err)
		}
		graphs[name] = string(b)

		var cov struct {
			Metrics []struct {
				Name  string   `json:"name"`
				N     int      `json:"n"`
				Items []string `json:"items"`
			} `json:"metrics"`
			Runs []struct {
				Run, Dataset, Side string
				Versions           []string
			} `json:"runs_with_two_versions"`
		}
		if err := json.Unmarshal([]byte(runOK(t, 0, "coverage", "-g", c.graph, "-format", "json")), &cov); err != nil {
			t.Fatal(err)
		}
		last := cov.Metrics[len(cov.Metrics)-1]
		if last.Name != "runs_with_two_versions" || last.N != 1 || last.Items[0] != e2eRun(1) || len(cov.Runs) != 1 ||
			strings.Join(cov.Runs[0].Versions, " ") != "sha256:"+e2eX[:12]+" sha256:"+e2eY[:12] {
			t.Errorf("%s: coverage %+v", name, cov)
		}
		md := runOK(t, 3, "audit", "-g", c.graph, "-e", "dataset_right_revoked:sha256:"+e2eS[:12], "-format", "md")
		if !strings.Contains(md, "runs\\_with\\_two\\_versions") || !strings.Contains(md, "The graph holds 1 run(s) whose records name two or more versions of one dataset") {
			t.Errorf("%s: audit lacks the metric or the limitation:\n%s", name, md)
		}
	}
	if graphs["one file"] != graphs["two files"] {
		t.Errorf("graphs differ:\n%s\n%s", graphs["one file"], graphs["two files"])
	}
}

// One run that names two versions of two datasets is one run: the audit's
// limitation counts runs, not (run, side, dataset) entries, and coverage
// text gives each dataset with its versions.
func TestRunTwoVersionsCountsRuns(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	y2 := e2eDataset{e2eDY.ns, e2eDY.name, strings.Repeat("4", 64)}
	x3 := e2eDataset{e2eDX.ns, e2eDX.name, strings.Repeat("5", 64)}
	c := newE2E(t)
	c.events(
		e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX, e2eDY}),
		e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{x3, y2}),
	)
	text := runOK(t, 0, "coverage", "-g", c.graph)
	for _, want := range []string{
		"runs_with_two_versions               1/1",
		"run " + e2eRun(1) + " names 2 versions of s3://lake/x as output: sha256:222222222222, sha256:555555555555",
		"run " + e2eRun(1) + " names 2 versions of s3://lake/y as output: sha256:333333333333, sha256:444444444444",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("coverage text lacks %q:\n%s", want, text)
		}
	}
	md := runOK(t, 3, "audit", "-g", c.graph, "-e", "dataset_right_revoked:sha256:"+e2eS[:12], "-format", "md")
	if !strings.Contains(md, "The graph holds 1 run(s) whose records name") {
		t.Errorf("audit does not count one run:\n%s", md)
	}
}

// A graph written before v0.27.0: content a is a version of t and of u,
// and r1's record does not say which it named a as. The conflict on u
// counts (no conflict is missed), coverage marks it, and the audit's
// limitation says that this run may be none.
func TestRunTwoVersionsNotRecordedAudit(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	ol := []lineage.Evidence{{Type: lineage.Execution, Ref: "r1", Verification: lineage.Unsigned}}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "s3://lake/src", Kind: lineage.KindDataset},
		{ID: "sha256:aaaaaaaaaaaa", Kind: lineage.KindDataset, Digests: map[string]string{"sha256": strings.Repeat("a", 64)},
			Series: []lineage.Membership{{Series: "s3://lake/t", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}, {Series: "s3://lake/u", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}},
		{ID: "sha256:bbbbbbbbbbbb", Kind: lineage.KindDataset, Digests: map[string]string{"sha256": strings.Repeat("b", 64)},
			Series: []lineage.Membership{{Series: "s3://lake/u", Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}},
	}, Edges: []lineage.Edge{
		{From: "s3://lake/src", To: "sha256:aaaaaaaaaaaa", Relation: "airflow://x/load", Evidence: ol},
		{From: "s3://lake/src", To: "sha256:bbbbbbbbbbbb", Relation: "airflow://x/load", Evidence: ol},
	}}
	b, err := lineage.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "graph.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if text := runOK(t, 0, "coverage", "-g", path); !strings.Contains(text, "run r1 names 2 versions of s3://lake/u as output: sha256:aaaaaaaaaaaa (dataset not recorded), sha256:bbbbbbbbbbbb") {
		t.Errorf("coverage:\n%s", text)
	}
	md := runOK(t, 3, "audit", "-g", path, "-e", "dataset_right_revoked:s3://lake/src", "-format", "md")
	if !strings.Contains(md, "The graph holds 1 run(s) whose records name") || !strings.Contains(md, "1 of them name a version that is a version of more than one dataset, with no record of which the run named it as (dataset not recorded") {
		t.Errorf("audit:\n%s", md)
	}
	// With the dataset recorded, the clause is not there.
	c := newE2E(t)
	c.events(
		e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}),
		e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{{e2eDX.ns, e2eDX.name, e2eY}}),
	)
	if md := runOK(t, 3, "audit", "-g", c.graph, "-e", "dataset_right_revoked:sha256:"+e2eS[:12], "-format", "md"); strings.Contains(md, "of them name a version") {
		t.Errorf("audit adds the clause without a version not recorded:\n%s", md)
	}
}
