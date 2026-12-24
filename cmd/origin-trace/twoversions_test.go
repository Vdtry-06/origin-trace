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

// The two_versions cap through the CLI: run 1 names two versions of
// s3://lake/x as its output, so each is needs_review at most, with a note
// naming the run and both versions, and a two_versions gap of each. A
// signed attestation of the run listing one version, with the input,
// settles that version, as the gap predicts; the other stays.
func TestRunTwoVersionsCap(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	other := e2eDataset{e2eDX.ns, e2eDX.name, e2eY}
	build := func(c *e2e) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}),
			e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{other}))
	}
	event := "dataset_right_revoked:sha256:" + e2eS[:12]
	c := newE2E(t)
	build(c)
	x, y := "sha256:"+e2eX[:12], "sha256:"+e2eY[:12]
	st := c.statuses(event, "builtin:default-use")
	if st[x] != "needs_review" || st[y] != "needs_review" {
		t.Fatalf("statuses %v", st)
	}
	text := runOK(t, 3, "impact", "-g", c.graph, "-e", event)
	note := "run " + e2eRun(1) + " names 2 versions of s3://lake/x as output (" + x + ", " + y + "): it wrote one, or its records are wrong, so needs_review at most"
	if !strings.Contains(text, note) {
		t.Errorf("no note %q:\n%s", note, text)
	}
	var gaps []e2eGap
	for _, g := range c.gaps(event, "builtin:default-use") {
		if g.Gap == "two_versions" {
			gaps = append(gaps, g)
		}
	}
	if len(gaps) != 2 || gaps[0].At["run"] != e2eRun(1) || gaps[0].At["artifact"] != "s3://lake/x" {
		t.Fatalf("two_versions gaps %+v", gaps)
	}
	for _, g := range gaps {
		v := g.At["version"]
		want := "run " + e2eRun(1) + " names more than one version of s3://lake/x as its output; if it wrote " + v +
			", sign an attestation of the run that lists it as its output, with its inputs by digest (sha256:" + e2eS[:12] + "), with a key in the trust root and import it with -trust"
		if g.Action != want {
			t.Errorf("action %q\nwant %q", g.Action, want)
		}
		if g.IfConfirmed == nil || *g.IfConfirmed != 1 || len(g.Findings) != 1 || g.Findings[0] != v {
			t.Errorf("gap of %s settles %v %v", v, g.IfConfirmed, g.Findings)
		}
		k := e2eCase{build: func(c *e2e) (string, string) { build(c); return event, "builtin:default-use" }}
		d := e2eX
		if v == y {
			d = e2eY
		}
		got := k.settles(t, func(c *e2e) {
			c.intoto(c.attestation(filepath.Join(c.dir, "fill.intoto.jsonl"), e2eSubject("x", d), []string{e2eDep("", e2eS)}, false))
		})
		if len(got) != 1 || got[0] != v {
			t.Errorf("the attestation of %s settled %v", v, got)
		}
	}
	// A completed event of another run of the same job, naming one version
	// only, lands on the same edge as run 1's records: a counted record of
	// another completed run lifts the cap there, so x settles (run 1's
	// records stay on the edge, and do not keep it capped). y, which the
	// event does not name, stays capped.
	k := e2eCase{build: func(c *e2e) (string, string) { build(c); return event, "builtin:default-use" }}
	got := k.settles(t, func(c *e2e) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(2), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
	})
	if len(got) != 1 || got[0] != x {
		t.Errorf("a completed run naming one version settled %v, want [%s]", got, x)
	}
}
