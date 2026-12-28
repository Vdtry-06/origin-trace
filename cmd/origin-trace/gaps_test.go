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

// RFC 0002, acceptance criterion 4: the gap ranking on the repository's
// examples, through the CLI.

const gapsEvent = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"

type auditGaps struct {
	Policies []struct {
		NeedsReview int `json:"needs_review"`
		Gaps        *struct {
			NeedsReview int `json:"findings_needs_review"`
			Ranked      []struct {
				Gap         string            `json:"gap"`
				At          map[string]string `json:"at"`
				Action      string            `json:"action"`
				IfConfirmed *int              `json:"settles_if_confirmed"`
				IfRefuted   *int              `json:"settles_if_refuted"`
				EitherWay   *int              `json:"settles_either_way"`
				Findings    []string          `json:"findings"`
			} `json:"ranked"`
		} `json:"gaps"`
	} `json:"policies"`
}

func auditJSON(t *testing.T, graph string, extra ...string) auditGaps {
	t.Helper()
	var out, errb bytes.Buffer
	args := append([]string{"audit", "-g", graph, "-e", gapsEvent, "-format", "json"}, extra...)
	if code := run(args, &out, &errb); code != 3 {
		t.Fatalf("audit exit %d: %s", code, errb.String())
	}
	var r auditGaps
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGapsURIJoin(t *testing.T) {
	r := auditJSON(t, "../../examples/uri-join/graph.json")
	g := r.Policies[0].Gaps
	if g == nil || g.NeedsReview != 2 || len(g.Ranked) != 1 {
		t.Fatalf("gaps %+v", g)
	}
	x := g.Ranked[0]
	if x.Gap != "version_unknown" || x.At["artifact"] != "s3://example-raw/photos-2026-10" || x.At["version"] != "sha256:840bef319f51" ||
		x.At["run"] != "0193a1c0-5c2e-7d40-9f00-00000000aa02" || *x.IfConfirmed != 2 || *x.EitherWay != 2 || x.IfRefuted != nil {
		t.Errorf("gap %+v", x)
	}
	for _, want := range []string{"originTrace_digest", "stays a finding", "expected, not an error"} {
		if !strings.Contains(x.Action, want) {
			t.Errorf("action %q lacks %q", x.Action, want)
		}
	}
	// The fill is real: the export run's event with the digest facet,
	// imported into the uri-join graph, settles both models
	// (TestFillVersionIntoExistingGraph checks the verdicts).
}

// examples/openlineage with a policy that requires verified evidence: the
// export run is recorded by OpenLineage only, unsigned.
func TestGapsOpenLineageRequireVerified(t *testing.T) {
	b, err := os.ReadFile("../../examples/openlineage/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	g.Policies = append(g.Policies, lineage.Policy{ID: "verified-only", Source: "postgres://db.example.com:5432/app.public.photo_uploads",
		Trigger: lineage.TriggerUse, RequireVerified: true})
	path := filepath.Join(t.TempDir(), "graph.json")
	out, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	r := auditJSON(t, path)
	gp := r.Policies[0].Gaps
	if gp == nil || gp.NeedsReview != 3 || len(gp.Ranked) != 1 {
		t.Fatalf("gaps %+v", gp)
	}
	x := gp.Ranked[0]
	if x.Gap != "unverified" || x.At["run"] != "0193a1c0-5c2e-7d40-9f00-00000000aa02" || *x.IfConfirmed != 3 || *x.EitherWay != 3 ||
		x.IfRefuted != nil || len(x.Findings) != 3 {
		t.Errorf("gap %+v", x)
	}
}

// Without require_verified the example has no needs_review finding, and
// the report has no gaps section: its committed audit files stay the same.
func TestGapsOpenLineageNone(t *testing.T) {
	r := auditJSON(t, "../../examples/openlineage/graph.json")
	if r.Policies[0].Gaps != nil {
		t.Errorf("gaps %+v", r.Policies[0].Gaps)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"audit", "-g", "../../examples/uri-join/graph.json", "-e", gapsEvent, "-gaps-k", "-1"}, &out, &errb); code != 2 {
		t.Errorf("-gaps-k -1: exit %d", code)
	}
}

// -gaps-exact bounds the gaps whose fill is analysed on a copy of the
// graph: two runs whose version, once recorded, lowers an edge into it
// (the by-name record is copied onto a measured edge), limit 1, 0, and a
// negative value.
func TestAuditGapsExact(t *testing.T) {
	high := 0.9
	m := lineage.Evidence{Type: lineage.Influence, Method: "tracin", Score: &high, Verification: lineage.Unsigned}
	record := func(ref string, byName bool, o lineage.Outcome) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Execution, Ref: ref, Verification: lineage.Unsigned, ByName: byName, Outcome: o}
	}
	dig := func(c string) map[string]string { return map[string]string{"sha256": strings.Repeat(c, 64)} }
	g := lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S", Kind: lineage.KindDataset, Digests: dig("0")}},
		Policies:  []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}}
	edge := func(from, to string, evs ...lineage.Evidence) {
		g.Edges = append(g.Edges, lineage.Edge{From: from, To: to, Relation: "r", Evidence: evs})
	}
	for i, c := range []string{"1", "2"} {
		u, p, tab, v := "U"+c, "P"+c, "T"+c, "V"+c
		for k, id := range []string{u, p, v} {
			a := lineage.Artifact{ID: id, Kind: lineage.KindDataset, Digests: dig(string(rune('a' + 3*i + k)))}
			if id == v {
				a.Series = []lineage.Membership{{Series: tab, Basis: lineage.BasisDigest, Source: lineage.SourceOpenLineage}}
			}
			g.Artifacts = append(g.Artifacts, a)
		}
		g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: tab, Kind: lineage.KindDataset})
		edge("S", u, m)
		edge("S", p, record("read-"+c, false, ""))
		edge(u, tab, record("run-"+c, false, ""))
		edge(p, tab, record("run-"+c, true, ""))
		edge(u, v, record("old-"+c, false, lineage.OutcomeFailed), m)
		edge(p, v, m)
	}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "graph.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	count := func(limit string) (ranked, costly int, out string) {
		var o, e bytes.Buffer
		if code := run([]string{"audit", "-g", path, "-e", "dataset_right_revoked:S", "-format", "json", "-gaps-exact", limit}, &o, &e); code != 3 {
			t.Fatalf("-gaps-exact %s: exit %d: %s", limit, code, e.String())
		}
		var r struct {
			Policies []struct {
				Gaps struct {
					Ranked []struct {
						Gap string `json:"gap"`
					} `json:"ranked"`
					NotRanked []struct {
						Reason string `json:"reason"`
						Action string `json:"action"`
					} `json:"not_ranked"`
					ExactLimit int `json:"exact_limit"`
				} `json:"gaps"`
			} `json:"policies"`
		}
		if err := json.Unmarshal(o.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		gp := r.Policies[0].Gaps
		if fmt.Sprint(gp.ExactLimit) != limit {
			t.Errorf("exact_limit %d, flag %s", gp.ExactLimit, limit)
		}
		for _, x := range gp.Ranked {
			if x.Gap == "version_unknown" {
				ranked++
			}
		}
		for _, x := range gp.NotRanked {
			if strings.Contains(x.Reason, "raise -gaps-exact") && x.Action != "" {
				costly++
			}
		}
		return ranked, costly, o.String()
	}
	for limit, want := range map[string][2]int{"2": {2, 0}, "1": {1, 1}, "0": {0, 2}} {
		if r, c, _ := count(limit); r != want[0] || c != want[1] {
			t.Errorf("-gaps-exact %s: %d ranked, %d too costly; want %v", limit, r, c, want)
		}
	}
	var o, e bytes.Buffer
	if code := run([]string{"audit", "-g", path, "-e", "dataset_right_revoked:S", "-gaps-exact", "-1"}, &o, &e); code != 2 || !strings.Contains(e.String(), "-gaps-exact must be 0 or more") {
		t.Errorf("-gaps-exact -1: exit %d, %q", code, e.String())
	}
}
