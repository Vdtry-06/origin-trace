package main

import (
	"bytes"
	"encoding/json"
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
