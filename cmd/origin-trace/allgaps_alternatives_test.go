package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// testdata/all-gaps-alternatives is seed 97 of a review's harness: an
// OpenLineage pipeline where run 01 wrote one of two versions of table t1,
// so the version_unknown gaps of t1 are alternatives. With k=3, every gap
// fits, and all_gaps kept the first alternative found (t1 at 1c8c…): it
// settled 2, while the other (t1 at 708c…), with run 06 completed and o2,
// settles 3. suggestion.jsonl holds the events that fill the three gaps as
// their actions say; importing them must settle what the suggestion claims.
func TestAllGapsTakesTheBetterAlternative(t *testing.T) {
	src, err := filepath.Abs(filepath.Join("testdata", "all-gaps-alternatives"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, f := range []string{"graph.json", "trust.json", "suggestion.jsonl", "b-a1.intoto.jsonl"} {
		b, err := os.ReadFile(filepath.Join(src, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const ev = "dataset_right_revoked:sha256:137907098219"

	code, out, errs := runIn(t, dir, "audit", "-g", "graph.json", "-e", ev, "-policy", "p", "-trust", "trust.json", "-gaps-k", "3", "-format", "json")
	if code != 3 {
		t.Fatalf("audit: exit %d\n%s", code, errs)
	}
	var rep struct {
		Policies []struct {
			Gaps struct {
				Ranked []struct {
					Gap string `json:"gap"`
					At  struct {
						Run      string `json:"run"`
						Artifact string `json:"artifact"`
						Version  string `json:"version"`
					} `json:"at"`
				} `json:"ranked"`
				Suggestion *struct {
					Gaps    []int  `json:"gaps"`
					Settles int    `json:"settles"`
					Method  string `json:"method"`
				} `json:"suggestion"`
			} `json:"gaps"`
		} `json:"policies"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	g := rep.Policies[0].Gaps
	s := g.Suggestion
	if s == nil || s.Method != "all_gaps" || s.Settles != 3 || len(s.Gaps) != 3 {
		t.Fatalf("suggestion %+v, want all_gaps of 3 gaps settling 3", s)
	}
	var took []string
	for _, i := range s.Gaps {
		r := g.Ranked[i]
		took = append(took, r.Gap+" "+r.At.Run[len(r.At.Run)-2:]+" "+r.At.Artifact+" "+r.At.Version)
	}
	slices.Sort(took)
	want := []string{
		"incomplete_run 06  ",
		"version_unknown 01 postgres://db.example.com:5432/app.public.t1 sha256:708ce64b3b77",
		"version_unknown 03 s3://lake/o2.parquet sha256:b2f330030d1f",
	}
	if !slices.Equal(took, want) {
		t.Fatalf("suggestion fills\n%q\nwant\n%q", took, want)
	}

	before := needsReview(t, dir, "graph.json", ev)
	if code, _, errs := runIn(t, dir, "import", "openlineage", "suggestion.jsonl", "-into", "graph.json"); code != 0 {
		t.Fatalf("import: exit %d\n%s", code, errs)
	}
	after := needsReview(t, dir, "graph.json", ev)
	settled := 0
	for a := range before {
		if !after[a] {
			settled++
		}
	}
	if settled != s.Settles {
		t.Errorf("import of the suggestion settles %d, the suggestion claims %d", settled, s.Settles)
	}
}

// needsReview returns the artifacts impact finds needs_review under policy p.
func needsReview(t *testing.T, dir, graph, ev string) map[string]bool {
	t.Helper()
	_, out, errs := runIn(t, dir, "impact", "-g", graph, "-e", ev, "-policy", "p", "-trust", "trust.json", "-format", "json")
	var rep struct {
		Results []struct {
			Findings []struct {
				Artifact string `json:"artifact"`
				Status   string `json:"status"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("impact: %v\n%s", err, errs)
	}
	nr := map[string]bool{}
	for _, f := range rep.Results[0].Findings {
		if f.Status == "needs_review" {
			nr[f.Artifact] = true
		}
	}
	return nr
}
