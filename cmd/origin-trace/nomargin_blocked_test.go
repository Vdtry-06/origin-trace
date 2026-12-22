package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Where a blocked measurement (#123) meets a clear with no margin (#120).
// Under require_verified and no clear_margin:
//
//   - D → M: a valid 0.2 with no stderr, and a revoked_key 0.9: blocked, so
//     needs_review and not marked, although the valid measurement has no
//     margin;
//   - D → A: the same with an out_of_scope 0.9;
//   - X has two paths: D → A → X through the blocked edge, and D → X, which
//     clears with no margin: needs_review, the blocked path decides, and X
//     is not marked;
//   - Y has only a path that clears with no margin: cleared and marked.
//
// The statuses, the reasons and the mark agree in impact's text and JSON
// and in the audit report's Markdown, HTML and JSON, and exit is 3.
func TestNoMarginMeetsBlocker(t *testing.T) {
	lo, hi := 0.2, 0.9
	valid := func(s *float64) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Method: "m", Score: s, Verification: lineage.SignatureValid, Signer: "k1"}
	}
	blocked := func(v lineage.Verification) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Method: "m", Score: &hi, Verification: v, Signer: "k2"}
	}
	g := lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "D", Kind: lineage.KindDataset}, {ID: "M", Kind: lineage.KindModel},
			{ID: "A", Kind: lineage.KindModel}, {ID: "X", Kind: lineage.KindModel}, {ID: "Y", Kind: lineage.KindModel}},
		Edges: []lineage.Edge{
			{From: "D", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{valid(&lo), blocked(lineage.RevokedKey)}},
			{From: "D", To: "A", Relation: "trained_on", Evidence: []lineage.Evidence{valid(&lo), blocked(lineage.OutOfScope)}},
			{From: "A", To: "X", Relation: "trained_on", Evidence: []lineage.Evidence{valid(&hi)}},
			{From: "D", To: "X", Relation: "trained_on", Evidence: []lineage.Evidence{valid(&lo)}},
			{From: "D", To: "Y", Relation: "trained_on", Evidence: []lineage.Evidence{valid(&lo)}}},
		Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true}}}
	path := filepath.Join(t.TempDir(), "graph.json")
	b, _ := json.Marshal(&g)
	write(t, path, b)

	const (
		revoked = "influence 0.2 < threshold 0.5, but a measurement of 0.9 signed by k2, revoked keeps it from clearing"
		scope   = "influence 0.2 < threshold 0.5, but a measurement of 0.9 out of its signer's scope"
		clear   = "influence 0.2 < threshold 0.5"
	)
	want := map[string]struct {
		status, reason string
		mark           bool
	}{
		"M": {"needs_review", revoked, false},
		"A": {"needs_review", scope, false},
		"X": {"needs_review", scope, false},
		"Y": {"cleared", clear, true},
	}
	ev := "dataset_right_revoked:D"

	// impact text: one line per finding, the mark only under Y.
	text := runOK(t, 3, "impact", "-g", path, "-e", ev)
	blocks := map[string]string{} // finding line and the lines under it, by artifact
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && len(f) > 1 {
			cur = f[0] + " " + f[1]
		}
		if cur != "" {
			blocks[cur] += line + "\n"
		}
	}
	for id, w := range want {
		block := blocks[strings.ToUpper(w.status)+" "+id]
		if block == "" || !strings.Contains(block, w.reason) {
			t.Errorf("impact text, %s: want %s, %q:\n%s", id, w.status, w.reason, text)
			continue
		}
		if got := strings.Contains(block, "note: cleared with no margin"); got != w.mark {
			t.Errorf("impact text, %s: mark %t, want %t:\n%s", id, got, w.mark, block)
		}
	}
	if !strings.Contains(text, "1 cleared result rests on influence measurements with no margin") {
		t.Errorf("impact text: want the note for one result:\n%s", text)
	}

	// impact JSON.
	var ij struct {
		Results []struct {
			Findings []struct {
				Artifact, Status string
				Path             []struct{ Note string }
				NoClearMargin    bool `json:"no_clear_margin"`
			}
		}
	}
	if err := json.Unmarshal([]byte(runOK(t, 3, "impact", "-g", path, "-e", ev, "-format", "json")), &ij); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range ij.Results[0].Findings {
		w, ok := want[f.Artifact]
		if !ok {
			continue
		}
		seen++
		notes := ""
		for _, s := range f.Path {
			notes += s.Note + "\n"
		}
		if f.Status != w.status || !strings.Contains(notes, w.reason) || f.NoClearMargin != w.mark {
			t.Errorf("impact json, %s: %s, mark %t, path notes %q", f.Artifact, f.Status, f.NoClearMargin, notes)
		}
	}
	if seen != len(want) {
		t.Errorf("impact json: %d of %d findings", seen, len(want))
	}

	// audit JSON.
	var aj struct {
		Policies []struct {
			Findings []struct {
				Artifact, Status, Reason string
				NoClearMargin            bool `json:"no_clear_margin"`
			}
		}
	}
	if err := json.Unmarshal([]byte(runOK(t, 3, "audit", "-g", path, "-e", ev, "-format", "json")), &aj); err != nil {
		t.Fatal(err)
	}
	seen = 0
	for _, f := range aj.Policies[0].Findings {
		w, ok := want[f.Artifact]
		if !ok {
			continue
		}
		seen++
		if f.Status != w.status || !strings.HasPrefix(f.Reason, w.reason) || f.NoClearMargin != w.mark {
			t.Errorf("audit json, %s: %s, mark %t, reason %q", f.Artifact, f.Status, f.NoClearMargin, f.Reason)
		}
	}
	if seen != len(want) {
		t.Errorf("audit json: %d of %d findings", seen, len(want))
	}

	// audit Markdown and HTML: the mark once (Y), each reason present.
	for _, c := range []struct{ format, mark, scope string }{
		{"md", "**Cleared with no margin:**", "out of its signer's scope"},
		{"html", "Cleared with no margin:", "out of its signer&#39;s scope"},
	} {
		out := runOK(t, 3, "audit", "-g", path, "-e", ev, "-format", c.format)
		if n := strings.Count(out, c.mark); n != 1 {
			t.Errorf("audit %s: mark %d times, want 1 (Y only)", c.format, n)
		}
		if n := strings.Count(out, "keeps it from clearing"); n < 3 {
			t.Errorf("audit %s: blocked reason %d times, want at least 3 (M, A, X)", c.format, n)
		}
		if !strings.Contains(out, "signed by k2, revoked") || !strings.Contains(out, c.scope) {
			t.Errorf("audit %s: reasons missing", c.format)
		}
	}
}
