package audit

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
)

func TestEvidenceLineChecks(t *testing.T) {
	for _, c := range []struct {
		row  EvidenceRow
		want []string
	}{
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckNoTimestamp}},
			[]string{"invalid_signature", "keyless signature without a verified timestamp"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckInvalid}},
			[]string{"signature check failed"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.IdentityMismatch, Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckUntrusted}},
			[]string{"identity_mismatch", "signature valid, identity untrusted"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.ValidAtSigningRevokedNow, SignedAt: "2026-12-02T03:16:30Z",
			Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}},
			[]string{"valid_at_signing_revoked_now", "identity revoked", "signed at 2026-12-02T03:16:30Z (verified timestamp)"}},
	} {
		got := evidenceLine(c.row)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%q lacks %q", got, w)
			}
		}
	}
	if got := evidenceLine(EvidenceRow{Type: lineage.Execution, Recorded: lineage.SignatureValid}); strings.Contains(got, "signed at") || strings.Contains(got, "(signature") {
		t.Errorf("no checks, yet %q", got)
	}
}

func TestKeylessLimitation(t *testing.T) {
	r := &Report{Verify: &Verify{Counts: []reverify.Count{{Result: reverify.NeedsKeyless, N: 2}}}, Settings: Settings{Reverify: true}}
	got := strings.Join(limitations(r), "\n")
	if !strings.Contains(got, "only origin-trace-keyless can verify (needs_keyless)") || !strings.Contains(got, "counted them as unverified") {
		t.Fatalf("limitations:\n%s", got)
	}
	r.Verify.Counts = []reverify.Count{{Result: reverify.OK, N: 2}}
	if got := strings.Join(limitations(r), "\n"); strings.Contains(got, "needs_keyless") {
		t.Fatalf("no keyless evidence, yet:\n%s", got)
	}
}

// TestKeylessInSummary: evidence verify left to origin-trace-keyless is
// counted in the summary, in total and on the event's paths, and said in
// the conclusion; without it, or without verify, nothing is said.
func TestKeylessInSummary(t *testing.T) {
	g, err := lineage.Load(filepath.Join("testdata", "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	var on, off = -1, -1
	for i, e := range g.Edges {
		switch {
		case e.From == "D" && e.To == "M1":
			on = i
		case e.From == "M0" && e.To == "M1": // M0 is not reached from D
			off = i
		}
	}
	if on < 0 || off < 0 {
		t.Fatal("fixture edges not found")
	}
	keyless := func(i int) reverify.Finding {
		return reverify.Finding{Edge: g.Edges[i].Key(), EdgeIndex: i, Type: g.Edges[i].Evidence[0].Type, Result: reverify.NeedsKeyless}
	}
	vr := &reverify.Report{Evidence: 5, Counts: []reverify.Count{{Result: reverify.NeedsKeyless, N: 3}, {Result: reverify.OK, N: 2}},
		Findings: []reverify.Finding{keyless(on), keyless(off), keyless(off)}}
	r := fixture(t, vr)
	if r.Summary.NeedsKeyless != 3 || r.Summary.NeedsKeylessOnPaths != 1 {
		t.Errorf("summary %+v", r.Summary)
	}
	conclusion := func(r *Report) string {
		for _, s := range r.Summary.Text {
			if strings.HasPrefix(s, "Verify ") {
				return s
			}
		}
		return ""
	}
	// What verify did not check follows its conclusion, in one sentence.
	if got, want := conclusion(r), "Verify re-read the source records of 2 evidence and found no discrepancy; 3 more (1 on the paths of this event) come from keyless Sigstore records it did not check (run origin-trace-keyless verify)."; got != want {
		t.Errorf("conclusion\n%s\nwant\n%s", got, want)
	}
	if md := render(t, r, "md"); strings.Index(md, "3 more (1 on the paths") > strings.Index(md, "## Findings") {
		t.Errorf("not in the conclusion:\n%s", md)
	}
	// With -reverify, and with a discrepancy.
	disc := oneDiscrepancy(t)
	disc.Evidence = 2
	disc.Findings = append(disc.Findings, keyless(off))
	r = fixture(t, disc)
	r.Settings.Reverify = true
	r.Summary.Text = summaryText(r)
	if got, want := conclusion(r), "Verify found 1 discrepancy in 1 evidence: the graph claims more than its records support; 1 more (0 on the paths of this event) comes from keyless Sigstore records it did not check (run origin-trace-keyless verify), and this analysis counted them as unverified."; got != want {
		t.Errorf("conclusion\n%s\nwant\n%s", got, want)
	}
	// Every evidence keyless: no "0 evidence ... more".
	r = fixture(t, &reverify.Report{Evidence: 2, Counts: []reverify.Count{{Result: reverify.NeedsKeyless, N: 2}}, Findings: []reverify.Finding{keyless(on), keyless(on)}})
	if got, want := conclusion(r), "Verify checked no evidence itself: all 2 (2 on the paths of this event) come from keyless Sigstore records it did not check (run origin-trace-keyless verify)."; got != want {
		t.Errorf("conclusion\n%s\nwant\n%s", got, want)
	}
	// Without keyless evidence, the sentence is as before.
	r = fixture(t, &reverify.Report{Evidence: 1, Counts: []reverify.Count{{Result: reverify.OK, N: 1}}})
	if got, want := conclusion(r), "Verify re-read the source records of 1 evidence and found no discrepancy."; got != want {
		t.Errorf("conclusion %q, want %q", got, want)
	}
	if got, want := conclusion(fixture(t, oneDiscrepancy(t))), "Verify found 1 discrepancy in 1 evidence: the graph claims more than its records support."; got != want {
		t.Errorf("conclusion %q, want %q", got, want)
	}
	for _, r := range []*Report{fixture(t, nil), fixture(t, &reverify.Report{Evidence: 1, Counts: []reverify.Count{{Result: reverify.OK, N: 1}}})} {
		if r.Summary.NeedsKeyless != 0 || strings.Contains(strings.Join(r.Summary.Text, "\n"), "keyless") {
			t.Errorf("summary %+v", r.Summary)
		}
	}
}
