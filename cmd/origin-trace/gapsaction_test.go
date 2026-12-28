package main

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestGapsSignReportToNewFile: the action of an unverified measurement asks
// for the signed report in a new file. Followed, it settles what the audit
// counted, also with -reverify. Signing in place does not: the measurement
// recorded from the old content then fails its check.
func TestGapsSignReportToNewFile(t *testing.T) {
	for _, inPlace := range []bool{false, true} {
		c := newE2E(t)
		c.intoto(c.attestation(filepath.Join(c.dir, "a.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false))
		x, y := "sha256:"+e2eX, "sha256:"+e2eY
		m := filepath.Join(c.dir, "m.json")
		c.influence(m, x, y, "built_from", 0.1, nil, "m")
		c.policy(lineage.Policy{ID: "p", Source: x, Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true})
		event := "dataset_right_revoked:" + x
		reverify := []string{"-trust", c.root, "-reverify"}
		gaps := c.gaps(event, "p", reverify...)
		i := slices.IndexFunc(gaps, func(g e2eGap) bool { return g.Gap == "unverified" })
		if i < 0 || gaps[i].IfConfirmed == nil || *gaps[i].IfConfirmed != 1 ||
			!strings.Contains(gaps[i].Action, "write the signed report to a new file") {
			t.Fatalf("gaps: %+v", gaps)
		}
		to, want := filepath.Join(c.dir, "signed.json"), "cleared"
		if inPlace {
			to, want = m, "needs_review"
		}
		runOK(t, 0, "import", "influence", c.signedInfluence(to, x, y, "built_from", 0.1, nil, "m2"), "-into", c.graph, "-trust", c.root)
		if got := c.statuses(event, "p", reverify...)[y[:len("sha256:")+12]]; got != want {
			t.Errorf("in place %v: %s, want %s", inPlace, got, want)
		}
	}
}

// TestGapsFailedRecheck: when a record was valid at its import and the last
// check could not confirm it, the action says that importing the same
// record again changes nothing, and what does.
func TestGapsFailedRecheck(t *testing.T) {
	const clause = "importing that same record again does not change this"
	for _, tc := range []struct {
		status lineage.Verification
		gap    string
	}{{lineage.Unverified, "unverified"}, {lineage.InvalidSignature, "not_accepted"}} {
		c := newE2E(t)
		file := c.attestation(filepath.Join(c.dir, "a.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false)
		c.intoto(file)
		x, y := "sha256:"+e2eX, "sha256:"+e2eY
		c.policy(lineage.Policy{ID: "p", Source: x, Trigger: lineage.TriggerUse, RequireVerified: true})
		event := "dataset_right_revoked:" + x
		if got := c.statuses(event, "p")[y[:len("sha256:")+12]]; got != "affected" {
			t.Fatalf("before the check: %s", got)
		}
		// What origin-trace-keyless verify -write stores when the file is
		// missing or was changed.
		g, err := lineage.Load(c.graph)
		if err != nil {
			t.Fatal(err)
		}
		for i := range g.Edges {
			for j := range g.Edges[i].Evidence {
				g.Edges[i].Evidence[j].Recheck = &lineage.Recheck{Verification: tc.status, Signers: []string{"ci"}}
			}
		}
		b, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		write(t, c.graph, b)
		gaps := c.gaps(event, "p")
		if len(gaps) != 1 || gaps[0].Gap != tc.gap || !strings.Contains(gaps[0].Action, clause) {
			t.Fatalf("%s: gaps %+v", tc.status, gaps)
		}
		c.intoto(file)
		if after, err := lineage.Load(c.graph); err != nil || !reflect.DeepEqual(after.Edges, g.Edges) {
			t.Errorf("%s: importing the same record again changed the graph", tc.status)
		}
		if got := c.statuses(event, "p")[y[:len("sha256:")+12]]; got != "needs_review" {
			t.Errorf("%s: after importing again: %s", tc.status, got)
		}
		// The file is in place, so checking it settles the finding.
		if got := c.statuses(event, "p", "-trust", c.root, "-reverify")[y[:len("sha256:")+12]]; got != "affected" {
			t.Errorf("%s: with -reverify: %s", tc.status, got)
		}
	}
}
