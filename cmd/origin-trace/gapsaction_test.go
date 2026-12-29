package main

import (
	"encoding/json"
	"os"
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

// failedClause is what an action says about a record between the same
// artifacts that the last check did not confirm.
const failedClause = "importing the same record again from the same file with the same result changes nothing"

// recheck stores check on the evidence whose ref is ref, as
// origin-trace-keyless verify -write does.
func (c *e2e) recheck(ref string, check lineage.Recheck) *lineage.Graph {
	c.t.Helper()
	g, err := lineage.Load(c.graph)
	if err != nil {
		c.t.Fatal(err)
	}
	n := 0
	for i := range g.Edges {
		for j := range g.Edges[i].Evidence {
			if g.Edges[i].Evidence[j].Ref == ref {
				g.Edges[i].Evidence[j].Recheck = &check
				n++
			}
		}
	}
	if n == 0 {
		c.t.Fatalf("no evidence with ref %s", ref)
	}
	b, err := json.Marshal(g)
	if err != nil {
		c.t.Fatal(err)
	}
	write(c.t, c.graph, b)
	return g
}

// attestationRef returns the ref of the graph's attestation evidence.
func (c *e2e) attestationRef() string {
	c.t.Helper()
	g, err := lineage.Load(c.graph)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			if ev.Type == lineage.Integrity {
				return ev.Ref
			}
		}
	}
	c.t.Fatal("no attestation in the graph")
	return ""
}

// TestGapsFailedRecheck: when a record was valid at its import and the last
// check did not confirm it, whatever that check found, the action says that
// importing the same record again changes nothing.
func TestGapsFailedRecheck(t *testing.T) {
	for _, tc := range []struct {
		check lineage.Recheck
		gap   string
	}{
		{lineage.Recheck{Verification: lineage.Unverified, Signers: []string{"ci"}}, "unverified"},
		{lineage.Recheck{Verification: lineage.InvalidSignature}, "not_accepted"},
		{lineage.Recheck{Verification: lineage.RevokedKey, Signer: "ci", Signers: []string{"ci"}}, "unverified"},
		{lineage.Recheck{Verification: lineage.OutOfScope, Signer: "ci", Signers: []string{"ci"}}, "unverified"},
		{lineage.Recheck{Verification: lineage.UnknownKey}, "unverified"},
	} {
		t.Run(string(tc.check.Verification), func(t *testing.T) {
			c := newE2E(t)
			file := c.attestation(filepath.Join(c.dir, "a.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false)
			c.intoto(file)
			x, y := "sha256:"+e2eX, "sha256:"+e2eY
			c.policy(lineage.Policy{ID: "p", Source: x, Trigger: lineage.TriggerUse, RequireVerified: true})
			c.policy(lineage.Policy{ID: "inf", Source: x, Trigger: lineage.TriggerUse, AcceptEvidence: []lineage.EvidenceType{lineage.Influence}})
			event := "dataset_right_revoked:" + x
			status := func(extra ...string) string { return c.statuses(event, "p", extra...)[y[:len("sha256:")+12]] }
			if got := status(); got != "affected" {
				t.Fatalf("before the check: %s", got)
			}
			g := c.recheck(c.attestationRef(), tc.check)
			gaps := c.gaps(event, "p")
			if len(gaps) != 1 || gaps[0].Gap != tc.gap || !strings.Contains(gaps[0].Action, failedClause) {
				t.Fatalf("gaps %+v", gaps)
			}
			// The policy does not accept an attestation, so checking one
			// again helps nothing and the action does not offer it.
			for _, g := range c.gaps(event, "inf") {
				if strings.Contains(g.Action, failedClause) {
					t.Errorf("offers a record the policy does not accept: %s", g.Action)
				}
			}
			c.intoto(file)
			if after, err := lineage.Load(c.graph); err != nil || !reflect.DeepEqual(after.Edges, g.Edges) {
				t.Error("importing the same record again changed the graph")
			}
			if got := status(); got != "needs_review" {
				t.Errorf("after importing again: %s", got)
			}
			// The file is in place and its key trusted: a check confirms it.
			if got := status("-trust", c.root, "-reverify"); got != "affected" {
				t.Errorf("with -reverify: %s", got)
			}
		})
	}
}

// TestGapsFailedRecheckHelps: the action says that checking the record again
// helps only when the policy counts what the check finds. With its key's
// scope narrowed or the key revoked since, the check does not confirm the
// record: a policy without require_verified counts it again, one with it does
// not. With its key taken out of the trust root, neither counts a record that
// was valid at its import, and the first counts one imported without -trust.
func TestGapsFailedRecheckHelps(t *testing.T) {
	t.Run("imported valid", func(t *testing.T) { testFailedRecheckHelps(t, true, "needs_review") })
	t.Run("imported unverified", func(t *testing.T) { testFailedRecheckHelps(t, false, "affected") })
}

// testFailedRecheckHelps imports an attestation, with the trust root or
// without. anyRemoved is the status under a policy without require_verified
// when the key is no longer in the trust root.
func testFailedRecheckHelps(t *testing.T, trusted bool, anyRemoved string) {
	c := newE2E(t)
	file := c.attestation(filepath.Join(c.dir, "a.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false)
	if trusted {
		c.intoto(file)
	} else {
		runOK(t, 0, "import", "intoto", file, "-into", c.graph, "-subject-kind", "dataset", "-dependency-kind", "dataset")
	}
	x, y := "sha256:"+e2eX, "sha256:"+e2eY[:12]
	c.policy(lineage.Policy{ID: "any", Source: x, Trigger: lineage.TriggerUse})
	c.policy(lineage.Policy{ID: "verified", Source: x, Trigger: lineage.TriggerUse, RequireVerified: true})
	c.recheck(c.attestationRef(), lineage.Recheck{Verification: lineage.InvalidSignature})

	b, err := os.ReadFile(c.root)
	if err != nil {
		t.Fatal(err)
	}
	// changed writes the trust root with its first key, the one that signed,
	// changed by edit.
	changed := func(name string, edit func(keys []map[string]any) []map[string]any) string {
		var root struct {
			Version json.RawMessage  `json:"version"`
			Keys    []map[string]any `json:"keys"`
		}
		if err := json.Unmarshal(b, &root); err != nil {
			t.Fatal(err)
		}
		root.Keys = edit(root.Keys)
		out, err := json.Marshal(root)
		if err != nil {
			t.Fatal(err)
		}
		return c.file(name, string(out))
	}
	narrowed := changed("narrowed.json", func(keys []map[string]any) []map[string]any {
		keys[0]["scope"] = map[string]any{"builders": []string{"https://other.example.com"}}
		return keys
	})
	revoked := changed("revoked.json", func(keys []map[string]any) []map[string]any {
		keys[0]["status"], keys[0]["revoked_at"] = "revoked", "2026-11-01T00:00:00Z"
		return keys
	})
	removed := changed("removed.json", func(keys []map[string]any) []map[string]any { return keys[1:] })

	event := "dataset_right_revoked:" + x
	for _, tc := range []struct{ policy, root, want string }{
		{"any", narrowed, "affected"},
		{"verified", narrowed, "needs_review"},
		{"any", revoked, "affected"},
		{"verified", revoked, "needs_review"},
		{"any", removed, anyRemoved},
		{"verified", removed, "needs_review"},
	} {
		gaps := c.gaps(event, tc.policy)
		// The action names a record only when the policy could count it as
		// its import found it.
		named := trusted || tc.policy == "any"
		if len(gaps) != 1 || strings.Contains(gaps[0].Action, "helps only when the policy counts what that check") != named {
			t.Errorf("%s: gaps %+v", tc.policy, gaps)
		}
		if got := c.statuses(event, tc.policy)[y]; got != "needs_review" {
			t.Errorf("%s: %s before checking again", tc.policy, got)
		}
		if got := c.statuses(event, tc.policy, "-trust", tc.root, "-reverify")[y]; got != tc.want {
			t.Errorf("%s, %s: %s after checking again, want %s", tc.policy, filepath.Base(tc.root), got, tc.want)
		}
	}
}

// TestGapsFailedRecheckOtherRecord: a run's gaps ask for an attestation or
// a new event. The graph may have that attestation already, on an edge of
// its own between the same artifacts, with a check that did not confirm
// it: the actions of the run's gaps say so too.
func TestGapsFailedRecheckOtherRecord(t *testing.T) {
	other := e2eDataset{"s3://lake", "y", strings.Repeat("5", 64)}
	for _, tc := range []struct {
		gap, event string
		verified   bool
	}{
		{"incomplete_run", e2eOLEvent("FAIL", e2eRun(1), "etl", []e2eDataset{e2eDX}, []e2eDataset{e2eDY}), false},
		{"unverified", e2eOLEvent("COMPLETE", e2eRun(1), "etl", []e2eDataset{e2eDX}, []e2eDataset{e2eDY}), true},
		{"two_versions", e2eOLEvent("COMPLETE", e2eRun(1), "etl", []e2eDataset{e2eDX}, []e2eDataset{e2eDY, other}), false},
	} {
		t.Run(tc.gap, func(t *testing.T) {
			c := newE2E(t)
			c.events(tc.event)
			c.intoto(c.attestation(filepath.Join(c.dir, "a.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false))
			x := "sha256:" + e2eX
			c.policy(lineage.Policy{ID: "p", Source: x, Trigger: lineage.TriggerUse, RequireVerified: tc.verified})
			c.recheck(c.attestationRef(), lineage.Recheck{Verification: lineage.InvalidSignature})
			found := false
			for _, g := range c.gaps("dataset_right_revoked:"+x, "p") {
				// The other version of the table has no such record.
				if g.Gap != tc.gap || strings.Contains(g.Action, "if it wrote sha256:5555") {
					continue
				}
				found = true
				if !strings.Contains(g.Action, failedClause) {
					t.Errorf("action does not name the record: %s", g.Action)
				}
			}
			if !found {
				t.Error("no such gap")
			}
		})
	}
}
