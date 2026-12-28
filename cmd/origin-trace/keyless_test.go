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

const keylessDir = "../../examples/keyless"

// keylessGraph copies examples/keyless (a graph whose keyless evidence
// origin-trace-keyless recorded as valid) into a temporary directory, with a
// require_verified policy on the source commit, and lets edit change it.
func keylessGraph(t *testing.T, edit func(g *lineage.Graph)) (dir, src string) {
	t.Helper()
	dir = t.TempDir()
	for _, f := range []string{"origin-trace_v0.12.0.intoto.jsonl", "trust.json"} {
		b, err := os.ReadFile(filepath.Join(keylessDir, f))
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, f), b)
	}
	b, err := os.ReadFile(filepath.Join(keylessDir, "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g lineage.Graph
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	src = g.Edges[0].From
	g.Policies = append(g.Policies, lineage.Policy{ID: "signed-only", Source: src, Trigger: lineage.TriggerUse, RequireVerified: true})
	if edit != nil {
		edit(&g)
	}
	b, _ = json.MarshalIndent(&g, "", "  ")
	write(t, filepath.Join(dir, "graph.json"), b)
	return dir, src
}

// runIn runs the CLI in dir and returns the exit code, stdout and stderr.
func runIn(t *testing.T, dir string, args ...string) (int, string, string) {
	t.Helper()
	t.Chdir(dir)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// Approved: core verify skips keyless evidence (needs_keyless), exit 0;
// impact and audit with -reverify count it as unverified, with a note;
// without -reverify they use the recorded status.
func TestCoreOnKeylessEvidence(t *testing.T) {
	dir, src := keylessGraph(t, nil)
	ev := "dataset_right_revoked:" + src

	code, out, _ := runIn(t, dir, "verify", "-g", "graph.json", "-trust", "trust.json")
	if code != 0 || !strings.Contains(out, "verified 24 evidence: needs_keyless=24") || strings.Contains(out, "DISCREPANCY") {
		t.Fatalf("verify: exit %d\n%s", code, out)
	}

	// Without -reverify: the recorded valid counts, also under require_verified.
	code, out, errs := runIn(t, dir, "impact", "-g", "graph.json", "-e", ev, "-policy", "signed-only", "-trust", "trust.json")
	if code != 3 || !strings.Contains(out, "affected=12 needs_review=0") || strings.Contains(errs, "origin-trace-keyless") {
		t.Fatalf("impact: exit %d\n%s\n%s", code, out, errs)
	}

	// With -reverify: unverified, so require_verified leaves everything to review.
	code, out, errs = runIn(t, dir, "impact", "-g", "graph.json", "-e", ev, "-policy", "signed-only", "-trust", "trust.json", "-reverify")
	if code != 3 || !strings.Contains(out, "affected=0 needs_review=12") {
		t.Fatalf("impact -reverify: exit %d\n%s\n%s", code, out, errs)
	}
	if !strings.Contains(errs, "24 evidence from Sigstore records count as unverified; only origin-trace-keyless can verify it") {
		t.Fatalf("impact -reverify: no note\n%s", errs)
	}

	code, out, _ = runIn(t, dir, "audit", "-g", "graph.json", "-e", ev, "-policy", "signed-only", "-trust", "trust.json", "-reverify", "-o", "md")
	if code != 3 {
		t.Fatalf("audit -reverify: exit %d\n%s", code, out)
	}
	for _, want := range []string{`only origin-trace-keyless can verify (needs\_keyless)`, "the analysis counted them as unverified"} {
		if !strings.Contains(out, want) {
			t.Fatalf("audit -reverify lacks %q\n%s", want, out)
		}
	}

	// Without -reverify the audit uses the recorded statuses: all affected.
	code, out, _ = runIn(t, dir, "audit", "-g", "graph.json", "-e", ev, "-policy", "signed-only", "-o", "json")
	var rep struct {
		Policies []struct {
			Findings []struct {
				Status string `json:"status"`
			} `json:"findings"`
		} `json:"policies"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 3 {
		t.Fatalf("audit: exit %d %v\n%s", code, err, out)
	}
	for _, f := range rep.Policies[0].Findings {
		if f.Status != "affected" {
			t.Fatalf("audit without -reverify: %s, want affected", f.Status)
		}
	}
}

// Approved B: a keyless signature without a verified timestamp is
// invalid_signature with checks.signature unverifiable_no_timestamp, and the
// audit report gives that reason.
func TestAuditNoTimestampReason(t *testing.T) {
	// The failed check in recheck, as verify -write stores it, and in the
	// evidence's own fields, as graphs written before v0.27.2 have it.
	for name, edit := range map[string]func(ev *lineage.Evidence){
		"recheck": func(ev *lineage.Evidence) {
			ev.Recheck = &lineage.Recheck{Verification: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckNoTimestamp}}
		},
		"stored": func(ev *lineage.Evidence) {
			ev.Recheck, ev.Verification = nil, lineage.InvalidSignature
			ev.Checks = &lineage.Checks{Signature: lineage.CheckNoTimestamp}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, src := keylessGraph(t, func(g *lineage.Graph) { edit(&g.Edges[0].Evidence[0]) })
			code, out, errs := runIn(t, dir, "audit", "-g", "graph.json", "-e", "dataset_right_revoked:"+src, "-o", "md")
			if code != 3 {
				t.Fatalf("audit: exit %d\n%s\n%s", code, out, errs)
			}
			want := `recorded verification: invalid\_signature (signature unverifiable: keyless signature without a verified timestamp, so its short-lived certificate cannot be checked)`
			if !strings.Contains(out, want) {
				t.Fatalf("audit lacks %q\n%s", want, out)
			}
		})
	}
}

// The review's scenario: hand-written evidence claims revoked_key with an
// earlier signed_at and no source record, under a policy that accepts
// signatures made before a rotation. Neither the stored signed_at (without
// -reverify) nor -reverify may turn it into valid.
func TestUnbackedSignedAtNeverCounts(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "trust.json"), []byte(`{"identities":[{"id":"ci","issuer":"https://token.actions.githubusercontent.com",
	 "source_repository":"https://github.com/o/r","ref":"refs/heads/main",
	 "status":"revoked","revoked_at":"2026-11-01T00:00:00Z","revocation_reason":"rotated"}]}`))
	g := lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "M"}},
		Edges: []lineage.Edge{{From: "S", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{{
			Type: lineage.Execution, Signer: "ci", Verification: lineage.RevokedKey, SignedAt: "2026-10-15T00:00:00Z",
			Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}}}}},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse, RequireVerified: true, AcceptSignedBeforeRevocation: true}},
	}
	b, _ := json.MarshalIndent(&g, "", "  ")
	write(t, filepath.Join(dir, "graph.json"), b)
	for _, extra := range [][]string{nil, {"-reverify"}} {
		args := append([]string{"impact", "-g", "graph.json", "-e", "dataset_right_revoked:S", "-trust", "trust.json"}, extra...)
		code, out, errs := runIn(t, dir, args...)
		if code != 3 || !strings.Contains(out, "affected=0 needs_review=1") {
			t.Fatalf("%v: exit %d\n%s\n%s", extra, code, out, errs)
		}
	}
}

// impact and audit with -trust say when a compromised identity cannot yet
// apply to evidence origin-trace-keyless checked.
func TestCompromisedIdentityNoteCLI(t *testing.T) {
	dir, src := keylessGraph(t, nil)
	var tr map[string]any
	b, _ := os.ReadFile(filepath.Join(dir, "trust.json"))
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatal(err)
	}
	tr["identities"] = append(tr["identities"].([]any), map[string]any{"id": "release-compromised",
		"issuer": "https://token.actions.githubusercontent.com", "source_repository": "https://github.com/Vdtry-06/origin-trace",
		"source_repository_id": "1478024791", "ref": ".*", "status": "revoked", "revoked_at": "2026-12-01T00:00:00Z"})
	b, _ = json.Marshal(tr)
	write(t, filepath.Join(dir, "trust.json"), b)
	ev := "dataset_right_revoked:" + src
	const note = "trust root has compromised identities"
	_, out, _ := runIn(t, dir, "impact", "-g", "graph.json", "-e", ev, "-trust", "trust.json")
	if !strings.Contains(out, note+" [release-compromised]; 24 evidence checked by origin-trace-keyless") {
		t.Fatalf("impact -trust:\n%s", out)
	}
	_, out, _ = runIn(t, dir, "audit", "-g", "graph.json", "-e", ev, "-trust", "trust.json", "-o", "md")
	if !strings.Contains(out, note) {
		t.Fatalf("audit -trust:\n%s", out)
	}
	_, out, _ = runIn(t, dir, "impact", "-g", "graph.json", "-e", ev, "-trust", "trust.json", "-reverify")
	if strings.Contains(out, note) {
		t.Fatalf("impact -reverify:\n%s", out)
	}
}
