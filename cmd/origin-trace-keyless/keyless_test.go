package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// The release attestation of origin-trace v0.12.0, signed keyless on GitHub
// Actions with the public-good Sigstore instance (see testdata/README.md).
const (
	releaseBundle = "origin-trace_v0.12.0.intoto.jsonl"
	signedAt      = "2026-12-02T03:16:30Z" // Rekor integrated time of the bundle
)

// identity is the trust root entry for origin-trace's release workflow;
// change replaces fields of it.
func identity(change map[string]any) string {
	id := map[string]any{
		"id":                         "origin-trace-release",
		"issuer":                     "https://token.actions.githubusercontent.com",
		"source_repository":          "https://github.com/Vdtry-06/origin-trace",
		"source_repository_id":       "1478024791",
		"source_repository_owner_id": "181982701",
		"signer_workflow":            "Vdtry-06/origin-trace/.github/workflows/release.yml",
		"ref":                        "refs/tags/v.*",
		"deny_self_hosted_runners":   true,
		"status":                     "trusted",
	}
	for k, v := range change {
		if v == nil {
			delete(id, k)
		} else {
			id[k] = v
		}
	}
	b, _ := json.Marshal(map[string]any{"identities": []any{id}})
	return string(b)
}

// setup copies the bundle (after edit, if given) and the trusted root into
// a new directory, imports the bundle with origin-trace's importer and
// writes trustJSON. It returns the directory.
func setup(t *testing.T, trustJSON string, edit func(bundle map[string]any)) string {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", releaseBundle))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		var b map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(raw), &b); err != nil {
			t.Fatal(err)
		}
		edit(b)
		if raw, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, releaseBundle), raw)
	tr, err := os.ReadFile(filepath.Join("testdata", "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "trusted_root.json"), tr)
	write(t, filepath.Join(dir, "trust.json"), []byte(trustJSON))
	importBundle(t, dir, releaseBundle)
	return dir
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// importBundle imports dir/name into dir/graph.json as origin-trace import
// intoto does without -trust.
func importBundle(t *testing.T, dir, name string) {
	t.Helper()
	importBundleWith(t, dir, name, nil)
}

// importBundleWith is importBundle with -trust tr: the signatures checked
// as origin-trace import intoto checks them.
func importBundleWith(t *testing.T, dir, name string, tr *trust.Root) {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	stmts, err := intoto.Parse(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		stmts[i].Source, stmts[i].SourceFile = name, name
	}
	intoto.Verify(stmts, tr)
	g, issues := intoto.ToGraphWith(stmts, nil, intoto.Options{})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	b, _ := json.MarshalIndent(g, "", "  ")
	write(t, filepath.Join(dir, "graph.json"), b)
}

// verifyIn runs origin-trace-keyless verify in dir and returns the exit
// code, stdout and the JSON report.
func verifyIn(t *testing.T, dir string, extra ...string) (int, string, reverify.Report) {
	t.Helper()
	args := append([]string{"verify", "-g", filepath.Join(dir, "graph.json"), "-trust", filepath.Join(dir, "trust.json"),
		"-trusted-root", filepath.Join(dir, "trusted_root.json"), "-o", filepath.Join(dir, "report.json")}, extra...)
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	var rep reverify.Report
	if b, err := os.ReadFile(filepath.Join(dir, "report.json")); err == nil {
		if err := json.Unmarshal(b, &rep); err != nil {
			t.Fatal(err)
		}
	}
	if errb.Len() > 0 {
		t.Logf("stderr: %s", errb.String())
	}
	return code, out.String(), rep
}

// only returns the single (actual, checks, signed_at) shared by every
// finding, failing if they differ.
func only(t *testing.T, rep reverify.Report) reverify.Finding {
	t.Helper()
	if len(rep.Findings) == 0 {
		t.Fatal("no findings")
	}
	f := rep.Findings[0]
	for _, g := range rep.Findings[1:] {
		if g.Actual != f.Actual || g.SignedAt != f.SignedAt || (g.Checks == nil) != (f.Checks == nil) ||
			(g.Checks != nil && *g.Checks != *f.Checks) {
			t.Fatalf("findings differ: %+v and %+v", f, g)
		}
	}
	return f
}

func TestReleaseAttestationValid(t *testing.T) {
	dir := setup(t, identity(nil), nil)
	code, out, rep := verifyIn(t, dir)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	f := only(t, rep)
	if f.Actual != lineage.SignatureValid || f.SignedAt != signedAt ||
		*f.Checks != (lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted}) {
		t.Fatalf("got %+v %+v", f, *f.Checks)
	}
	if rep.Evidence != 24 || rep.N(reverify.Upgraded) != 24 {
		t.Fatalf("counts %+v", rep.Counts)
	}

	// -write records the results; verifying again finds them as recorded.
	if code, out, _ := verifyIn(t, dir, "-write"); code != 0 || !strings.Contains(out, "wrote") {
		t.Fatalf("write: exit %d\n%s", code, out)
	}
	g, err := lineage.Load(filepath.Join(dir, "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	if ev := g.Edges[0].Evidence[0]; ev.Verification != lineage.Unverified || ev.Signer != "" || ev.Recheck == nil || !slices.Equal(ev.Recheck.Signers, []string{"origin-trace-release"}) {
		t.Fatalf("-write should leave what the import stored and add a recheck: %+v", ev)
	}
	ev := g.Edges[0].Evidence[0].Current()
	if ev.Verification != lineage.SignatureValid || ev.Signer != "origin-trace-release" || ev.SignedAt != signedAt || ev.Checks == nil {
		t.Fatalf("written evidence %+v", ev)
	}
	if code, _, rep := verifyIn(t, dir); code != 0 || rep.N(reverify.OK) != 24 {
		t.Fatalf("again: exit %d %+v", code, rep.Counts)
	}

	// origin-trace's own verify cannot check them: needs_keyless, exit 0.
	tr, err := trust.Load(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	core, err := reverify.Verify(g, reverify.Options{GraphDir: dir, Trust: tr})
	if err != nil {
		t.Fatal(err)
	}
	if core.N(reverify.NeedsKeyless) != 24 || core.Discrepancies != 0 {
		t.Fatalf("core verify %+v", core.Counts)
	}
	applied, err := reverify.Apply(g, core)
	if err != nil {
		t.Fatal(err)
	}
	if v := applied.Edges[0].Evidence[0]; v.Verification != lineage.Unverified || v.Checks != nil || v.SignedAt != "" {
		t.Fatalf("core -reverify counts keyless evidence as %+v, want unverified", v)
	}

	// A trust root that no longer trusts the identity: the graph now claims
	// more than the record supports.
	write(t, filepath.Join(dir, "trust.json"), []byte(identity(map[string]any{"ref": "refs/heads/main"})))
	if code, _, rep := verifyIn(t, dir); code != 4 || rep.N(reverify.Downgraded) != 24 {
		t.Fatalf("downgraded: exit %d %+v", code, rep.Counts)
	}
}

func TestIdentityMismatch(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"repository":         {"source_repository": "https://github.com/Vdtry-06/other"},
		"repository id":      {"source_repository_id": "1478024792"},
		"owner id":           {"source_repository_owner_id": "1"},
		"workflow":           {"signer_workflow": "Vdtry-06/origin-trace/.github/workflows/ci.yml"},
		"workflow elsewhere": {"signer_workflow": "Vdtry-06/other/.github/workflows/release.yml"},
		"ref":                {"ref": "refs/heads/main"},
		"ref prefix only":    {"ref": "refs/tags/v0"},
		"issuer":             {"issuer": "https://accounts.google.com"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := setup(t, identity(change), nil)
			code, out, rep := verifyIn(t, dir)
			if code != 0 {
				t.Fatalf("exit %d\n%s", code, out)
			}
			f := only(t, rep)
			if f.Actual != lineage.IdentityMismatch ||
				*f.Checks != (lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckUntrusted}) {
				t.Fatalf("got %+v", f)
			}
			if !strings.Contains(f.Reason, "matches no trusted identity") {
				t.Fatalf("reason %q", f.Reason)
			}
		})
	}
	// Without the optional IDs, and without a signer workflow (any workflow
	// of the repository), the identity still matches.
	dir := setup(t, identity(map[string]any{"source_repository_id": nil, "source_repository_owner_id": nil, "signer_workflow": nil}), nil)
	if _, _, rep := verifyIn(t, dir); only(t, rep).Actual != lineage.SignatureValid {
		t.Fatalf("loose identity: %+v", rep.Findings[0])
	}
}

func dsse(b map[string]any) map[string]any { return b["dsseEnvelope"].(map[string]any) }

func TestTamperedBundle(t *testing.T) {
	t.Run("signature", func(t *testing.T) {
		dir := setup(t, identity(nil), func(b map[string]any) {
			sig := dsse(b)["signatures"].([]any)[0].(map[string]any)
			raw, _ := base64.StdEncoding.DecodeString(sig["sig"].(string))
			raw[len(raw)-1] ^= 1
			sig["sig"] = base64.StdEncoding.EncodeToString(raw)
		})
		_, _, rep := verifyIn(t, dir)
		f := only(t, rep)
		if f.Actual != lineage.InvalidSignature || f.Checks.Signature != lineage.CheckInvalid {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("log entry time", func(t *testing.T) {
		dir := setup(t, identity(nil), func(b map[string]any) {
			e := b["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
			e["integratedTime"] = "1796181400"
		})
		if f := only(t, func() reverify.Report { _, _, r := verifyIn(t, dir); return r }()); f.Actual != lineage.InvalidSignature {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("no timestamp", func(t *testing.T) {
		dir := setup(t, identity(nil), func(b map[string]any) {
			delete(b["verificationMaterial"].(map[string]any), "tlogEntries")
		})
		_, _, rep := verifyIn(t, dir)
		f := only(t, rep)
		if f.Actual != lineage.InvalidSignature || f.Checks.Signature != lineage.CheckNoTimestamp || f.SignedAt != "" {
			t.Fatalf("got %+v %+v", f, f.Checks)
		}
		if !strings.Contains(f.Reason, "without a verified timestamp") {
			t.Fatalf("reason %q", f.Reason)
		}
	})
}

func TestRevokedIdentity(t *testing.T) {
	for _, c := range []struct {
		revokedAt string
		want      lineage.Verification
	}{
		{"2026-12-03T00:00:00Z", lineage.ValidAtSigningRevokedNow}, // after signing
		{signedAt, lineage.RevokedKey},                             // at signing: not before
		{"2026-12-01T00:00:00Z", lineage.RevokedKey},               // before signing
	} {
		t.Run(c.revokedAt, func(t *testing.T) {
			dir := setup(t, identity(map[string]any{"status": "revoked", "revoked_at": c.revokedAt, "revocation_reason": "rotated"}), nil)
			_, _, rep := verifyIn(t, dir)
			f := only(t, rep)
			if f.Actual != c.want || f.Checks.Identity != lineage.CheckRevoked || f.SignedAt != signedAt {
				t.Fatalf("got %+v %+v", f, f.Checks)
			}
		})
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"check"},
		{"verify", "-g", "g.json", "-trust", "t.json"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-tuf", "-trusted-root", "r.json"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-trusted-root", "r.json", "-tuf-cache", "d"},
		{"verify", "-trust", "t.json", "-tuf"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-tuf", "-report", "r.json"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-tuf", "-write", "-report", "g.json"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-tuf", "-write", "-report", "t.json"},
		{"verify", "-g", "g.json", "-trust", "t.json", "-tuf", "-write", "-o", "o.json", "-report", "o.json"},
	} {
		if code := run(args, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestTrustedRootLines(t *testing.T) {
	// gh attestation trusted-root prints one trusted root per line.
	b, err := os.ReadFile(filepath.Join("testdata", "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "roots.jsonl")
	write(t, p, append(append(append([]byte{}, b...), '\n'), b...))
	trs, err := loadTrustedRoots(p)
	if err != nil || len(trs) != 2 {
		t.Fatalf("%d roots, %v", len(trs), err)
	}
	write(t, p, []byte("{}"))
	if _, err := loadTrustedRoots(p); err == nil {
		t.Fatal("an empty object is not a trusted root")
	}
}

// verify -write drops what the graph claims about a signature it cannot
// check: evidence with no source record keeps no signed_at or checks. A
// revoked_key stays revoked_key (it claims nothing that counts).
func TestWriteDropsUnbackedSigningClaims(t *testing.T) {
	dir := setup(t, identity(map[string]any{"status": "revoked", "revoked_at": "2026-12-03T00:00:00Z", "revocation_reason": "rotated"}), nil)
	path := filepath.Join(dir, "graph.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g lineage.Graph
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	g.Edges[0].Evidence = append(g.Edges[0].Evidence, lineage.Evidence{Type: lineage.Execution, Ref: "hand-written",
		Signer: "origin-trace-release", Verification: lineage.RevokedKey, SignedAt: "2026-10-15T00:00:00Z",
		Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}})
	b, _ = json.MarshalIndent(&g, "", "  ")
	write(t, path, b)
	if code, out, _ := verifyIn(t, dir, "-write"); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if b, err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	g = lineage.Graph{}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	// The graph is written in canonical order: find the record by its ref.
	var ev lineage.Evidence
	for _, e := range g.Edges {
		for _, x := range e.Evidence {
			if x.Ref == "hand-written" {
				ev = x.Current()
			}
		}
	}
	if ev.Ref != "hand-written" || ev.Verification != lineage.RevokedKey || ev.SignedAt != "" || ev.Checks != nil {
		t.Fatalf("got %+v", ev)
	}
}

func TestWarnsWithoutRepositoryID(t *testing.T) {
	for _, c := range []struct {
		change map[string]any
		warn   bool
	}{{nil, false}, {map[string]any{"source_repository_id": nil}, true}} {
		dir := setup(t, identity(c.change), nil)
		var out, errb bytes.Buffer
		code := run([]string{"verify", "-g", filepath.Join(dir, "graph.json"), "-trust", filepath.Join(dir, "trust.json"),
			"-trusted-root", filepath.Join(dir, "trusted_root.json")}, &out, &errb)
		if code != 0 {
			t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
		}
		got := strings.Contains(errb.String(), "warning: trust root: identity origin-trace-release: no source_repository_id")
		if got != c.warn {
			t.Fatalf("%v: stderr %q", c.change, errb.String())
		}
	}
}

// TestWriteRefusesOlderFormat: -write does not rewrite a graph in an older
// format in place (origin-trace migrate converts it into a new file);
// without -write, the graph is read by converting it in memory.
func TestWriteRefusesOlderFormat(t *testing.T) {
	dir := setup(t, identity(nil), nil)
	path := filepath.Join(dir, "graph.json")
	old := []byte(`{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"dataset","digest":"sha256:aa"}],"edges":[]}` + "\n")
	write(t, path, old)
	var out, errb bytes.Buffer
	args := []string{"verify", "-g", path, "-trust", filepath.Join(dir, "trust.json"), "-trusted-root", filepath.Join(dir, "trusted_root.json"), "-write"}
	if code := run(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "origin-trace migrate") {
		t.Errorf("-write: exit %d\n%s%s", code, out.String(), errb.String())
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, old) {
		t.Error("the graph was rewritten")
	}
	out.Reset()
	errb.Reset()
	if code := run(args[:len(args)-1], &out, &errb); code != 0 {
		t.Errorf("without -write: exit %d\n%s%s", code, out.String(), errb.String())
	}
}

// TestWriteReport: verify -write -report writes a report of format
// keyless_write with the graph's digest before and after the write, so
// the chain of reports goes on; a failure is recorded with its kind.
func TestWriteReport(t *testing.T) {
	dir := setup(t, identity(nil), nil)
	path := filepath.Join(dir, "graph.json")
	before := importreport.Digest(readFile(t, path))
	rp := filepath.Join(dir, "kw.json")
	if code, out, _ := verifyIn(t, dir, "-write", "-report", rp); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	r := readReport(t, rp)
	after := importreport.Digest(readFile(t, path))
	if r.Format != importreport.FormatKeyless || r.Outcome != importreport.OK || before == after ||
		*r.Graph != (importreport.Graph{Before: before, After: after}) || r.Artifacts.Before == 0 || r.Artifacts.Created != 0 {
		t.Errorf("report %+v %+v", r, r.Graph)
	}
	if ch := importreport.Chain([]*importreport.Report{r}, after); ch.Status != importreport.ChainBroken || ch.Stray() != 0 {
		t.Errorf("chain %+v", ch)
	}

	// A trust root that cannot be read: kind trust, no digests.
	bad := filepath.Join(dir, "kw-bad.json")
	args := []string{"verify", "-g", path, "-trust", filepath.Join(dir, "missing-trust.json"),
		"-trusted-root", filepath.Join(dir, "trusted_root.json"), "-write", "-report", bad}
	if code := run(args, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if r := readReport(t, bad); r.ErrorKind != importreport.ErrTrust || *r.Graph != (importreport.Graph{}) {
		t.Errorf("failed report %+v %+v", r, r.Graph)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readReport(t *testing.T, path string) *importreport.Report {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := importreport.Read(f)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
