package reverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// keylessGraph imports the GitHub release bundles (signed keyless) of
// pkg/ingest/intoto/testdata into a graph in a new directory.
func keylessGraph(t *testing.T) (*lineage.Graph, string) {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile(filepath.Join("..", "ingest", "intoto", "testdata", "github-release.sigstore.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release.jsonl"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "release.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	stmts, err := intoto.Parse(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		if !stmts[i].Keyless || stmts[i].Bundle == nil {
			t.Fatalf("statement %d: keyless %v, bundle kept %v", i, stmts[i].Keyless, stmts[i].Bundle != nil)
		}
		stmts[i].Source, stmts[i].SourceFile = "release.jsonl", "release.jsonl"
	}
	intoto.Verify(stmts, nil)
	g, issues := intoto.ToGraphWith(stmts, nil, intoto.Options{})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return g, dir
}

func TestNeedsKeyless(t *testing.T) {
	g, dir := keylessGraph(t)
	rep, err := Verify(g, Options{GraphDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if rep.N(NeedsKeyless) != rep.Evidence || rep.Evidence == 0 || rep.Discrepancies != 0 {
		t.Fatalf("counts %+v, discrepancies %d", rep.Counts, rep.Discrepancies)
	}
	if !strings.Contains(rep.Findings[0].Reason, "origin-trace-keyless verify") {
		t.Fatalf("reason %q", rep.Findings[0].Reason)
	}

	// A graph that claims these are valid (as origin-trace-keyless -write
	// records them) is not contradicted, but -reverify counts them as
	// unverified, without their checks.
	for i := range g.Edges {
		for j := range g.Edges[i].Evidence {
			ev := &g.Edges[i].Evidence[j]
			ev.Verification, ev.Signer, ev.SignedAt = lineage.SignatureValid, "release", "2026-11-28T10:00:00Z"
			ev.Checks = &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted}
		}
	}
	if rep, err = Verify(g, Options{GraphDir: dir}); err != nil {
		t.Fatal(err)
	}
	if rep.N(NeedsKeyless) != rep.Evidence || rep.Discrepancies != 0 {
		t.Fatalf("stored valid: counts %+v", rep.Counts)
	}
	out, err := Apply(g, rep)
	if err != nil {
		t.Fatal(err)
	}
	ev := out.Edges[0].Evidence[0].Current()
	if ev.Verification != lineage.Unverified || ev.Checks != nil || ev.SignedAt != "" {
		t.Fatalf("applied %+v", ev)
	}
}

// fakeSigstore answers every bundle with the same outcome.
type fakeSigstore struct {
	out   Outcome
	calls int
	to    []string
}

func (f *fakeSigstore) VerifyBundle(b []byte, _ lineage.Evidence, toDigest string) Outcome {
	f.calls++
	f.to = append(f.to, toDigest)
	return f.out
}

func TestSigstoreHook(t *testing.T) {
	g, dir := keylessGraph(t)
	fs := &fakeSigstore{out: Outcome{Status: lineage.ValidAtSigningRevokedNow, Signer: "release", SignedAt: "2026-11-28T10:00:00Z",
		Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}}}
	rep, err := Verify(g, Options{GraphDir: dir, Sigstore: fs})
	if err != nil {
		t.Fatal(err)
	}
	// One call per record and subject digest, however many evidence come
	// from it.
	asked := map[string]bool{}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			asked[ev.Source+" "+ev.SourceDigest+" "+e.To] = true
		}
	}
	if fs.calls != len(asked) || fs.calls >= rep.Evidence || rep.N(StatusChanged) != rep.Evidence {
		t.Fatalf("calls %d for %d records and digests, counts %+v", fs.calls, len(asked), rep.Counts)
	}
	// Each finding has its own copy of the checks.
	if rep.Findings[0].Checks == rep.Findings[1].Checks || *rep.Findings[0].Checks != *fs.out.Checks {
		t.Fatalf("checks %p %p %+v", rep.Findings[0].Checks, rep.Findings[1].Checks, rep.Findings[0].Checks)
	}
	for _, d := range fs.to {
		if !strings.HasPrefix(d, "sha256:") {
			t.Fatalf("verified against %q, want the subject digest from the graph", d)
		}
	}
	out, err := Apply(g, rep)
	if err != nil {
		t.Fatal(err)
	}
	ev := out.Edges[0].Evidence[0].Current()
	if ev.Verification != lineage.ValidAtSigningRevokedNow || ev.Signer != "release" || ev.SignedAt != fs.out.SignedAt || *ev.Checks != *fs.out.Checks {
		t.Fatalf("applied %+v", ev)
	}
	if _, issues := lineage.Build(out); lineage.HasErrors(issues) {
		t.Fatal(issues)
	}

	// Recorded as such, verified again: ok. With another signing time: the
	// graph does not match the record.
	if rep, err = Verify(out, Options{GraphDir: dir, Sigstore: fs}); err != nil || rep.N(OK) != rep.Evidence {
		t.Fatalf("again: %+v %v", rep.Counts, err)
	}
	fs.out.SignedAt = "2026-11-28T11:00:00Z"
	if rep, err = Verify(out, Options{GraphDir: dir, Sigstore: fs}); err != nil || rep.N(ContentMismatch) != rep.Evidence || rep.Discrepancies != rep.Evidence {
		t.Fatalf("signed_at differs: %+v %v", rep.Counts, err)
	}

	// The record now verifies only as revoked_key: the graph claimed more.
	fs.out = Outcome{Status: lineage.RevokedKey, Signer: "release", SignedAt: "2026-11-28T10:00:00Z",
		Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}, Reason: "release was revoked"}
	if rep, err = Verify(out, Options{GraphDir: dir, Sigstore: fs}); err != nil || rep.N(Downgraded) != rep.Evidence {
		t.Fatalf("downgraded: %+v %v", rep.Counts, err)
	}
	if !strings.Contains(rep.Findings[0].Reason, "release was revoked") {
		t.Fatalf("reason %q", rep.Findings[0].Reason)
	}
}

// With no source record to check, -reverify keeps nothing the graph claims
// about a signature: signed_at and checks are dropped, whatever the stored
// status. valid and valid_at_signing_revoked_now become unverified
// (unbacked_valid, a discrepancy); revoked_key, which claims nothing that
// counts, stays revoked_key and is skipped, as before.
func TestNoRecordDropsSigningClaims(t *testing.T) {
	checks := &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}
	ev := func(v lineage.Verification, src string) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Execution, Signer: "ci", Verification: v, Checks: checks,
			SignedAt: "2026-10-15T00:00:00Z", Source: src}
	}
	g := &lineage.Graph{Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}}}
	for _, v := range []lineage.Verification{lineage.SignatureValid, lineage.RevokedKey, lineage.ValidAtSigningRevokedNow} {
		for _, src := range []string{"", "missing.intoto.jsonl"} {
			g.Edges = append(g.Edges, lineage.Edge{From: "S", To: "A", Relation: string(v) + src, Evidence: []lineage.Evidence{ev(v, src)}})
		}
	}
	dir := t.TempDir()
	rep, err := Verify(g, Options{GraphDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	out, err := Apply(g, rep)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range out.Edges {
		got, f := e.Evidence[0].Current(), rep.Findings[i]
		in := g.Edges[i].Evidence[0]
		revoked := in.Verification == lineage.RevokedKey
		want, result, discrepancy := lineage.Unverified, UnbackedValid, true
		switch {
		case in.Source != "": // named, but the file is missing
			result, discrepancy = SourceMissing, !revoked
		case revoked:
			want, result, discrepancy = lineage.RevokedKey, Skipped, false
			if f.Reason != "no source record; signing claims dropped" {
				t.Errorf("%s: reason %q", e.Relation, f.Reason)
			}
		}
		if got.Verification != want || got.SignedAt != "" || got.Checks != nil || f.Result != result || f.Discrepancy != discrepancy {
			t.Errorf("%s (%s, discrepancy %v): %s signed_at=%q checks=%v", e.Relation, f.Result, f.Discrepancy, got.Verification, got.SignedAt, got.Checks)
		}
	}
}
