package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const (
	slsaDir   = "../../examples/slsa-build"
	uriEvents = "../../examples/uri-join/events.jsonl"
	pgEvent   = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
)

// joinGraph builds the uri-join example's graph in a temporary directory.
func joinGraph(t *testing.T, flags ...string) string {
	t.Helper()
	g := filepath.Join(t.TempDir(), "graph.json")
	runOK(t, 0, "import", "intoto", slsaDir+"/preprocess.intoto.jsonl", "-into", g, "-subject-kind", "dataset")
	runOK(t, 0, "import", "intoto", slsaDir+"/train.intoto.jsonl", "-into", g, "-subject-kind", "model")
	runOK(t, 0, append([]string{"import", "openlineage", uriEvents, "-into", g}, flags...)...)
	return g
}

// TestJoinByURIFlag: the uri-join example. The OpenLineage export at
// s3://example-raw/photos-2026-10 has no digest facet, so it is a place,
// and the in-toto content written there is a version of it: the event on
// the Postgres table reaches the model through table scope (needs_review,
// not affected; format v1). -join-by-uri=false does not change that: it
// only skips in-toto dependencies named without a digest.
func TestJoinByURIFlag(t *testing.T) {
	for _, flags := range [][]string{nil, {"-join-by-uri=false"}} {
		g := joinGraph(t, flags...)
		loaded, err := lineage.Load(g)
		if err != nil {
			t.Fatal(err)
		}
		in := false
		for _, a := range loaded.Artifacts {
			in = in || (a.ID == "sha256:840bef319f51" && a.InSeries("s3://example-raw/photos-2026-10") && len(a.NameJoins()) == 0)
		}
		if !in {
			t.Fatalf("%v: the export's content is not a version of the export", flags)
		}
		if out := runOK(t, 3, "impact", "-g", g, "-e", pgEvent); !strings.Contains(out, "NEEDS_REVIEW  sha256:a3bc7702f692") {
			t.Errorf("%v: the event does not reach the model:\n%s", flags, out)
		}
		// The audit gives the reason on the hop out of the export's content.
		hop := `sha256:840bef319f51 -\[built\_from\]-&gt; sha256:2329964a2db7 **\[needs_review\]**: sha256:840bef319f51 is a version of s3://example-raw/photos-2026-10, which the event reaches without a version`
		if out := runOK(t, 3, "audit", "-g", g, "-e", pgEvent); !strings.Contains(out, hop) {
			t.Errorf("%v: audit has no hop note:\n%s", flags, out)
		}
	}
	runOK(t, 2, "import", "influence", "x.json", "-into", joinGraph(t), "-join-by-uri=false") // not an influence flag
}

func TestImportSigstoreBundle(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile("../../pkg/ingest/intoto/testdata/github-release.sigstore.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "release.sigstore.jsonl")
	write(t, bundle, src)
	g := filepath.Join(dir, "graph.json")
	out := runOK(t, 0, "import", "intoto", bundle, "-into", g, "-trust", slsaDir+"/trust.json")
	if !strings.Contains(out, "verification: unverified=1") {
		t.Fatalf("a keyless bundle must be unverified: %s", out)
	}
	if !strings.Contains(out, "check them with origin-trace-keyless verify") {
		t.Fatalf("no hint to origin-trace-keyless: %s", out)
	}
	// verify re-reads the bundle: the record is there, and only
	// origin-trace-keyless can check it. Not a discrepancy: exit 0.
	out = runOK(t, 0, "verify", "-g", g, "-trust", slsaDir+"/trust.json")
	if strings.Contains(out, "DISCREPANCY") || !strings.Contains(out, "needs_keyless=") {
		t.Fatalf("verify: %s", out)
	}
}
