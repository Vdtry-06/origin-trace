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

func TestJoinByURIFlag(t *testing.T) {
	g := joinGraph(t) // default: on
	loaded, err := lineage.Load(g)
	if err != nil {
		t.Fatal(err)
	}
	joined := false
	for _, a := range loaded.Artifacts {
		joined = joined || (a.ID == "sha256:840bef319f51" && len(a.NameJoins()) == 1)
	}
	if !joined {
		t.Fatal("the export is not joined by URI")
	}
	if out := runOK(t, 3, "impact", "-g", g, "-e", pgEvent); !strings.Contains(out, "sha256:a3bc7702f692") {
		t.Errorf("the event does not reach the model:\n%s", out)
	}
	if out := runOK(t, 0, "coverage", "-g", g); !strings.Contains(out, "artifacts_joined_by_name             1/8") {
		t.Errorf("coverage:\n%s", out)
	}

	off := joinGraph(t, "-join-by-uri=false")
	if out := runOK(t, 3, "impact", "-g", off, "-e", pgEvent); strings.Contains(out, "sha256:a3bc7702f692") {
		t.Errorf("reached the model without the join:\n%s", out)
	}
	runOK(t, 2, "import", "influence", "x.json", "-into", off, "-join-by-uri=false") // not an influence flag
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
