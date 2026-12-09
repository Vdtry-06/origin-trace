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

// v021Graph is the OpenLineage example as v0.21.0 wrote it (format v0).
const v021Graph = "../../pkg/impact/testdata/compat/v0.21.0/examples/openlineage/graph.json"

const photoUploads = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"

// TestMigrate: a v0 graph converted to v1 gives the same impact and
// coverage, and the input is left as it is.
func TestMigrate(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	old, err := os.ReadFile(v021Graph)
	if err != nil {
		t.Fatal(err)
	}
	write(t, in, old)

	msg := runOK(t, 0, "migrate", in, "-o", out)
	if !strings.Contains(msg, "(origin-trace/v0) -> ") || !strings.Contains(msg, "(origin-trace/v1)") {
		t.Errorf("output: %s", msg)
	}
	if b, _ := os.ReadFile(in); !bytes.Equal(b, old) {
		t.Error("the input was changed")
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil || g.ReadFrom != "" || g.Version != lineage.Version {
		t.Fatalf("output is not v1: %v %+v", err, g)
	}
	for _, args := range [][]string{
		{"impact", "-e", photoUploads, "-format", "json"},
		{"coverage", "-format", "json"},
	} {
		code := 0
		if args[0] == "impact" {
			code = 3
		}
		before := runOK(t, code, append(append([]string{}, args[0], "-g", in), args[1:]...)...)
		after := runOK(t, code, append(append([]string{}, args[0], "-g", out), args[1:]...)...)
		if before != after {
			t.Errorf("%s differs after migrate:\n%s\nvs\n%s", args[0], before, after)
		}
	}

	// Already in the current format: nothing written.
	again := filepath.Join(dir, "again.json")
	if msg := runOK(t, 0, "migrate", out, "-o", again); !strings.Contains(msg, "already in format origin-trace/v1") {
		t.Errorf("output: %s", msg)
	}
	if _, err := os.Stat(again); err == nil {
		t.Error("a graph already in format v1 was written")
	}

	// A graph without a version is format v0.
	noVersion := filepath.Join(dir, "noversion.json")
	write(t, noVersion, []byte(`{"artifacts":[{"id":"A","kind":"dataset","digest":"sha256:aa"}],"edges":[]}`))
	runOK(t, 0, "migrate", noVersion, "-o", filepath.Join(dir, "noversion-v1.json"))
	if b, _ := os.ReadFile(filepath.Join(dir, "noversion-v1.json")); !bytes.Contains(b, []byte(`"version": "origin-trace/v1"`)) {
		t.Errorf("no version written:\n%s", b)
	}
}

// TestMigrateFromV0Joins: the uri-join example as v0.21.0 wrote it holds a
// join by URI that format v0's rules made. migrate says so and advises
// importing again; coverage counts it (artifacts_from_graph_v0) and the
// audit lists it among its limitations. The migrated graph keeps v0's
// result (affected); the graph imported again from the same records gives
// needs_review (format v1 keeps the place and its content apart).
func TestMigrateFromV0Joins(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "old.json"), filepath.Join(dir, "new.json")
	old, err := os.ReadFile("../../pkg/impact/testdata/compat/v0.21.0/examples/uri-join/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	write(t, in, old)
	msg := runOK(t, 0, "migrate", in, "-o", out)
	if !strings.Contains(msg, "note: 1 of 8 artifacts keep names, versions or joins made by format origin-trace/v0's rules") ||
		!strings.Contains(msg, "importing the source records again") {
		t.Errorf("output: %s", msg)
	}
	if cov := runOK(t, 0, "coverage", "-g", out); !strings.Contains(cov, "artifacts_from_graph_v0") || !strings.Contains(cov, "1/8") {
		t.Errorf("coverage:\n%s", cov)
	}
	audit := runOK(t, 3, "audit", "-g", out, "-e", photoUploads)
	if !strings.Contains(audit, "1 artifact holds names") || !strings.Contains(audit, `(artifacts\_from\_graph\_v0)`) ||
		!strings.Contains(audit, "joined to dataset s3://example-raw/photos-2026-10/ at s3://example-raw/photos-2026-10 in a graph in format v0") {
		t.Errorf("audit:\n%s", audit)
	}
	if imp := runOK(t, 3, "impact", "-g", out, "-e", photoUploads); !strings.Contains(imp, "AFFECTED  sha256:a3bc7702f692") {
		t.Errorf("migrated:\n%s", imp)
	}
	if imp := runOK(t, 3, "impact", "-g", joinGraph(t), "-e", photoUploads); !strings.Contains(imp, "NEEDS_REVIEW  sha256:a3bc7702f692") {
		t.Errorf("imported again:\n%s", imp)
	}

	// Nothing carried over: no note.
	plain := filepath.Join(dir, "plain.json")
	write(t, plain, []byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A","kind":"dataset","digest":"sha256:aa"}],"edges":[]}`))
	if msg := runOK(t, 0, "migrate", plain, "-o", filepath.Join(dir, "plain-v1.json")); strings.Contains(msg, "note:") {
		t.Errorf("output: %s", msg)
	}
}

func TestMigrateErrors(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "old.json")
	old := []byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A","kind":"dataset"}],"edges":[]}`)
	write(t, in, old)
	exists := filepath.Join(dir, "exists.json")
	write(t, exists, []byte("keep"))
	bad := filepath.Join(dir, "bad.json")
	write(t, bad, []byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A","kind":"dataset"},{"id":"A","kind":"dataset"}],"edges":[]}`))

	for _, c := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"migrate", in}, 2, "-o are required"},
		{[]string{"migrate", "-o", filepath.Join(dir, "x.json")}, 2, "-o are required"},
		{[]string{"migrate", in, filepath.Join(dir, "y.json"), "-o", filepath.Join(dir, "x.json")}, 2, "-o are required"},
		{[]string{"migrate", in, "-o", in}, 2, "must be a new file"},
		{[]string{"migrate", in, "-o", filepath.Join(dir, ".", "old.json")}, 2, "must be a new file"},
		{[]string{"migrate", in, "-o", exists}, 1, "does not overwrite"},
		{[]string{"migrate", filepath.Join(dir, "missing.json"), "-o", filepath.Join(dir, "x.json")}, 1, "error"},
		{[]string{"migrate", bad, "-o", filepath.Join(dir, "x.json")}, 1, "nothing written"},
	} {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		if code != c.code || !strings.Contains(out.String()+errb.String(), c.msg) {
			t.Errorf("%v: exit %d, want %d with %q:\n%s%s", c.args, code, c.code, c.msg, out.String(), errb.String())
		}
	}
	if b, _ := os.ReadFile(exists); string(b) != "keep" {
		t.Error("an existing file was overwritten")
	}
	if b, _ := os.ReadFile(in); !bytes.Equal(b, old) {
		t.Error("the input was changed")
	}
	if _, err := os.Stat(filepath.Join(dir, "x.json")); err == nil {
		t.Error("a graph with errors was written")
	}
}

// TestImportRefusesOlderFormat: import does not write into a v0 graph, with
// or without -o; it names migrate, records error_kind read, and changes
// nothing.
func TestImportRefusesOlderFormat(t *testing.T) {
	for _, withOut := range []bool{false, true} {
		dir := t.TempDir()
		in := filepath.Join(dir, "graph.json")
		old, err := os.ReadFile(v021Graph)
		if err != nil {
			t.Fatal(err)
		}
		write(t, in, old)
		report := filepath.Join(dir, "report.json")
		args := []string{"import", "intoto", slsa, "-into", in, "-report", report}
		if withOut {
			args = append(args, "-o", filepath.Join(dir, "out.json"))
		}
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "origin-trace migrate "+in+" -o") {
			t.Errorf("-o %v: exit %d\n%s%s", withOut, code, out.String(), errb.String())
		}
		if b, _ := os.ReadFile(in); !bytes.Equal(b, old) {
			t.Errorf("-o %v: the graph was rewritten", withOut)
		}
		if _, err := os.Stat(filepath.Join(dir, "out.json")); err == nil {
			t.Errorf("-o %v: -o was written", withOut)
		}
		var rep struct {
			Outcome   string `json:"outcome"`
			ErrorKind string `json:"error_kind"`
		}
		b, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &rep); err != nil || rep.Outcome != "error" || rep.ErrorKind != "read" {
			t.Errorf("-o %v: report %s", withOut, b)
		}
	}
}
