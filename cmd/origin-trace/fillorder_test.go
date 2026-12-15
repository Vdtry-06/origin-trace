package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RFC 0002, open question 4: what does importing an OpenLineage event that
// now carries the output's digest into an existing graph do, compared with
// importing it from the start? uri-join is the openlineage example's
// pipeline without the digest facet, so it is that graph before the fill.
func TestFillVersionIntoExistingGraph(t *testing.T) {
	const event = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
	impactOf := func(t *testing.T, graph string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := run([]string{"impact", "-g", graph, "-e", event}, &out, &errb); code != 3 {
			t.Fatalf("impact exit %d: %s", code, errb.String())
		}
		return out.String()
	}
	fill := func(t *testing.T, events string) string {
		t.Helper()
		dir := t.TempDir()
		g := filepath.Join(dir, "graph.json")
		b, err := os.ReadFile("../../examples/uri-join/graph.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(g, b, 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := run([]string{"import", "openlineage", events, "-into", g}, &out, &errb); code != 0 {
			t.Fatalf("import exit %d: %s", code, errb.String())
		}
		return impactOf(t, g)
	}
	status := func(out, id string) string {
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if !strings.HasPrefix(l, "  ") || len(f) < 2 {
				continue
			}
			if (f[0] == "AFFECTED" || f[0] == "NEEDS_REVIEW" || f[0] == "CLEARED") && f[1] == id {
				return f[0]
			}
		}
		return ""
	}
	models := []string{"sha256:2329964a2db7", "sha256:a3bc7702f692"}

	before := impactOf(t, "../../examples/uri-join/graph.json")
	scratch := impactOf(t, "../../examples/openlineage/graph.json")
	for _, m := range models {
		if status(before, m) != "NEEDS_REVIEW" || status(scratch, m) != "AFFECTED" {
			t.Fatalf("%s: before %q, from scratch %q", m, status(before, m), status(scratch, m))
		}
	}

	// Confirm: the facet names the version the graph already has. The
	// models get the verdict they get from scratch.
	confirmed := fill(t, "../../examples/openlineage/events.jsonl")
	for _, m := range models {
		if got := status(confirmed, m); got != "AFFECTED" {
			t.Errorf("confirm: %s is %q, want AFFECTED as from scratch", m, got)
		}
	}
	// But the graph is not the one built from scratch: the place keeps its
	// edges from the run, so it stays a finding of its own.
	if status(confirmed, "s3://example-raw/photos-2026-10") != "AFFECTED" || status(scratch, "s3://example-raw/photos-2026-10") != "" {
		t.Errorf("confirm: the place is %q after the fill, %q from scratch",
			status(confirmed, "s3://example-raw/photos-2026-10"), status(scratch, "s3://example-raw/photos-2026-10"))
	}

	// Refute: the facet names another version. The record is added next to
	// the one without a version, which stays, so the models stay
	// needs_review: a fill by import cannot refute (no record supersedes
	// another).
	ev, err := os.ReadFile("../../examples/openlineage/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "events.jsonl")
	const known = "840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4"
	if !bytes.Contains(ev, []byte(known)) {
		t.Fatal("the example's events no longer carry the digest")
	}
	if err := os.WriteFile(other, bytes.ReplaceAll(ev, []byte(known), []byte(strings.Repeat("1", 64))), 0o644); err != nil {
		t.Fatal(err)
	}
	refuted := fill(t, other)
	for _, m := range models {
		if got := status(refuted, m); got != "NEEDS_REVIEW" {
			t.Errorf("refute: %s is %q, want NEEDS_REVIEW (no supersede)", m, got)
		}
	}
}
