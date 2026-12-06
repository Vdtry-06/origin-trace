package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/facet"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// signPredicate wraps the predicate file in a Statement for model.bin and
// signs it with a new Ed25519 key, as a CI signer would.
func signPredicate(t *testing.T, dir, predPath string) (att, root string) {
	t.Helper()
	pred, err := os.ReadFile(predPath)
	if err != nil {
		t.Fatal(err)
	}
	st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"model.bin","digest":{"sha256":"%s"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":%s}`,
		strings.Repeat("a", 64), bytes.TrimSpace(pred))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
	env, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString([]byte(st)),
		"signatures":  []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	att = filepath.Join(dir, "train.intoto.jsonl")
	write(t, att, env)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root = filepath.Join(dir, "trust.json")
	write(t, root, b)
	return att, root
}

// TestPredicateAndFacetEndToEnd: a producer adds the facet that `facet
// digest` prints to its OpenLineage output; the build's predicate names the
// same file with -dep-file and a table with -dataset-version. Once signed
// and imported, events on the file and on the table version reach the model,
// and verify finds nothing to report.
func TestPredicateAndFacetEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write(t, filepath.Join(dir, "features.parquet"), []byte("feature rows\n"))
	const table = "postgres://db.example.com:5432/shop.public.orders"

	// Flags after the file are accepted.
	out := runOK(t, 0, "facet", "digest", "features.parquet", "-o", "facets.json")
	if out != "" {
		t.Errorf("stdout with -o: %q", out)
	}
	b, err := os.ReadFile("facets.json")
	if err != nil {
		t.Fatal(err)
	}
	var facets map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &facets); err != nil {
		t.Fatal(err)
	}
	fs, ok := facets["features.parquet"]
	if !ok || len(facets) != 1 {
		t.Fatalf("facets %s", b)
	}
	ev := map[string]any{
		"eventType": "COMPLETE", "eventTime": "2026-12-02T00:00:00Z", "producer": "https://example.com",
		"schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",
		"run":       map[string]any{"runId": "0190a000-0000-7000-8000-000000000001"},
		"job":       map[string]any{"namespace": "airflow://scheduler.example.com", "name": "features.build"},
		"inputs":    []any{map[string]any{"namespace": "s3://raw", "name": "events"}},
		"outputs":   []any{map[string]any{"namespace": "file", "name": "/work/features.parquet", "facets": fs}},
	}
	eb, _ := json.Marshal(ev)
	write(t, filepath.Join(dir, "events.jsonl"), append(eb, '\n'))

	stderr := runOK(t, 0, "predicate", "slsa", "-build-type", "https://example.com/train/v1",
		"-builder", "https://ci.example.com/runner", "-dep-file", "features.parquet",
		"-dep", table, "-dataset-version", table+"=2026-11-28", "-param", "workflow=train.yml",
		"-finished-on", "2026-12-02T01:00:00Z", "-o", "predicate.json")
	if stderr != "" {
		t.Errorf("output %q", stderr)
	}
	att, root := signPredicate(t, dir, "predicate.json")
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "openlineage", "events.jsonl", "-into", g)
	runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model", "-dependency-kind", "dataset")
	runOK(t, 0, "verify", "-g", g, "-trust", root)

	// The file joins by digest, so the event on the OpenLineage dataset
	// (named by namespace/name) reaches the model.
	out = runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:file//work/features.parquet")
	if !strings.Contains(out, "AFFECTED") || !strings.Contains(out, "AFFECTED  sha256:aaaaaaaaaaaa") {
		t.Errorf("file event:\n%s", out)
	}
	out = runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+table+"@2026-11-28")
	if !strings.Contains(out, "NEEDS_REVIEW  sha256:aaaaaaaaaaaa") || !strings.Contains(out, "input named without a digest") {
		t.Errorf("table event:\n%s", out)
	}
}

func TestFacetDigestErrors(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write(t, filepath.Join(dir, "a"), []byte("x"))
	var o, e bytes.Buffer
	if rc := run([]string{"facet", "digest", "a", dir}, &o, &e); rc != 1 || o.Len() != 0 || !strings.Contains(e.String(), "is a directory") {
		t.Errorf("directory: rc=%d out=%q err=%q", rc, o.String(), e.String())
	}
	for _, args := range [][]string{{"facet"}, {"facet", "digest"}, {"facet", "other", "a"}} {
		if rc := run(args, &o, &e); rc != 2 {
			t.Errorf("%v: rc=%d", args, rc)
		}
	}
	out := runOK(t, 0, "facet", "digest", "a")
	var m map[string]map[string]facet.Digest
	if err := json.Unmarshal([]byte(out), &m); err != nil || m["a"][facet.Name].SchemaURL != facet.SchemaURL {
		t.Errorf("out %s: %v", out, err)
	}
	// A test binary is version "dev" and carries the build info of
	// buildRevision, so _producer names that commit or, without VCS
	// information, the repository.
	want := facet.Producer(version, buildRevision())
	if got := m["a"][facet.Name].Producer; got != want || !strings.HasPrefix(got, facet.Repository) {
		t.Errorf("_producer %q, want %q", got, want)
	}
}

func TestPredicateErrors(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var o, e bytes.Buffer
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"predicate"}, 2, ""},
		{[]string{"predicate", "other"}, 2, ""},
		{[]string{"predicate", "slsa", "extra", "-builder", "https://b"}, 2, "unexpected argument"},
		{[]string{"predicate", "slsa", "-builder", "https://b"}, 1, "-build-type is required"},
		{[]string{"predicate", "slsa", "-build-type", "https://t", "-builder", "https://b", "-dep-file", "missing"}, 1, "-dep-file"},
		// -builder "https://github.com/${GITHUB_REPOSITORY}/..." with the
		// variable unset: refused, and -o is not written.
		{[]string{"predicate", "slsa", "-build-type", "https://t", "-builder", "https://github.com//.github/workflows/train.yml", "-o", "p.json"}, 1, "give -builder the full URI"},
	} {
		o.Reset()
		e.Reset()
		if rc := run(c.args, &o, &e); rc != c.rc || !strings.Contains(e.String(), c.want) || c.rc != 0 && o.Len() != 0 {
			t.Errorf("%v: rc=%d out=%q err=%q", c.args, rc, o.String(), e.String())
		}
	}
	if _, err := os.Stat("p.json"); !os.IsNotExist(err) {
		t.Errorf("p.json written for a refused -builder: %v", err)
	}
	// Warnings go to stderr; the predicate still goes to stdout.
	o.Reset()
	e.Reset()
	if rc := run([]string{"predicate", "slsa", "-build-type", "https://t", "-builder", "https://b", "-dep", "s3://b/k"}, &o, &e); rc != 0 ||
		!strings.Contains(e.String(), "warning: -dep s3://b/k has no digest") || !strings.Contains(o.String(), `"uri": "s3://b/k"`) {
		t.Errorf("rc=%d out=%q err=%q", rc, o.String(), e.String())
	}
}
