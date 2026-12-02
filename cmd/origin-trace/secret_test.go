package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secret = "ghp_secret"

// A credential in a descriptor's uri must never reach the graph, the
// warnings or any audit report.
func TestURICredentialsAreNeverWritten(t *testing.T) {
	dir := t.TempDir()
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "model.bin", "digest": map[string]string{"sha256": strings.Repeat("a", 64)}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"buildType": "https://example.com/build", "externalParameters": map[string]any{},
				"resolvedDependencies": []any{
					// No name: the URI would become the artifact's name.
					map[string]any{"uri": "git+https://" + secret + "@github.com/org/repo@refs/heads/main",
						"digest": map[string]string{"gitCommit": strings.Repeat("b", 40)}},
					map[string]any{"uri": "https://u:" + secret + "@host/data?token=" + secret + "#" + secret,
						"digest": map[string]string{"sha256": strings.Repeat("c", 64)}},
					map[string]any{"uri": "%zz://" + secret, "digest": map[string]string{"sha256": strings.Repeat("d", 64)}},
					// No digest: skipped, with a warning naming it.
					map[string]any{"uri": "s3://" + secret + "@bucket/x"},
				},
			},
			"runDetails": map[string]any{"builder": map[string]any{"id": "https://ci.example.com"}},
		},
	}
	b, _ := json.Marshal(st)
	att := filepath.Join(dir, "att.json")
	write(t, att, b)
	graph := filepath.Join(dir, "graph.json")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "intoto", att, "-into", graph}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	outputs := map[string]string{"import stdout": stdout.String(), "import stderr": stderr.String()}
	if !strings.Contains(stderr.String(), "possibly a credential") {
		t.Errorf("no warning about the user information:\n%s", stderr.String())
	}
	g, _ := os.ReadFile(graph)
	outputs["graph.json"] = string(g)
	if !strings.Contains(string(g), "git+https://github.com/org/repo@refs/heads/main") {
		t.Errorf("the redacted name is missing:\n%s", g)
	}
	if strings.Contains(string(g), `"uri"`) {
		t.Errorf("a uri with user information was recorded:\n%s", g)
	}

	for _, f := range []string{"md", "html", "json"} {
		stdout.Reset()
		stderr.Reset()
		code := run([]string{"audit", "-g", graph, "-e", "artifact_revoked:gitCommit:bbbbbbbbbbbb", "-o", f}, &stdout, &stderr)
		if code != 3 {
			t.Fatalf("audit -o %s: exit %d: %s", f, code, stderr.String())
		}
		outputs["audit "+f] = stdout.String() + stderr.String()
	}
	for name, s := range outputs {
		if strings.Contains(s, secret) {
			t.Errorf("%s contains the credential:\n%s", name, s)
		}
	}
}

// User information in an OpenLineage namespace is removed before any ID is
// built: the token reaches neither the graph, the warnings, nor the audit.
func TestOpenLineageNamespaceCredentials(t *testing.T) {
	dir := t.TempDir()
	ev := `{"eventType":"COMPLETE","eventTime":"2026-12-01T00:00:00Z","producer":"x","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",` +
		`"run":{"runId":"r"},"job":{"namespace":"airflow://admin:` + secret + `@scheduler","name":"export"},` +
		`"inputs":[{"namespace":"s3://` + secret + `@bucket","name":"in"},{"namespace":"postgres://app:` + secret + `@db:5432","name":"app.public.t"}],` +
		`"outputs":[{"namespace":"s3://bucket","name":"out"}]}`
	events := filepath.Join(dir, "events.jsonl")
	write(t, events, []byte(ev+"\n"))
	graph := filepath.Join(dir, "g.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"import", "openlineage", events, "-into", graph}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	outputs := map[string]string{"import": stdout.String() + stderr.String()}
	if !strings.Contains(stderr.String(), "namespace s3://bucket: user information (possibly a credential) removed") {
		t.Errorf("no warning:\n%s", stderr.String())
	}
	g, _ := os.ReadFile(graph)
	outputs["graph.json"] = string(g)
	for _, want := range []string{`"s3://bucket/in"`, `"postgres://db:5432/app.public.t"`, `"airflow://scheduler/export"`} {
		if !strings.Contains(string(g), want) {
			t.Errorf("graph lacks %s:\n%s", want, g)
		}
	}
	for _, f := range []string{"md", "html", "json"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"audit", "-g", graph, "-e", "dataset_right_revoked:s3://bucket/in", "-o", f}, &stdout, &stderr); code != 3 {
			t.Fatalf("audit -o %s: exit %d: %s", f, code, stderr.String())
		}
		outputs["audit "+f] = stdout.String() + stderr.String()
	}
	for name, s := range outputs {
		if strings.Contains(s, secret) {
			t.Errorf("%s contains the credential:\n%s", name, s)
		}
	}
}
