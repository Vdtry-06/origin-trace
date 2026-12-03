package facet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/filedigest"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
)

const repoRoot = "../.."

// TestSchemaURLMatchesSchema: the URL names the versioned schema file by its
// $id, and the JSON Pointer resolves in it.
func TestSchemaURLMatchesSchema(t *testing.T) {
	doc, ptr, ok := strings.Cut(SchemaURL, "#")
	if !ok {
		t.Fatal("no JSON Pointer")
	}
	b, err := os.ReadFile(filepath.Join(repoRoot, "docs/facets/originTrace_digest/1-0-0.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s["$id"] != doc {
		t.Errorf("$id = %v, want %s", s["$id"], doc)
	}
	var cur any = s
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok || m[tok] == nil {
			t.Fatalf("pointer %s does not resolve at %q", ptr, tok)
		}
		cur = m[tok]
	}
	if s["properties"].(map[string]any)[Name] == nil {
		t.Errorf("schema has no property %s", Name)
	}
	if Name != openlineage.DigestFacet {
		t.Errorf("Name %q differs from the importer's %q", Name, openlineage.DigestFacet)
	}
}

// TestPythonUsesTheSameURL: the Python helper and Go write the same
// _schemaURL and facet name.
func TestPythonUsesTheSameURL(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "integrations/python/origin_trace_facet.py"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"SCHEMA_URL": SchemaURL, "NAME": Name} {
		m := regexp.MustCompile(`(?m)^` + name + ` = "([^"]*)"$`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s not found in the Python helper", name)
		}
		if string(m[1]) != want {
			t.Errorf("Python %s = %s, Go = %s", name, m[1], want)
		}
	}
}

func TestProducer(t *testing.T) {
	const rev = "3453373b4b4da583b6764722ad036a3272e6a6aa"
	for _, c := range []struct{ version, revision, want string }{
		{"v0.15.0", rev, Repository + "/tree/v0.15.0"}, // a release names its tag
		{"v0.15.0", "", Repository + "/tree/v0.15.0"},
		{"dev", rev, Repository + "/tree/" + rev}, // a dev build names its commit
		{"dev", strings.Repeat("a", 64), Repository + "/tree/" + strings.Repeat("a", 64)},
		{"dev", "", Repository},                   // no VCS information
		{"dev", "3453373", Repository},            // not a full object ID
		{"dev", strings.ToUpper(rev), Repository}, // not as git writes it
		{"dev", "../../evil", Repository},
		{"", "", Repository},
		{"v", "", Repository},
		{"vx", "", Repository},
	} {
		if got := Producer(c.version, c.revision); got != c.want {
			t.Errorf("Producer(%q, %q) = %s, want %s", c.version, c.revision, got, c.want)
		}
	}
}

// TestForFiles checks the facet against the schema's rules (BaseFacet's
// required fields, a hex digest, at least three properties) and that the
// OpenLineage importer reads the digest back.
func TestForFiles(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.parquet")
	if err := os.WriteFile(a, []byte("rows"), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := ForFiles([]string{a, empty}, Producer("v0.15.0", ""), filedigest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("got %d paths", len(out))
	}
	b, err := json.Marshal(out[a])
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	f := raw[Name]
	if len(f) < 3 || f["_producer"] != Repository+"/tree/v0.15.0" || f["_schemaURL"] != SchemaURL {
		t.Errorf("facet = %v", f)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(f["sha256"].(string)) {
		t.Errorf("sha256 = %v", f["sha256"])
	}
	ds := openlineage.Dataset{Namespace: "file", Name: a, Facets: map[string]json.RawMessage{}}
	ds.Facets[Name], _ = json.Marshal(out[a][Name])
	got, ok, err := ds.Digest()
	if err != nil || !ok || got["sha256"] != out[a][Name].SHA256 || len(got) != 1 {
		t.Errorf("importer read %v, %v, %v", got, ok, err)
	}
	if out[empty][Name].SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("empty file: %v", out[empty])
	}
}

func TestForFilesErrors(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	if err := os.WriteFile(a, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ForFiles([]string{a, a}, Repository, filedigest.Options{}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("twice: %v", err)
	}
	if _, err := ForFiles([]string{a, dir}, Repository, filedigest.Options{}); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory: %v", err)
	}
}
