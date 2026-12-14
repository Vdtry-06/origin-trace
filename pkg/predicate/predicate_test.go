package predicate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const (
	table = "postgres://db.example.com:5432/shop.public.orders"
	h64   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func base() Spec {
	return Spec{BuildType: "https://example.com/train/v1", Builder: "https://ci.example.com/runner"}
}

func build(t *testing.T, s Spec) (*Predicate, []string) {
	t.Helper()
	p, warn, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	return p, warn
}

func TestMinimal(t *testing.T) {
	s := base()
	s.Deps = []Dep{{Arg: "s3://bucket/train.parquet=sha256:" + strings.ToUpper(h64)}}
	p, warn := build(t, s)
	b, _ := json.Marshal(p)
	want := `{"buildDefinition":{"buildType":"https://example.com/train/v1","externalParameters":{},"resolvedDependencies":[{"uri":"s3://bucket/train.parquet","digest":{"sha256":"` + h64 + `"}}]},"runDetails":{"builder":{"id":"https://ci.example.com/runner"}}}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	if len(warn) != 0 {
		t.Errorf("warnings %v", warn)
	}
}

func TestDepParsing(t *testing.T) {
	for _, c := range []struct {
		arg, uri, alg string
	}{
		{"s3://b/k=sha256:" + h64, "s3://b/k", "sha256"},
		// "=" inside the URI stays in it.
		{"https://x.example/get?a=1&b=2", "https://x.example/get?a=1&b=2", ""},
		{"https://x.example/get?a=1=sha256:" + h64, "https://x.example/get?a=1", "sha256"},
		// Not an algorithm name: part of the URI.
		{"https://x.example/get?t=10:30", "https://x.example/get?t=10:30", ""},
		{"git+https://github.com/o/r@refs/heads/main=gitCommit:" + h64[:40], "git+https://github.com/o/r@refs/heads/main", "gitCommit"},
		{"pkg:pypi/torch@2.13.0=sha512:" + h64 + h64, "pkg:pypi/torch@2.13.0", "sha512"},
	} {
		d, err := uriDep(c.arg, new([]string))
		if err != nil {
			t.Errorf("%s: %v", c.arg, err)
			continue
		}
		if d.URI != c.uri || (c.alg == "") != (d.Digest == nil) || c.alg != "" && d.Digest[c.alg] == "" {
			t.Errorf("%s: got %+v", c.arg, d)
		}
	}
}

func TestDepErrors(t *testing.T) {
	for arg, want := range map[string]string{
		"s3://b/k=sha256:" + h64[:63]:                "64",
		"s3://b/k=sha256:" + strings.Repeat("g", 64): "not hex",
		"s3://b/k=md5:" + h64[:32]:                   "not accepted",
		"s3://b/k=sha1:" + h64[:40]:                  "not accepted",
		"=sha256:" + h64:                             "no URI",
		"S3://b/k":                                   "scheme must be lowercase",
		"s3://Bucket/k":                              "host must be lowercase",
		"relative/path":                              "absolute",
	} {
		s := base()
		s.Deps = []Dep{{Arg: arg}}
		if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", arg, err, want)
		}
	}
}

func TestRequiredAndTypeURI(t *testing.T) {
	for name, mod := range map[string]func(*Spec){
		"-build-type is required": func(s *Spec) { s.BuildType = "" },
		"-builder is required":    func(s *Spec) { s.Builder = "" },
		"scheme must be":          func(s *Spec) { s.BuildType = "HTTPS://example.com/t" },
		"host must be":            func(s *Spec) { s.Builder = "https://CI.example.com" },
		"no scheme":               func(s *Spec) { s.Builder = "runner-1" },
	} {
		s := base()
		mod(&s)
		if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// TestEmptySegment: a URI built from an unset variable, with "//" in its
// path or an empty authority, is refused for -builder and -build-type, and
// the error names the flag and asks for the full URI.
func TestEmptySegment(t *testing.T) {
	for _, tc := range []struct {
		flag string
		mod  func(*Spec)
	}{
		{"-builder", func(s *Spec) { s.Builder = "https://github.com//.github/workflows/train.yml" }},
		{"-builder", func(s *Spec) { s.Builder = "https://github.com/my-org//.github/workflows/train.yml" }},
		{"-builder", func(s *Spec) { s.Builder = "https:///.github/workflows/train.yml" }},
		{"-builder", func(s *Spec) { s.Builder = "https://ci.example.com/runners//" }},
		{"-build-type", func(s *Spec) { s.BuildType = "https://github.com//blob/main/docs/build.md" }},
	} {
		s := base()
		tc.mod(&s)
		_, _, err := Build(s)
		if err == nil || !strings.Contains(err.Error(), tc.flag+" ") || !strings.Contains(err.Error(), "empty segment") ||
			!strings.Contains(err.Error(), "give "+tc.flag+" the full URI") {
			t.Errorf("%+v: err = %v", s, err)
		}
	}
	// Still accepted: a trailing slash, a query or fragment with "//", and
	// a URI with no authority.
	for _, b := range []string{"https://ci.example.com/runners/", "https://ci.example.com/r?u=https://x", "https://ci.example.com/r#a//b", "urn:example:builder"} {
		s := base()
		s.Builder = b
		if _, _, err := Build(s); err != nil {
			t.Errorf("%s: %v", b, err)
		}
	}
}

func TestDuplicates(t *testing.T) {
	s := base()
	s.Deps = []Dep{{Arg: "s3://b/k=sha256:" + h64}, {Arg: "s3://b/k"}}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("dep: %v", err)
	}
	s = base()
	s.Params = []string{"a=1", "a=2"}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("param: %v", err)
	}
}

func TestParams(t *testing.T) {
	s := base()
	s.Params = []string{"workflow=train.yml", "ref=refs/heads/main", "expr=a=b", "empty="}
	p, _ := build(t, s)
	want := map[string]string{"workflow": "train.yml", "ref": "refs/heads/main", "expr": "a=b", "empty": ""}
	if fmt.Sprint(p.BuildDefinition.ExternalParameters) != fmt.Sprint(want) {
		t.Errorf("got %v", p.BuildDefinition.ExternalParameters)
	}
	s.Params = []string{"=x"}
	if _, _, err := Build(s); err == nil {
		t.Error("empty name accepted")
	}
}

func TestWarnings(t *testing.T) {
	s := base()
	_, warn := build(t, s)
	if len(warn) != 1 || !strings.Contains(warn[0], "no dependencies") {
		t.Errorf("no deps: %v", warn)
	}
	s.Deps = []Dep{{Arg: "s3://b/k"}, {Arg: table}, {Arg: "postgres://db.example.com/shop.public.orders"}}
	_, warn = build(t, s)
	if len(warn) != 2 || !strings.Contains(warn[0], "s3://b/k has no digest") ||
		!strings.Contains(warn[1], "not a table named as OpenLineage names it") {
		t.Errorf("got %q", warn)
	}
}

func TestDatasetVersion(t *testing.T) {
	s := base()
	s.Deps = []Dep{{Arg: table}, {Arg: "s3://b/k=sha256:" + h64}}
	s.Versions = []string{table + "=2026-11-28"}
	p, _ := build(t, s)
	got := p.BuildDefinition.ResolvedDependencies[0].Annotations
	if got[intoto.DatasetVersionAnnotation] != "2026-11-28" || len(got) != 1 {
		t.Errorf("annotations %v", got)
	}
	for v, want := range map[string]string{
		"s3://b/k=v1":                  "has a digest",
		"s3://b/other=v1":              "no -dep",
		table + "=":                    "want <table uri>=<version>",
		"nothing":                      "want <table uri>=<version>",
		"postgres://db.example.com=v1": "no -dep",
	} {
		s.Versions = []string{v}
		if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", v, err, want)
		}
	}
	s.Versions = []string{table + "=a", table + "=b"}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("twice: %v", err)
	}
	s.Deps = []Dep{{Arg: "s3://b/nodigest"}}
	s.Versions = []string{"s3://b/nodigest=v1"}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "only a warehouse table") {
		t.Errorf("not a table: %v", err)
	}
}

func TestMetadata(t *testing.T) {
	s := base()
	s.StartedOn = "2026-12-03T10:00:00+07:00"
	s.FinishedOn = "2026-12-03T03:30:00.5Z"
	p, _ := build(t, s)
	if md := p.RunDetails.Metadata; md.StartedOn != "2026-12-03T03:00:00Z" || md.FinishedOn != "2026-12-03T03:30:00.5Z" {
		t.Errorf("got %+v", md)
	}
	s.FinishedOn = "2026-12-03T02:00:00Z"
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "before") {
		t.Errorf("order: %v", err)
	}
	s.FinishedOn = "yesterday"
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "RFC 3339") {
		t.Errorf("format: %v", err)
	}
	s = base()
	s.FinishedOn = "2026-12-03T03:30:00Z"
	p, _ = build(t, s)
	b, _ := json.Marshal(p.RunDetails)
	if !strings.Contains(string(b), `"metadata":{"finishedOn":"2026-12-03T03:30:00Z"}`) {
		t.Errorf("got %s", b)
	}
}

func TestDepFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "train.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	s := base()
	s.Deps = []Dep{{Arg: "train.py", File: true}}
	p, warn := build(t, s)
	d := p.BuildDefinition.ResolvedDependencies[0]
	want := sha256.Sum256([]byte("print(1)\n"))
	if d.Name != "train.py" || d.URI != "" || d.Digest["sha256"] != hex.EncodeToString(want[:]) || len(d.Digest) != 1 {
		t.Errorf("got %+v", d)
	}
	if len(warn) != 0 {
		t.Errorf("relative path warned: %v", warn)
	}
	// The name is the path exactly as typed.
	s.Deps = []Dep{{Arg: "./train.py", File: true}}
	p, _ = build(t, s)
	if p.BuildDefinition.ResolvedDependencies[0].Name != "./train.py" {
		t.Errorf("name %q", p.BuildDefinition.ResolvedDependencies[0].Name)
	}
	abs := filepath.Join(dir, "train.py")
	s.Deps = []Dep{{Arg: abs, File: true}}
	p, warn = build(t, s)
	if p.BuildDefinition.ResolvedDependencies[0].Name != abs || len(warn) != 1 ||
		!strings.Contains(warn[0], "absolute path") || !strings.Contains(warn[0], "relative") {
		t.Errorf("absolute: %+v %v", p.BuildDefinition.ResolvedDependencies[0], warn)
	}
	s.Deps = []Dep{{Arg: "train.py", File: true}, {Arg: "train.py", File: true}}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("twice: %v", err)
	}
	s.Deps = []Dep{{Arg: ".", File: true}}
	if _, _, err := Build(s); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory: %v", err)
	}
	s.Deps = []Dep{{Arg: "missing.py", File: true}}
	if _, _, err := Build(s); err == nil {
		t.Error("missing file accepted")
	}
}

func TestIsAbs(t *testing.T) {
	for p, want := range map[string]bool{
		"/home/alice/data.csv":    true,
		`C:\Users\alice\data.csv`: true,
		"c:/data.csv":             true,
		`\\server\share\data.csv`: true,
		"data/train.csv":          false,
		"./data.csv":              false,
		`data\train.csv`:          false,
		"1:x":                     false,
	} {
		if isAbs(p) != want {
			t.Errorf("isAbs(%q) = %v", p, !want)
		}
	}
}

// TestImportedBack wraps the predicate in a Statement and imports it: the
// edges are the ones the dependencies describe, including a table joined at
// its version (Phase 14).
func TestImportedBack(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "train.py"), []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	s := base()
	s.Deps = []Dep{{Arg: table}, {Arg: "train.py", File: true}, {Arg: "s3://b/k=sha256:" + h64}}
	s.Versions = []string{table + "=v1"}
	s.FinishedOn = "2026-12-01T00:00:00Z"
	p, _ := build(t, s)
	pred, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	model := strings.Repeat("e", 64)
	st := fmt.Sprintf(`{"_type":%q,"subject":[{"name":"model.bin","digest":{"sha256":%q}}],"predicateType":%q,"predicate":%s}`,
		intoto.StatementType, model, Type, pred)
	stmts, err := intoto.Parse(strings.NewReader(st))
	if err != nil {
		t.Fatal(err)
	}
	stmts[0].Source = "train.json"
	existing := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: table + "@v1", Kind: "dataset", Series: []lineage.Membership{{Series: table, Version: "v1", Basis: "name", Source: "graph_v0"}}},
	}}
	g, issues := intoto.ToGraphWith(stmts, existing, intoto.Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	from := map[string]bool{}
	for _, e := range g.Edges {
		from[e.From] = true
	}
	if len(g.Edges) != 3 || !from[table+"@v1"] {
		t.Fatalf("edges %+v", g.Edges)
	}
	for _, a := range g.Artifacts {
		if a.ID == table {
			t.Errorf("the table without a version was created: %+v", a)
		}
	}
}
