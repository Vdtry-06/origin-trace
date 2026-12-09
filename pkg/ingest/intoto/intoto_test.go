package intoto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func parseFile(t *testing.T, name string) ([]Statement, error) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stmts, err := Parse(f)
	for i := range stmts {
		stmts[i].Source = name
	}
	return stmts, err
}

func mustParse(t *testing.T, name string) []Statement {
	t.Helper()
	stmts, err := parseFile(t, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return stmts
}

func TestParseFormats(t *testing.T) {
	cases := []struct {
		file    string
		n       int
		signers []string
	}{
		{"statement.json", 1, []string{""}},
		{"envelope.json", 1, []string{"ci-runner-2026"}},                      // first non-empty keyid
		{"bundle.intoto.jsonl", 2, []string{"ci-runner-2026", "distill-key"}}, // cyclonedx line ignored
	}
	for _, c := range cases {
		stmts := mustParse(t, c.file)
		if len(stmts) != c.n {
			t.Fatalf("%s: %d statements, want %d", c.file, len(stmts), c.n)
		}
		for i, s := range stmts {
			if s.Signer != c.signers[i] {
				t.Errorf("%s[%d]: signer %q, want %q", c.file, i, s.Signer, c.signers[i])
			}
			if s.Type != StatementType || s.PredicateType != SLSAProvenance1 {
				t.Errorf("%s[%d]: %s / %s", c.file, i, s.Type, s.PredicateType)
			}
		}
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		"bad-type.json":       "_type",
		"bad-base64.json":     "base64",
		"missing-digest.json": "no digest",
	}
	for file, want := range cases {
		if _, err := parseFile(t, file); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want it to mention %q", file, err, want)
		}
	}
	inline := map[string]string{
		"empty":          "",
		"only unknown":   `{"hello":"world"}` + "\n" + `[1,2]`,
		"syntax":         `{"_type":`,
		"no subject":     `{"_type":"` + StatementType + `","predicateType":"x","subject":[]}`,
		"no predType":    `{"_type":"` + StatementType + `","subject":[{"digest":{"sha256":"aa"}}]}`,
		"subject string": `{"_type":"` + StatementType + `","predicateType":"x","subject":"nope"}`,
	}
	for name, doc := range inline {
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestParseURLSafeBase64AndPredicatePayloadType(t *testing.T) {
	st := `{"_type":"` + StatementType + `","subject":[{"digest":{"sha256":"aa"}}],"predicateType":"x"}`
	env := `{"payloadType":"application/vnd.in-toto.provenance+json","payload":"` +
		base64.RawURLEncoding.EncodeToString([]byte(st)) + `","signatures":[]}`
	stmts, err := Parse(strings.NewReader(env))
	if err != nil || len(stmts) != 1 || stmts[0].Signer != "" {
		t.Fatalf("stmts=%+v err=%v", stmts, err)
	}
}

func TestToGraphNew(t *testing.T) {
	stmts := mustParse(t, "envelope.json")
	stmts[0].SourceFile = "testdata/envelope.json"
	g, issues := ToGraph(stmts, nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	// model, dataset, code; the uri-only and md5-only dependencies are skipped.
	if len(g.Artifacts) != 3 || len(g.Edges) != 2 {
		t.Fatalf("artifacts=%+v edges=%+v", g.Artifacts, g.Edges)
	}
	warned := 0
	for _, i := range issues {
		if strings.Contains(i.Message, "no digest with an accepted algorithm") {
			warned++
		}
	}
	if warned != 2 {
		t.Errorf("want 2 skipped-dependency warnings, got %v", issues)
	}
	m := g.Artifacts[0]
	if !strings.HasPrefix(m.ID, "sha256:") || len(m.ID) != len("sha256:")+12 || m.Name != "model.safetensors" ||
		!strings.HasPrefix(m.Digest(), m.ID) || len(m.Digest()) != len("sha256:")+64 {
		t.Errorf("subject artifact %+v", m)
	}
	if code := g.Artifacts[2]; !strings.HasPrefix(code.ID, "gitCommit:") || code.Name != "git+https://example.com/train@refs/heads/main" {
		t.Errorf("code artifact %+v", code)
	}
	e := g.Edges[0]
	want := []lineage.Evidence{
		{Type: lineage.Execution, Ref: "envelope.json", Signer: "ci-runner-2026",
			Builder: "https://ci.example.com/runners/gpu-a100", Verification: lineage.Unverified,
			Source: "testdata/envelope.json", SourceDigest: stmts[0].Digest},
		{Type: lineage.Integrity, Ref: "envelope.json", Signer: "ci-runner-2026", FromDigest: g.Artifacts[1].Digest(), ToDigest: m.Digest(),
			Verification: lineage.Unverified, Source: "testdata/envelope.json", SourceDigest: stmts[0].Digest},
	}
	if e.From != g.Artifacts[1].ID || e.To != m.ID || e.Relation != Relation || !reflect.DeepEqual(e.Evidence, want) {
		t.Errorf("edge %+v", e)
	}
	if _, more := lineage.Build(g); lineage.HasErrors(more) {
		t.Fatal(more)
	}
}

func TestToGraphMatchesByDigestNotName(t *testing.T) {
	stmts := mustParse(t, "statement.json")
	modelDigest := "sha256:" + stmts[0].Subject[0].Digest["sha256"]
	existing := &lineage.Graph{
		Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "M", Kind: "model", Digests: lineage.DigestSet(modelDigest)},
			{ID: "dataset.tar", Kind: "dataset", Digests: lineage.DigestSet("sha256:ffff")}, // same name, other digest
		},
	}
	g, issues := ToGraph(stmts, existing)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if len(existing.Artifacts) != 2 || len(existing.Edges) != 0 {
		t.Fatal("existing graph was modified")
	}
	if len(g.Artifacts) != 4 || g.Edges[0].To != "M" || g.Edges[0].From == "dataset.tar" {
		t.Fatalf("artifacts=%+v edges=%+v", g.Artifacts, g.Edges)
	}
}

func TestToGraphIdempotent(t *testing.T) {
	stmts := mustParse(t, "bundle.intoto.jsonl")
	once, issues := ToGraph(stmts, nil)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	twice, _ := ToGraph(stmts, once)
	a, _ := json.Marshal(once)
	b, _ := json.Marshal(twice)
	if string(a) != string(b) {
		t.Fatalf("second import changed the graph:\n%s\n%s", a, b)
	}
	// The bundle chains dataset -> model -> small via two statements.
	if len(once.Edges) != 3 {
		t.Fatalf("edges %+v", once.Edges)
	}
}

func TestToGraphSkipsOtherPredicates(t *testing.T) {
	g, issues := ToGraph(mustParse(t, "sbom.json"), nil)
	if lineage.HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, "skipped") ||
		len(g.Artifacts) != 0 {
		t.Fatalf("issues=%v graph=%+v", issues, g)
	}
}

func TestToGraphErrors(t *testing.T) {
	base := mustParse(t, "statement.json")[0]
	pred := func(p string) Statement { s := base; s.Predicate = json.RawMessage(p); return s }
	cases := map[string]Statement{
		"no predicate":       pred(""),
		"bad predicate":      pred(`[]`),
		"no buildDefinition": pred(`{"runDetails":{"builder":{"id":"b"}}}`),
		"no builder id":      pred(`{"buildDefinition":{}}`),
	}
	s := base
	s.Subject = []ResourceDescriptor{{Name: "x", Digest: map[string]string{"md5": "00"}}}
	cases["subject md5 only"] = s
	s = base
	s.Subject = []ResourceDescriptor{{Name: "x", Digest: map[string]string{"sha256": "XYZ"}}}
	cases["subject not hex"] = s
	for name, st := range cases {
		if _, issues := ToGraph([]Statement{st}, nil); !lineage.HasErrors(issues) {
			t.Errorf("%s: expected an error, got %v", name, issues)
		}
	}

	// A generated ID that collides with an existing artifact of another digest.
	st := mustParse(t, "statement.json")[0]
	hex := st.Subject[0].Digest["sha256"]
	existing := &lineage.Graph{Artifacts: []lineage.Artifact{{ID: "sha256:" + hex[:12], Digests: lineage.DigestSet("sha256:other")}}}
	if _, issues := ToGraph([]Statement{st}, existing); !lineage.HasErrors(issues) {
		t.Errorf("id collision: expected an error, got %v", issues)
	}
}

func TestErrNoAttestation(t *testing.T) {
	_, err := Parse(strings.NewReader(`{"payloadType":"application/vnd.cyclonedx+json","payload":"e30=","signatures":[]}`))
	if !errors.Is(err, ErrNoAttestation) {
		t.Fatalf("got %v", err)
	}
}

func TestRecordDigest(t *testing.T) {
	// DSSE: digest of the decoded payload, i.e. the signed bytes.
	env := mustParse(t, "envelope.json")[0]
	if env.Digest != RecordDigest(env.Envelope.Payload) || !strings.HasPrefix(env.Digest, "sha256:") || len(env.Digest) != 71 {
		t.Fatalf("envelope digest %q", env.Digest)
	}
	// Bare statement: digest of the JSON value as written.
	raw, err := os.ReadFile(filepath.Join("testdata", "statement.json"))
	if err != nil {
		t.Fatal(err)
	}
	bare := mustParse(t, "statement.json")[0]
	if bare.Digest != RecordDigest(bytes.TrimSpace(raw)) {
		t.Fatalf("bare digest %q", bare.Digest)
	}
	// Each line of a bundle has its own digest.
	b := mustParse(t, "bundle.intoto.jsonl")
	if b[0].Digest == b[1].Digest {
		t.Fatal("bundle records share a digest")
	}
}

func kinds(g *lineage.Graph) map[string]string {
	out := map[string]string{}
	for _, a := range g.Artifacts {
		out[a.Name] = a.Kind
	}
	return out
}

func TestToGraphKinds(t *testing.T) {
	stmts := mustParse(t, "envelope.json")

	// Default: every artifact is "artifact", as before the options existed.
	g, _ := ToGraph(stmts, nil)
	for name, k := range kinds(g) {
		if k != DefaultKind {
			t.Errorf("default: %s has kind %q", name, k)
		}
	}

	g, issues := ToGraphWith(stmts, nil, Options{SubjectKind: "model", DependencyKind: "dataset"})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	k := kinds(g)
	if k["model.safetensors"] != "model" {
		t.Errorf("subject kind: %v", k)
	}
	for name, kind := range k {
		if name != "model.safetensors" && kind != "dataset" {
			t.Errorf("dependency %s has kind %q", name, kind)
		}
	}
}

func TestToGraphKindUpgradeAndConflict(t *testing.T) {
	stmts := mustParse(t, "envelope.json")
	plain, _ := ToGraph(stmts, nil)

	// An explicit kind upgrades the default kind of an existing artifact.
	up, issues := ToGraphWith(stmts, plain, Options{SubjectKind: "model"})
	if lineage.HasErrors(issues) || kinds(up)["model.safetensors"] != "model" {
		t.Fatalf("upgrade: %v %v", kinds(up), issues)
	}
	// Re-importing with the default kind never downgrades it.
	again, _ := ToGraph(stmts, up)
	if kinds(again)["model.safetensors"] != "model" {
		t.Fatalf("default import downgraded the kind: %v", kinds(again))
	}
	// Another declared kind: model goes before dataset (in any order), with
	// a warning.
	conflict, issues := ToGraphWith(stmts, up, Options{SubjectKind: "dataset"})
	if lineage.HasErrors(issues) || kinds(conflict)["model.safetensors"] != "model" {
		t.Fatalf("conflict: %v %v", kinds(conflict), issues)
	}
	warned := false
	for _, i := range issues {
		warned = warned || (i.Severity == "warning" && strings.Contains(i.Message, `declare kinds "model", "dataset" for one artifact; kept "model"`))
	}
	if !warned {
		t.Errorf("no warning for the kind conflict: %v", issues)
	}
	// The existing graph is never modified.
	if kinds(plain)["model.safetensors"] != DefaultKind {
		t.Error("ToGraphWith modified its input")
	}
}
