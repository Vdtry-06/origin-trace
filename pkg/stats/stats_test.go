package stats

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func index(t *testing.T, g *lineage.Graph) *lineage.Index {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix
}

func graph() *lineage.Graph {
	return &lineage.Graph{
		Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "s3://secret-bucket/x", Kind: "dataset"},
			{ID: "sha256:aaaa", Kind: "payments-model-secret", Digests: lineage.DigestSet("sha256:aaaa")},
			{ID: "m", Kind: "model", URI: "u", Names: []lineage.Name{{Name: "d", Basis: "uri", Source: "openlineage", URI: "u"}, {Name: "d", Basis: "uri", Source: "secret-src", URI: "u"}}},
		},
		Edges: []lineage.Edge{
			{From: "s3://secret-bucket/x", To: "m", Relation: "airflow://secret-host/secret.job",
				Evidence: []lineage.Evidence{{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "secret-ref"}}},
			{From: "sha256:aaaa", To: "m", Relation: "built_from",
				Evidence: []lineage.Evidence{{Type: lineage.Integrity, Verification: lineage.SignatureValid, FromDigest: "sha256:aaaa", Source: "secret.jsonl"}}},
		},
	}
}

// TestNamesOnlyFixedValues: kinds, relations and name-join sources outside
// the fixed lists are counted, never named.
func TestNamesOnlyFixedValues(t *testing.T) {
	s := Compute(index(t, graph()), nil, nil, "dev")
	var b bytes.Buffer
	if err := s.Write(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "secret") {
		t.Fatalf("output names an input value:\n%s", b.String())
	}
	if s.Artifacts.OtherKinds != (Other{1, 1}) || s.Artifacts.ByKind["model"] != 1 || s.Artifacts.ByKind["dataset"] != 1 {
		t.Errorf("kinds: %+v", s.Artifacts)
	}
	if s.Edges.OtherRelations != (Other{1, 1}) || s.Edges.ByRelation["built_from"] != 1 {
		t.Errorf("relations: %+v", s.Edges)
	}
	if s.NameJoins.Total != 2 || s.NameJoins.BySource["openlineage"] != 1 || s.NameJoins.BySource["other"] != 1 || s.NameJoins.Artifacts != 1 {
		t.Errorf("name joins: %+v", s.NameJoins)
	}
	if s.Evidence.BindsDigest != 1 || s.Evidence.WithSource != 1 || s.Evidence.ByVerification["valid"] != 1 {
		t.Errorf("evidence: %+v", s.Evidence)
	}
	if s.Verification != "stored" || s.GraphVersion != lineage.Version {
		t.Errorf("header: %+v", s)
	}
	if r, ok := s.Coverage["artifacts_without_digest"]; !ok || r != (Ratio{2, 3}) {
		t.Errorf("coverage: %+v", s.Coverage)
	}
	if len(s.Coverage) != len(metrics) {
		t.Errorf("coverage has %d metrics, want %d", len(s.Coverage), len(metrics))
	}
}

// TestImportNull: no reports gives null; reports, even none skipped, give
// sums.
func TestImportNull(t *testing.T) {
	ix := index(t, graph())
	var b bytes.Buffer
	Compute(ix, nil, nil, "dev").Write(&b)
	var out map[string]json.RawMessage
	json.Unmarshal(b.Bytes(), &out)
	if string(out["import"]) != "null" {
		t.Errorf("no reports: import = %s, want null", out["import"])
	}
	if s := Compute(ix, nil, []*importreport.Report{}, "dev"); s.Import == nil || s.Import.Reports != 0 {
		t.Errorf("empty list of reports: %+v", s.Import)
	}
	a := importreport.New("openlineage", "dev")
	a.RecordsRead = 3
	a.Skipped["openlineage_run_failed"] = 2
	b2 := importreport.New("intoto", "dev")
	b2.Fail(importreport.ErrParse)
	b2.Skipped["openlineage_run_failed"] = 1
	s := Compute(ix, nil, []*importreport.Report{a, b2}, "dev")
	im := s.Import
	if im.Reports != 2 || im.RecordsRead != 3 || im.Skipped["openlineage_run_failed"] != 3 ||
		im.ByFormat["intoto"] != 1 || im.Outcomes["error"] != 1 || im.ErrorKinds["parse"] != 1 {
		t.Errorf("sums: %+v", im)
	}
}

// TestNoNetwork: no package of this module that stats or import reports
// use imports a network or process package. (The standard library's
// crypto/x509 imports net for IP addresses; that opens no connection.)
func TestNoNetwork(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}} {{join .Imports \" \"}}",
		"github.com/Vdtry-06/origin-trace/pkg/stats", "github.com/Vdtry-06/origin-trace/pkg/importreport").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	forbidden := map[string]bool{"net": true, "net/http": true, "net/rpc": true, "net/smtp": true, "crypto/tls": true, "os/exec": true}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "github.com/Vdtry-06/origin-trace/") {
			continue
		}
		checked++
		for _, imp := range f[1:] {
			if forbidden[imp] {
				t.Errorf("%s imports %s", f[0], imp)
			}
		}
	}
	if checked < 2 {
		t.Errorf("checked %d packages of this module", checked)
	}
}

// TestGraphVersionReadFrom: a graph in format v0, converted when read, is
// reported in the format of the file.
func TestGraphVersionReadFrom(t *testing.T) {
	g, err := lineage.Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"a","kind":"dataset","digest":"sha256:aa","series":"s","version":"1"}],"edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := Compute(index(t, g), nil, nil, "dev")
	if s.GraphVersion != lineage.VersionV0 || s.Artifacts.WithDigest != 1 || s.Artifacts.WithVersion != 1 {
		t.Errorf("stats %+v", s)
	}
}

// TestNameJoinSources: a join read from format v0 counts as other (the
// record behind it is not known), and so does a table an in-toto build
// names; an OpenLineage join counts as openlineage.
// artifacts_from_graph_v0 is among the coverage counts.
func TestNameJoinSources(t *testing.T) {
	g, err := lineage.Parse([]byte(`{"version":"origin-trace/v0","artifacts":[` +
		`{"id":"a","kind":"dataset","digest":"sha256:aa","uri":"s3://b/a","name_joins":[{"source":"openlineage","dataset":"s3://b/a","uri":"s3://b/a"}]},` +
		`{"id":"postgres://h:5432/d.s.t","kind":"dataset","uri":"postgres://h:5432/d.s.t","name_joins":[{"source":"openlineage","dataset":"postgres://h:5432/d.s.t","uri":"postgres://h:5432/d.s.t"}]}],"edges":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	g.Artifacts[1].Names[0].Source = lineage.SourceInToto
	s := Compute(index(t, g), nil, nil, "dev")
	if s.NameJoins.Total != 2 || s.NameJoins.BySource["openlineage"] != 0 || s.NameJoins.BySource["other"] != 2 {
		t.Errorf("name joins %+v", s.NameJoins)
	}
	if c, ok := s.Coverage["artifacts_from_graph_v0"]; !ok || c.N != 1 || c.Total != 2 {
		t.Errorf("coverage %+v", s.Coverage)
	}
	g.Artifacts[0].Names[0].Source = lineage.SourceOpenLineage
	s = Compute(index(t, g), nil, nil, "dev")
	if s.NameJoins.BySource["openlineage"] != 1 || s.NameJoins.BySource["other"] != 1 {
		t.Errorf("name joins %+v", s.NameJoins)
	}
}
