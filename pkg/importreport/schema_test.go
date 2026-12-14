package importreport

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const schemaFile = "../../docs/schemas/import-report-v2.json"

// openPattern is the pattern of open lists: issue codes and verification
// statuses. A newer release may add values.
const openPattern = "^[a-z0-9_]+$"

// TestSchemaCodes: codes and verification statuses are an open list. Every
// code and status this release writes matches the pattern (the docs table
// of codes is checked against pkg/lineage by TestIssueCodeDocs), and a
// report with a code or status this release does not know still validates.
func TestSchemaCodes(t *testing.T) {
	b, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs struct {
			Code struct {
				Pattern string `json:"pattern"`
				Enum    []any  `json:"enum"`
			} `json:"code"`
		} `json:"$defs"`
		Properties struct {
			Verification struct {
				PropertyNames struct {
					Pattern string `json:"pattern"`
					Enum    []any  `json:"enum"`
				} `json:"propertyNames"`
			} `json:"verification"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	v := s.Properties.Verification.PropertyNames
	if s.Defs.Code.Pattern != openPattern || s.Defs.Code.Enum != nil || v.Pattern != openPattern || v.Enum != nil {
		t.Fatalf("code %+v, verification %+v", s.Defs.Code, v)
	}
	re := regexp.MustCompile(openPattern)
	for _, c := range lineage.IssueCodes() {
		if !re.MatchString(string(c)) {
			t.Errorf("code %q does not match %s", c, openPattern)
		}
	}
	for _, v := range Verifications() {
		if !re.MatchString(string(v)) {
			t.Errorf("verification %q does not match %s", v, openPattern)
		}
	}

	r := New("openlineage", "dev")
	r.Skipped["a_code_from_a_newer_release"] = 1
	r.Verification["a_newer_status"] = 1
	var out bytes.Buffer
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.Validate(b, out.Bytes()); err != nil {
		t.Errorf("a newer code or status is refused: %v", err)
	}
	r = New("openlineage", "dev")
	r.Skipped["Not-A-Code"] = 1
	out.Reset()
	if err := r.Write(&out); err != nil {
		t.Fatal(err)
	}
	if schemacheck.Validate(b, out.Bytes()) == nil {
		t.Error("a code outside the pattern is accepted")
	}
}

// TestWriteMatchesSchema: reports of every shape validate.
func TestWriteMatchesSchema(t *testing.T) {
	schema, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	results := 3
	ok := New("openlineage", "v0.19.0")
	ok.Runs = &Runs{Total: 2, Complete: 1, Failed: 1}
	ok.AddIssues([]lineage.Issue{{Severity: "warning", Code: lineage.CodeOLRunFailed}, {Severity: "warning", Code: lineage.CodeJoinedByURI}})
	inf := New("influence", "dev")
	inf.Results = &results
	inf.AddVerification(lineage.Unsigned)
	inf.AddVerification("x")
	failed := New("intoto", "dev")
	failed.AddIssues([]lineage.Issue{{Severity: "error", Code: lineage.CodeCycle}})
	failed.Fail(ErrInvalidGraph)
	ok.Graph.Before, ok.Graph.After = NoGraph, Digest([]byte("{}"))
	failed.Graph.Before = Digest([]byte("x"))
	mig := New(FormatMigrate, "dev")
	mig.Graph.Before, mig.Graph.After = Digest([]byte("a")), Digest([]byte("b"))
	for i, r := range []*Report{ok, inf, failed, New("intoto", "dev"), mig, New(FormatKeyless, "dev")} {
		var b bytes.Buffer
		if err := r.Write(&b); err != nil {
			t.Fatal(err)
		}
		if err := schemacheck.Validate(schema, b.Bytes()); err != nil {
			t.Errorf("report %d: %v\n%s", i, err, b.String())
		}
	}
	// And the schema refuses what Read refuses.
	if err := schemacheck.Validate(schema, []byte(`{"schema":"origin-trace/import-report/v2","extra":1}`)); err == nil {
		t.Error("schema accepts an unknown field")
	}
	for _, g := range []string{`{"before":"sha256:AB"}`, `{"after":"none"}`, `{"x":1}`} {
		var b bytes.Buffer
		if err := New("intoto", "dev").Write(&b); err != nil {
			t.Fatal(err)
		}
		doc := strings.Replace(b.String(), `"graph": {}`, `"graph": `+g, 1)
		if doc == b.String() {
			t.Fatalf("no graph in %s", b.String())
		}
		if schemacheck.Validate(schema, []byte(doc)) == nil {
			t.Errorf("schema accepts graph %s", g)
		}
	}
}
