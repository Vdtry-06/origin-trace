package importreport

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const schemaFile = "../../docs/schemas/import-report-v1.json"

// TestSchemaCodes: the schema lists exactly the issue codes, in order.
func TestSchemaCodes(t *testing.T) {
	b, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs struct {
			Code struct {
				Enum []string `json:"enum"`
			} `json:"code"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range lineage.IssueCodes() {
		want = append(want, string(c))
	}
	if !reflect.DeepEqual(s.Defs.Code.Enum, want) {
		t.Errorf("schema codes %v\nwant %v", s.Defs.Code.Enum, want)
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
	for i, r := range []*Report{ok, inf, failed, New("intoto", "dev")} {
		var b bytes.Buffer
		if err := r.Write(&b); err != nil {
			t.Fatal(err)
		}
		if err := schemacheck.Validate(schema, b.Bytes()); err != nil {
			t.Errorf("report %d: %v\n%s", i, err, b.String())
		}
	}
	// And the schema refuses what Read refuses.
	if err := schemacheck.Validate(schema, []byte(`{"schema":"origin-trace/import-report/v1","extra":1}`)); err == nil {
		t.Error("schema accepts an unknown field")
	}
}
