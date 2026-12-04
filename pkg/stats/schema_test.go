package stats

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const schemaFile = "../../docs/schemas/stats-v1.json"

// TestSchemaLists: the schema's code and metric lists are the package's.
func TestSchemaLists(t *testing.T) {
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
		Properties struct {
			Coverage struct {
				PropertyNames struct {
					Enum []string `json:"enum"`
				} `json:"propertyNames"`
			} `json:"coverage"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, c := range lineage.IssueCodes() {
		codes = append(codes, string(c))
	}
	codes = append(codes, "other")
	if !reflect.DeepEqual(s.Defs.Code.Enum, codes) {
		t.Errorf("schema codes %v\nwant %v", s.Defs.Code.Enum, codes)
	}
	got, want := append([]string(nil), s.Properties.Coverage.PropertyNames.Enum...), append([]string(nil), metrics...)
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("schema metrics %v, want %v", got, want)
	}
}

// TestOutputMatchesSchema: with and without import reports.
func TestOutputMatchesSchema(t *testing.T) {
	schema, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	ix := index(t, graph())
	r := importreport.New("openlineage", "dev")
	r.Skipped["openlineage_run_failed"] = 1
	f := importreport.New("intoto", "dev")
	f.Fail(importreport.ErrParse)
	for i, reports := range [][]*importreport.Report{nil, {}, {r, f}} {
		var b bytes.Buffer
		if err := Compute(ix, nil, reports, "dev").Write(&b); err != nil {
			t.Fatal(err)
		}
		if err := schemacheck.Validate(schema, b.Bytes()); err != nil {
			t.Errorf("case %d: %v\n%s", i, err, b.String())
		}
	}
	empty := index(t, &lineage.Graph{Version: "origin-trace/v0"})
	var b bytes.Buffer
	Compute(empty, nil, nil, "dev").Write(&b)
	if err := schemacheck.Validate(schema, b.Bytes()); err != nil {
		t.Errorf("empty graph: %v\n%s", err, b.String())
	}
}
