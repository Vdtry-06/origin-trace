package stats

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

const schemaFile = "../../docs/schemas/stats-v1.json"

const openPattern = "^[a-z0-9_]+$"

// TestSchemaLists: issue codes, coverage metrics and verification statuses
// are open lists in the schema, so that the output of a newer release still
// validates. Every value this release writes matches the pattern, and each
// metric is in the table of docs/coverage.md (codes are checked against
// docs/importing.md by TestIssueCodeDocs).
func TestSchemaLists(t *testing.T) {
	b, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	type open struct {
		Pattern string `json:"pattern"`
		Enum    []any  `json:"enum"`
	}
	var s struct {
		Defs struct {
			Code open `json:"code"`
		} `json:"$defs"`
		Properties struct {
			Coverage struct {
				PropertyNames open `json:"propertyNames"`
			} `json:"coverage"`
			Evidence struct {
				Properties struct {
					ByVerification struct {
						PropertyNames open `json:"propertyNames"`
					} `json:"by_verification"`
				} `json:"properties"`
			} `json:"evidence"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]open{"code": s.Defs.Code, "coverage": s.Properties.Coverage.PropertyNames,
		"by_verification": s.Properties.Evidence.Properties.ByVerification.PropertyNames} {
		if o.Pattern != openPattern || o.Enum != nil {
			t.Errorf("%s: %+v, want pattern %s", name, o, openPattern)
		}
	}
	re := regexp.MustCompile(openPattern)
	values := []string{"other"}
	for _, c := range lineage.IssueCodes() {
		values = append(values, string(c))
	}
	for _, v := range importreport.Verifications() {
		values = append(values, string(v))
	}
	values = append(values, metrics...)
	for _, v := range values {
		if !re.MatchString(v) {
			t.Errorf("%q does not match %s", v, openPattern)
		}
	}
	doc, err := os.ReadFile("../../docs/coverage.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range metrics {
		if !strings.Contains(string(doc), "\n| `"+m+"` |") {
			t.Errorf("metric %s is not in the table of docs/coverage.md", m)
		}
	}

	// Output with a code and a metric this release does not know validates.
	var out map[string]any
	var buf bytes.Buffer
	if err := Compute(index(t, graph()), nil, nil, "dev").Write(&buf); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	cov := out["coverage"].(map[string]any)
	for k := range cov {
		cov["a_newer_metric"] = cov[k]
		break
	}
	newer, _ := json.Marshal(out)
	if err := schemacheck.Validate(b, newer); err != nil {
		t.Errorf("a newer metric is refused: %v", err)
	}
	cov["Not-A-Metric"] = cov["a_newer_metric"]
	bad, _ := json.Marshal(out)
	if schemacheck.Validate(b, bad) == nil {
		t.Error("a metric outside the pattern is accepted")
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
