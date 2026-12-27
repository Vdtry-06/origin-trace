package importreport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func valid() map[string]any {
	return map[string]any{
		"schema": Schema, "tool_version": "v0.19.0", "format": "openlineage", "outcome": "ok",
		"graph": map[string]any{"before": NoGraph, "after": digestA},
		"files": 1, "records_read": 2,
		"runs":           map[string]any{"total": 1, "complete": 1, "failed": 0, "skipped": 0, "static_events": 0},
		"artifacts":      map[string]any{"before": 0, "after": 2, "created": 2},
		"edges":          map[string]any{"before": 0, "after": 1, "created": 1, "existing_with_new_evidence": 0},
		"evidence_added": 1, "verification": map[string]any{},
		"skipped":  map[string]any{"openlineage_run_failed": 1},
		"warnings": map[string]any{"joined_by_uri": 2}, "errors": map[string]any{},
	}
}

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// validV1 is valid() as a release before v0.24.0 wrote it: schema v1, no
// graph digests.
func validV1() map[string]any {
	m := valid()
	m["schema"] = SchemaV1
	delete(m, "graph")
	return m
}

func encode(t *testing.T, m map[string]any) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

func TestReadValid(t *testing.T) {
	r, err := Read(encode(t, valid()))
	if err != nil {
		t.Fatal(err)
	}
	if r.Skipped["openlineage_run_failed"] != 1 || r.Runs == nil || r.Runs.Total != 1 {
		t.Errorf("read %+v", r)
	}
}

// TestReadNewerCodes: codes and statuses are open lists, as in the schema:
// a report with ones this release does not know, from a newer release, is
// read.
func TestReadNewerCodes(t *testing.T) {
	m := valid()
	m["skipped"] = map[string]any{"openlineage_run_failed": 1, "a_newer_code": 2}
	m["warnings"] = map[string]any{"another_newer_code_2": 1}
	m["verification"] = map[string]any{"a_newer_status": 1}
	r, err := Read(encode(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if r.Skipped["a_newer_code"] != 2 || r.Warnings["another_newer_code_2"] != 1 || r.Verification["a_newer_status"] != 1 {
		t.Errorf("read %+v", r)
	}
}

// TestReadRefuses: anything outside the schema is refused, and the error
// never quotes the report.
func TestReadRefuses(t *testing.T) {
	const secret = "zzsecret42value"
	cases := map[string]func(m map[string]any){
		"unknown field":            func(m map[string]any) { m[secret] = 1 },
		"other schema":             func(m map[string]any) { m["schema"] = "something/else/v1" },
		"newer schema":             func(m map[string]any) { m["schema"] = "origin-trace/import-report/v3" },
		"v2 without digests":       func(m map[string]any) { delete(m, "graph") },
		"malformed before":         func(m map[string]any) { m["graph"] = map[string]any{"before": secret} },
		"malformed after":          func(m map[string]any) { m["graph"] = map[string]any{"after": "sha256:" + secret} },
		"after none":               func(m map[string]any) { m["graph"] = map[string]any{"after": NoGraph} },
		"upper-case digest":        func(m map[string]any) { m["graph"] = map[string]any{"after": strings.ToUpper(digestA)} },
		"unknown graph field":      func(m map[string]any) { m["graph"] = map[string]any{secret: digestA} },
		"unknown format":           func(m map[string]any) { m["format"] = secret },
		"unknown outcome":          func(m map[string]any) { m["outcome"] = secret },
		"error kind without error": func(m map[string]any) { m["error_kind"] = ErrParse },
		"error without kind":       func(m map[string]any) { m["outcome"] = Error },
		"unknown error kind":       func(m map[string]any) { m["outcome"], m["error_kind"] = Error, secret },
		"malformed skip code":      func(m map[string]any) { m["skipped"] = map[string]any{secret + "-X": 1} },
		"malformed warning code":   func(m map[string]any) { m["warnings"] = map[string]any{secret + "-X": 1} },
		"malformed error code":     func(m map[string]any) { m["errors"] = map[string]any{"Code " + secret: 1} },
		"malformed status":         func(m map[string]any) { m["verification"] = map[string]any{secret + ".": 1} },
		"negative count":           func(m map[string]any) { m["files"] = -1 },
		"negative code count":      func(m map[string]any) { m["warnings"] = map[string]any{"joined_by_uri": -1} },
		"negative run count":       func(m map[string]any) { m["runs"] = map[string]any{"total": -1} },
		"missing counts":           func(m map[string]any) { delete(m, "skipped") },
		"string for a count":       func(m map[string]any) { m["files"] = secret },
	}
	for name, change := range cases {
		m := valid()
		change(m)
		_, err := Read(encode(t, m))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error quotes the report: %v", name, err)
		}
	}
	for name, body := range map[string]string{"not JSON": secret, "two values": `{} {}`, "empty": ""} {
		if _, err := Read(strings.NewReader(body)); err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// TestReadV1: a report from a release before v0.24.0 is read, with no
// graph digests; one that has them, or a format only v2 has, is refused.
func TestReadV1(t *testing.T) {
	r, err := Read(encode(t, validV1()))
	if err != nil {
		t.Fatal(err)
	}
	if r.Graph != nil || r.Schema != SchemaV1 {
		t.Errorf("v1 read as %+v", r)
	}
	m := validV1()
	m["graph"] = map[string]any{"after": digestA}
	if _, err := Read(encode(t, m)); err == nil {
		t.Error("v1 with graph digests accepted")
	}
	for _, f := range []string{FormatMigrate, FormatKeyless} {
		m := validV1()
		m["format"] = f
		if _, err := Read(encode(t, m)); err == nil {
			t.Errorf("v1 of format %s accepted", f)
		}
		m = valid()
		m["format"] = f
		if _, err := Read(encode(t, m)); err != nil {
			t.Errorf("v2 of format %s: %v", f, err)
		}
	}
}

// TestReadNewer: a field or a schema version this release does not know
// is from a newer release, and the error says to upgrade, as for a graph,
// without quoting the report.
func TestReadNewer(t *testing.T) {
	const secret = "zzsecret42value"
	for name, change := range map[string]func(m map[string]any){
		"field":  func(m map[string]any) { m[secret] = 1 },
		"schema": func(m map[string]any) { m["schema"] = "origin-trace/import-report/v3" + secret },
	} {
		m := valid()
		change(m)
		_, err := Read(encode(t, m))
		if err == nil || !strings.Contains(err.Error(), lineage.NewerHint) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := valid()
	m["schema"] = "something/else/v1"
	if _, err := Read(encode(t, m)); err == nil || strings.Contains(err.Error(), lineage.NewerHint) {
		t.Errorf("not a report: %v", err)
	}
}

// TestRoundTrip: what Write writes, Read reads back unchanged.
func TestRoundTrip(t *testing.T) {
	r := New("intoto", "v0.19.0")
	r.Files, r.RecordsRead = 2, 3
	r.AddVerification(lineage.SignatureValid)
	r.AddVerification("made-up")
	r.AddIssues([]lineage.Issue{{Severity: "warning", Code: lineage.CodeNotProvenance}})
	r.Fail(ErrInvalidGraph)
	r.Graph.Before = digestB
	var b bytes.Buffer
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	got, err := Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ErrorKind != ErrInvalidGraph || got.Verification["valid"] != 1 || got.Verification["other"] != 1 ||
		got.Skipped[string(lineage.CodeNotProvenance)] != 1 || got.Graph == nil || *got.Graph != (Graph{Before: digestB}) {
		t.Errorf("round trip: %+v", got)
	}
}

// TestAddIssues: skips, warnings and errors are counted apart, by code;
// an issue without a code never shows its message.
func TestAddIssues(t *testing.T) {
	r := New("openlineage", "dev")
	r.AddIssues([]lineage.Issue{
		{Severity: "warning", Message: "skipped: run ended FAIL", Code: lineage.CodeOLRunFailed},
		{Severity: "warning", Message: "x joined to y", Code: lineage.CodeJoinedByURI},
		{Severity: "error", Message: "cycle", Code: lineage.CodeCycle},
		{Severity: "error", Message: "a skip code at error severity", Code: lineage.CodeInvalidArtifact},
		{Severity: "warning", Message: "secret-id-without-code"},
		{Severity: "warning", Message: "made-up code", Code: "secret-id"},
	})
	want := map[string]map[string]int{
		"skipped":  {"openlineage_run_failed": 1},
		"warnings": {"joined_by_uri": 1, "graph_validation": 2},
		"errors":   {"cycle": 1, "invalid_artifact": 1},
	}
	got := map[string]map[string]int{"skipped": r.Skipped, "warnings": r.Warnings, "errors": r.Errors}
	for k, w := range want {
		if !mapsEqual(got[k], w) {
			t.Errorf("%s = %v, want %v", k, got[k], w)
		}
	}
}

func mapsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestCompare: created artifacts and edges, and existing edges that gained
// evidence.
func TestCompare(t *testing.T) {
	ev := lineage.Evidence{Type: lineage.Declared}
	before := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "a"}, {ID: "b"}},
		Edges:     []lineage.Edge{{From: "a", To: "b", Relation: "r", Evidence: []lineage.Evidence{ev}}},
	}
	after := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "a"}, {ID: "b"}, {ID: "c"}},
		Edges: []lineage.Edge{
			{From: "a", To: "b", Relation: "r", Evidence: []lineage.Evidence{ev, ev}},
			{From: "b", To: "c", Relation: "r", Evidence: []lineage.Evidence{ev, ev, ev}},
		},
	}
	r := New("intoto", "dev")
	r.Compare(before, after)
	if r.Artifacts != (Artifacts{2, 3, 1}) || r.Edges != (Edges{Before: 1, After: 2, Created: 1, ExistingWithNewEvidence: 1}) || r.EvidenceAdded != 4 {
		t.Errorf("compare: %+v %+v %d", r.Artifacts, r.Edges, r.EvidenceAdded)
	}
	r = New("intoto", "dev")
	r.Compare(nil, after)
	if r.Artifacts != (Artifacts{0, 3, 3}) || r.Edges != (Edges{After: 2, Created: 2}) || r.EvidenceAdded != 5 {
		t.Errorf("compare from nothing: %+v %+v %d", r.Artifacts, r.Edges, r.EvidenceAdded)
	}
}
