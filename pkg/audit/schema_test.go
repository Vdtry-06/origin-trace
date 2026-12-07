package audit

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/schemacheck"
)

const schemaFile = "../../docs/schemas/audit-report-v1.json"

// schemaOf builds the JSON Schema of Report from its Go types, as
// encoding/json writes them: every struct is a $def with no other
// properties allowed; a field without omitempty is required; a slice, map
// or pointer without omitempty may be null. The schema is generated so that
// it cannot miss a field; TestSchemaFile fails when the types change and
// docs/schemas/audit-report-v1.json was not regenerated, so a change of the
// JSON layout is always seen in review.
func schemaOf() map[string]any {
	defs := map[string]any{}
	// Types whose JSON is written by a method: the type it writes.
	as := map[reflect.Type]reflect.Type{reflect.TypeOf(Finding{}): reflect.TypeOf(findingJSON{})}
	textMarshaler := reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	var of func(t reflect.Type) map[string]any
	of = func(t reflect.Type) map[string]any {
		if w, ok := as[t]; ok {
			name := t.String()
			if _, done := defs[name]; !done {
				defs[name] = nil
				defs[name] = structSchema(w, of)
			}
			return map[string]any{"$ref": "#/$defs/" + name}
		}
		if t.Implements(textMarshaler) {
			return map[string]any{"type": "string"}
		}
		switch t.Kind() {
		case reflect.String:
			return map[string]any{"type": "string"}
		case reflect.Bool:
			return map[string]any{"type": "boolean"}
		case reflect.Int, reflect.Int64, reflect.Int32:
			return map[string]any{"type": "integer"}
		case reflect.Float64:
			return map[string]any{"type": "number"}
		case reflect.Pointer:
			return of(t.Elem())
		case reflect.Slice:
			return map[string]any{"type": "array", "items": of(t.Elem())}
		case reflect.Map:
			return map[string]any{"type": "object", "additionalProperties": of(t.Elem())}
		case reflect.Struct:
			if t.Name() == "" {
				return structSchema(t, of)
			}
			name := t.String()
			if _, done := defs[name]; !done {
				defs[name] = nil // recursion guard
				defs[name] = structSchema(t, of)
			}
			return map[string]any{"$ref": "#/$defs/" + name}
		}
		panic(fmt.Sprintf("schemaOf: %s is not handled", t))
	}
	root := structSchema(reflect.TypeOf(Report{}), of)
	props := root["properties"].(map[string]any)
	props["schema"] = map[string]any{"type": "string", "const": Schema}
	props["version"] = map[string]any{"type": "string", "const": Version, "description": "The name of the layout before schema; kept, unchanged."}
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["title"] = "origin-trace audit report"
	root["description"] = "The JSON of origin-trace audit -format json, schema " + Schema + ". Generated from the Go types by pkg/audit's TestSchemaFile; do not edit by hand. A release may add fields under the same schema name; a change that is not compatible gets a new name."
	root["$defs"] = defs
	return root
}

func structSchema(t reflect.Type, of func(reflect.Type) map[string]any) map[string]any {
	props := map[string]any{}
	required := []any{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		}
		s := of(f.Type)
		omit := strings.Contains(","+opts+",", ",omitempty,")
		if !omit {
			required = append(required, name)
			switch f.Type.Kind() {
			case reflect.Slice, reflect.Map, reflect.Pointer:
				s = map[string]any{"oneOf": []any{map[string]any{"type": "null"}, s}}
			}
		}
		props[name] = s
	}
	out := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func generatedSchema(t *testing.T) []byte {
	t.Helper()
	b, err := json.MarshalIndent(schemaOf(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// TestSchemaFile: docs/schemas/audit-report-v1.json is the schema of the
// Go types (go test ./pkg/audit -update rewrites it).
func TestSchemaFile(t *testing.T) {
	want := generatedSchema(t)
	if *update {
		if err := os.WriteFile(schemaFile, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is not the schema of the Go types: run go test ./pkg/audit -update and review the diff", schemaFile)
	}
}

// TestGoldenMatchesSchema: the golden JSON report validates, and the schema
// refuses a report with a field it does not list or without the schema
// name's field.
func TestGoldenMatchesSchema(t *testing.T) {
	schema := generatedSchema(t)
	doc, err := os.ReadFile("testdata/report.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.Validate(schema, doc); err != nil {
		t.Fatalf("testdata/report.json: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatal(err)
	}
	if m["schema"] != Schema || m["version"] != Version {
		t.Errorf("schema %v, version %v", m["schema"], m["version"])
	}
	for name, change := range map[string]func(){
		"unknown field":  func() { m["extra"] = 1 },
		"no schema":      func() { delete(m, "schema") },
		"string as bool": func() { m["settings"].(map[string]any)["reverify"] = "yes" },
	} {
		var c map[string]any
		json.Unmarshal(doc, &c)
		m = c
		change()
		b, _ := json.Marshal(m)
		if schemacheck.Validate(schema, b) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
