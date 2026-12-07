// Package schemacheck validates a JSON document against the subset of JSON
// Schema 2020-12 (https://json-schema.org/draft/2020-12/json-schema-validation,
// read 2026-12-04) that docs/schemas/import-report-v1.json, stats-v1.json and
// audit-report-v1.json use: type, const, enum, properties, required,
// additionalProperties, propertyNames, minimum, oneOf, pattern, items, and
// $ref to "#/$defs/...". Any other keyword
// is an error, so a schema cannot rely on one this package ignores. For tests.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

var keywords = map[string]bool{"$schema": true, "$id": true, "title": true, "description": true, "$defs": true,
	"type": true, "const": true, "enum": true, "properties": true, "required": true, "additionalProperties": true,
	"propertyNames": true, "minimum": true, "oneOf": true, "pattern": true, "items": true, "$ref": true}

// Validate checks doc against schema; both are JSON.
func Validate(schema, doc []byte) error {
	var s, d any
	if err := decode(schema, &s); err != nil {
		return fmt.Errorf("schema: %v", err)
	}
	if err := decode(doc, &d); err != nil {
		return fmt.Errorf("document: %v", err)
	}
	root, ok := s.(map[string]any)
	if !ok {
		return fmt.Errorf("schema is not an object")
	}
	return check(root, root, d, "$")
}

func decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

func check(root, s map[string]any, v any, at string) error {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !keywords[k] {
			return fmt.Errorf("%s: schema keyword %q not supported", at, k)
		}
	}
	if ref, ok := s["$ref"].(string); ok {
		name, found := strings.CutPrefix(ref, "#/$defs/")
		defs, _ := root["$defs"].(map[string]any)
		def, ok := defs[name].(map[string]any)
		if !found || !ok {
			return fmt.Errorf("%s: unknown $ref %s", at, ref)
		}
		return check(root, def, v, at)
	}
	if c, ok := s["const"]; ok && !equal(c, v) {
		return fmt.Errorf("%s: %v is not %v", at, v, c)
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || equal(x, v)
		}
		if !found {
			return fmt.Errorf("%s: %v is not in the enum", at, v)
		}
	}
	if p, ok := s["pattern"].(string); ok {
		// As in JSON Schema, the pattern is not anchored unless it says so,
		// and it applies to strings only.
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("%s: pattern %q: %v", at, p, err)
		}
		if str, isStr := v.(string); isStr && !re.MatchString(str) {
			return fmt.Errorf("%s: %q does not match %s", at, str, p)
		}
	}
	if t, ok := s["type"].(string); ok {
		if err := checkType(t, v, at); err != nil {
			return err
		}
	}
	if m, ok := s["minimum"]; ok {
		n, _ := v.(json.Number)
		x, _ := n.Float64()
		min, _ := m.(json.Number).Float64()
		if x < min {
			return fmt.Errorf("%s: %v is below %v", at, v, m)
		}
	}
	if one, ok := s["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range one {
			if check(root, sub.(map[string]any), v, at) == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: matches %d of oneOf", at, matches)
		}
	}
	if arr, isArr := v.([]any); isArr {
		if it, ok := s["items"].(map[string]any); ok {
			for i, x := range arr {
				if err := check(root, it, x, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	obj, isObj := v.(map[string]any)
	if !isObj {
		return nil
	}
	if req, ok := s["required"].([]any); ok {
		for _, r := range req {
			if _, ok := obj[r.(string)]; !ok {
				return fmt.Errorf("%s: missing %s", at, r)
			}
		}
	}
	props, _ := s["properties"].(map[string]any)
	names := make([]string, 0, len(obj))
	for k := range obj {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if pn, ok := s["propertyNames"].(map[string]any); ok {
			if err := check(root, pn, k, at+"."+k+"(name)"); err != nil {
				return err
			}
		}
		if p, ok := props[k].(map[string]any); ok {
			if err := check(root, p, obj[k], at+"."+k); err != nil {
				return err
			}
			continue
		}
		switch ap := s["additionalProperties"].(type) {
		case bool:
			if !ap {
				return fmt.Errorf("%s: property %s not allowed", at, k)
			}
		case map[string]any:
			if err := check(root, ap, obj[k], at+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkType(t string, v any, at string) error {
	ok := false
	switch t {
	case "object":
		_, ok = v.(map[string]any)
	case "string":
		_, ok = v.(string)
	case "null":
		ok = v == nil
	case "boolean":
		_, ok = v.(bool)
	case "array":
		_, ok = v.([]any)
	case "number":
		_, ok = v.(json.Number)
	case "integer":
		if n, isNum := v.(json.Number); isNum {
			f, err := n.Float64()
			ok = err == nil && f == math.Trunc(f) && !strings.ContainsAny(n.String(), ".eE")
		}
	default:
		return fmt.Errorf("%s: type %q not supported", at, t)
	}
	if !ok {
		return fmt.Errorf("%s: %v is not of type %s", at, v, t)
	}
	return nil
}

func equal(a, b any) bool {
	if x, ok := a.(json.Number); ok {
		y, ok := b.(json.Number)
		return ok && x.String() == y.String()
	}
	return reflect.DeepEqual(a, b)
}
