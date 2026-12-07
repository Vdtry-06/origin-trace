package schemacheck

import "testing"

const schema = `{
  "$defs": {"code": {"enum": ["a", "b"]}},
  "type": "object",
  "properties": {
    "n": {"type": "integer", "minimum": 0},
    "s": {"const": "x"},
    "p": {"type": "string", "pattern": "^[a-z]+$"},
    "a": {"type": "array", "items": {"type": "number"}},
    "b": {"type": "boolean"},
    "m": {"type": "object", "propertyNames": {"$ref": "#/$defs/code"}, "additionalProperties": {"type": "integer"}},
    "o": {"oneOf": [{"type": "null"}, {"type": "object", "properties": {}, "additionalProperties": false}]}
  },
  "required": ["n"],
  "additionalProperties": false
}`

func TestValidate(t *testing.T) {
	for doc, ok := range map[string]bool{
		`{"n": 1}`: true,
		`{"n": 1, "s": "x", "m": {"a": 2}, "o": null}`: true,
		`{"n": 1, "o": {}}`:                            true,
		`{}`:                                           false,
		`{"n": -1}`:                                    false,
		`{"n": 1.5}`:                                   false,
		`{"n": "1"}`:                                   false,
		`{"n": 1, "s": "y"}`:                           false,
		`{"n": 1, "m": {"c": 1}}`:                      false,
		`{"n": 1, "m": {"a": "1"}}`:                    false,
		`{"n": 1, "extra": 1}`:                         false,
		`{"n": 1, "p": "abc"}`:                         true,
		`{"n": 1, "p": "aBc"}`:                         false,
		`{"n": 1, "p": 1}`:                             false,
		`{"n": 1, "a": [1, 2.5], "b": true}`:           true,
		`{"n": 1, "a": []}`:                            true,
		`{"n": 1, "a": [1, "x"]}`:                      false,
		`{"n": 1, "a": {}}`:                            false,
		`{"n": 1, "b": 0}`:                             false,
		`{"n": 1, "o": {"k": 1}}`:                      false,
		`{"n": 1, "o": 3}`:                             false,
	} {
		err := Validate([]byte(schema), []byte(doc))
		if (err == nil) != ok {
			t.Errorf("%s: err %v, want ok=%v", doc, err, ok)
		}
	}
}

func TestUnsupportedKeyword(t *testing.T) {
	if err := Validate([]byte(`{"maxLength": 3}`), []byte(`"x"`)); err == nil {
		t.Error("an unsupported keyword was ignored")
	}
}
