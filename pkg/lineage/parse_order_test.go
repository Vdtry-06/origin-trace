package lineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

// parseProbeFirst is Parse as it was: probe the version, then decode.
func parseProbeFirst(b []byte) (*Graph, error) {
	var probe struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &probe); err == nil && (probe.Version == VersionV0 || probe.Version == "") {
		return parseV0(b)
	}
	var g Graph
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("parse lineage: %w", UnknownField(err))
	}
	return &g, nil
}

func TestParseDecodesFirst(t *testing.T) {
	v1 := `{"version":"origin-trace/v1","artifacts":[{"id":"a","type":"dataset"}],"edges":[]}`
	v0 := `{"version":"origin-trace/v0","artifacts":[{"id":"a","type":"dataset"}],"edges":[]}`
	none := `{"artifacts":[{"id":"a","type":"dataset"}],"edges":[]}`
	docs := []string{v1, v0, none, "null", "{}", "[]", "", "{", `"x"`,
		v1 + " trailing", v0 + " trailing", none + " {}",
		`{"version":"origin-trace/v1","surprise":1}`, `{"version":"origin-trace/v0","surprise":1}`, `{"surprise":1}`,
		`{"version":"origin-trace/v9"}`, `{"Version":"origin-trace/v0"}`, `{"version":"origin-trace/v1","Version":""}`,
		`{"version":1}`, `{"version":"origin-trace/v1","artifacts":"no"}`}
	for _, d := range docs {
		g, err := Parse([]byte(d))
		wg, werr := parseProbeFirst([]byte(d))
		if fmt.Sprint(err) != fmt.Sprint(werr) || !reflect.DeepEqual(g, wg) {
			t.Errorf("%q: got %+v, %v; probing first gives %+v, %v", d, g, err, wg, werr)
		}
	}
}
