//go:build !goexperiment.jsonv2

package lineage

import (
	"bytes"
	"encoding/json"
)

const decodesInPlace = false

// decodeGraph decodes the first JSON value of b into g and refuses unknown
// fields. This is the build without encoding/json/v2
// (GOEXPERIMENT=nojsonv2); decode.go has the usual one.
func decodeGraph(b []byte, g *Graph) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(g)
}
