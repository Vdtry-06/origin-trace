//go:build goexperiment.jsonv2

package lineage

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
)

// decodesInPlace: see decodeGraph. The build without encoding/json/v2
// (decode_nojsonv2.go) copies the document instead.
const decodesInPlace = true

// decodeGraph decodes the first JSON value of b into g and refuses unknown
// fields, as a json.Decoder with DisallowUnknownFields does, but without that
// decoder's copy of the document: a jsontext.Decoder reads a bytes.Buffer in
// place. It does not change b, and g keeps no reference to it.
//
// Both refuse the same documents. The message can differ in the text it
// quotes, a broken \u escape or a character of several bytes in the wrong
// place: a json.Decoder cuts that text where its buffer ends, this never does.
func decodeGraph(b []byte, g *Graph) error {
	dec := jsontext.NewDecoder(bytes.NewBuffer(b), json.DefaultOptionsV1())
	err := jsonv2.UnmarshalDecode(dec, g, jsonv2.RejectUnknownMembers(true))
	if err != nil && err.Error() == "unexpected end of JSON input" {
		// What json.Decoder says of a document that is cut short.
		return io.ErrUnexpectedEOF
	}
	return err
}
