package trust

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse: parsing a trust root (JSON, PEM, DER keys) never panics, and an
// accepted root can be used to check a DSSE signature without panicking.
//
//	go test ./pkg/trust -run '^$' -fuzz FuzzParse -fuzztime 3m
func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.json"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Parse(b)
		if err != nil || r == nil {
			return
		}
		for _, k := range r.Keys {
			r.Verify("application/vnd.in-toto+json", b, []Signature{{KeyID: k.KeyID, Sig: "c2ln"}, {Sig: "!!not base64"}})
		}
	})
}
