// Package facet builds the originTrace_digest OpenLineage dataset facet for
// files, from one safe read of each (package filedigest).
//
// Specifications (checked 2026-12-03):
//
//	OpenLineage BaseFacet / DatasetFacet  https://openlineage.io/spec/2-0-2/OpenLineage.json
//	                                      (OpenLineage main at 7c35f47fd95a): _producer and
//	                                      _schemaURL are required, both URIs
//	originTrace_digest 1-0-0              docs/facets/originTrace_digest/1-0-0.json
//	in-toto DigestSet                     https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md
package facet

import (
	"fmt"

	"github.com/Vdtry-06/origin-trace/pkg/filedigest"
)

// Name is the facet's key in a dataset's facets.
const Name = "originTrace_digest"

// SchemaURL is the facet's _schemaURL: a JSON Pointer into the versioned
// schema, which is never edited after release. The Python helper
// (integrations/python/origin_trace_facet.py) uses the same value; a test
// compares the two.
const SchemaURL = "https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest/1-0-0.json#/$defs/OriginTraceDigestDatasetFacet"

// Repository is the base of the facet's _producer.
const Repository = "https://github.com/Vdtry-06/origin-trace"

// Digest is the originTrace_digest facet of one file.
type Digest struct {
	Producer  string `json:"_producer"`
	SchemaURL string `json:"_schemaURL"`
	SHA256    string `json:"sha256"`
}

// Producer returns the _producer of an origin-trace build: the repository at
// the release tag for a release (version "v0.15.0"); otherwise at the commit
// it was built from (revision, the vcs.revision of its build info), when that
// is a git object ID; otherwise the repository itself.
func Producer(version, revision string) string {
	if len(version) > 1 && version[0] == 'v' && version[1] >= '0' && version[1] <= '9' {
		return Repository + "/tree/" + version
	}
	if isObjectID(revision) {
		return Repository + "/tree/" + revision
	}
	return Repository
}

// isObjectID reports a git object ID: 40 or 64 lowercase hex digits.
func isObjectID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ForFiles returns, for each path, the dataset facets {"originTrace_digest":
// ...} computed from one read of the file. A path given twice is an error.
func ForFiles(paths []string, producer string, opt filedigest.Options) (map[string]map[string]Digest, error) {
	out := make(map[string]map[string]Digest, len(paths))
	for _, p := range paths {
		if _, dup := out[p]; dup {
			return nil, fmt.Errorf("%s is given twice", p)
		}
		d, err := filedigest.Sum(p, opt)
		if err != nil {
			return nil, err
		}
		out[p] = map[string]Digest{Name: {Producer: producer, SchemaURL: SchemaURL, SHA256: d.SHA256}}
	}
	return out, nil
}
