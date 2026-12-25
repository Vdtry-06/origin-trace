package lineage

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AcceptedDigestAlgorithms lists the digest algorithms origin-trace accepts
// when matching artifacts, in order of preference. in-toto DigestSet:
// "Consumers MUST only accept algorithms that they consider secure and MUST
// ignore unrecognized or unaccepted algorithms." md5 and plain sha1 are
// therefore ignored; git object IDs are accepted as immutable references.
var AcceptedDigestAlgorithms = []string{
	"sha256", "sha512", "sha384", "sha3_256", "sha3_384", "sha3_512", "sha512_256",
	"gitCommit", "gitTree", "gitBlob", "gitTag",
}

// AcceptedDigests returns the entries of a DigestSet whose algorithm is
// accepted, as "<alg>:<lowercase hex>" in order of preference. Other
// algorithms are ignored. A value that is not hex is an error.
func AcceptedDigests(ds map[string]string) ([]string, error) {
	var out []string
	for _, alg := range AcceptedDigestAlgorithms {
		v, ok := ds[alg]
		if !ok {
			continue
		}
		v = strings.ToLower(v)
		if !isHex(v) {
			return nil, fmt.Errorf("digest %s is not hex", alg)
		}
		out = append(out, alg+":"+v)
	}
	return out, nil
}

// FullDigest returns v as "<alg>:<lowercase hex>" when it is a complete
// digest of an accepted algorithm. A shortened one, such as an artifact ID,
// is not.
func FullDigest(v string) (string, bool) {
	alg, hex, ok := strings.Cut(v, ":")
	if !ok {
		return "", false
	}
	var full bool
	switch n := len(hex); alg {
	case "sha256", "sha3_256", "sha512_256":
		full = n == 64
	case "sha384", "sha3_384":
		full = n == 96
	case "sha512", "sha3_512":
		full = n == 128
	case "gitCommit", "gitTree", "gitBlob", "gitTag":
		full = n == 40 || n == 64
	}
	hex = strings.ToLower(hex)
	if !full || !isHex(hex) {
		return "", false
	}
	return alg + ":" + hex, true
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Clone returns a deep copy of g; nil gives an empty graph. The copy's
// version is set to Version when empty.
func (g *Graph) Clone() (*Graph, error) {
	out := &Graph{Version: Version}
	if g == nil {
		return out, nil
	}
	b, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return nil, err
	}
	if out.Version == "" {
		out.Version = Version
	}
	return out, nil
}
