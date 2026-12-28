package lineage

import (
	"encoding/json"
	"fmt"
	"slices"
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

// digestHexLen is the length in hex digits of each accepted algorithm (git:
// SHA-1 or SHA-256 object IDs).
var digestHexLen = map[string][]int{
	"sha256": {64}, "sha512": {128}, "sha384": {96},
	"sha3_256": {64}, "sha3_384": {96}, "sha3_512": {128}, "sha512_256": {64},
	"gitCommit": {40, 64}, "gitTree": {40, 64}, "gitBlob": {40, 64}, "gitTag": {40, 64},
}

// DigestHexLengths returns the lengths in hex digits a digest of algorithm
// alg can have, nil when alg is not accepted.
func DigestHexLengths(alg string) []int { return slices.Clone(digestHexLen[alg]) }

// FullDigest reports whether s is a full digest, "<alg>:<hex>" with an
// accepted algorithm and exactly its length, and returns it with the hex in
// lower case. Algorithm names are case-sensitive, as in in-toto.
func FullDigest(s string) (string, bool) {
	d, ok := hexDigest(s)
	alg, hex, _ := strings.Cut(d, ":")
	if !ok || !slices.Contains(digestHexLen[alg], len(hex)) {
		return "", false
	}
	return d, true
}

// hexDigest is FullDigest for hex of any length: a graph may hold digests
// that are not of their algorithm's length.
func hexDigest(s string) (string, bool) {
	alg, hex, _ := strings.Cut(s, ":")
	hex = strings.ToLower(hex)
	if digestHexLen[alg] == nil || !isHex(hex) {
		return "", false
	}
	return alg + ":" + hex, true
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
