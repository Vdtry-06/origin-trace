package lineage

import (
	"fmt"
	"slices"
	"strings"
)

// Resolver finds the artifact an influence report names. import influence
// and verify both use it, so a measurement is checked against the edge it
// was imported onto. The first step that finds something decides:
//
//   - a full digest (FullDigest) is the artifact that has it among its
//     digests. When none has it, it is the artifact whose ID is that text,
//     if that artifact has no digests; it is never one known by other
//     digests, nor a name;
//   - any other text is an ID;
//   - else a version (series@version), or an ID the artifact had before;
//   - else the OpenLineage namespace/name of a file, or of a version of one,
//     that a record gave the artifact, when that text alone also gives its
//     uri (recordedPlace);
//   - else a digest of another length than its algorithm's, as an artifact
//     has it. When an ID or a name found another artifact, that is an error.
//
// Two artifacts in one step are an error: nothing is chosen. So is a text
// that is only a name a record gave: any record can give any artifact that
// name, and the measurement would go where the record says. So is a text
// that is not an ID and that a record gave another artifact as a name.
type Resolver struct {
	artifacts []Artifact
	byID      map[string]int
	byDigest  map[string][]int
	byName    map[string][]int // versions, earlier IDs
	byRecord  map[string][]int // every other name
}

// NewResolver returns a Resolver for artifacts. It reads them once and keeps
// the slice; a change to their IDs, digests or names is not seen.
func NewResolver(artifacts []Artifact) *Resolver {
	r := &Resolver{artifacts: artifacts, byID: make(map[string]int, len(artifacts)), byDigest: map[string][]int{}, byName: map[string][]int{}, byRecord: map[string][]int{}}
	add := func(m map[string][]int, k string, i int) {
		if l := m[k]; len(l) == 0 || l[len(l)-1] != i { // i only grows
			m[k] = append(l, i)
		}
	}
	for i, a := range artifacts {
		r.byID[a.ID] = i
		for alg, hex := range a.Digests {
			if d, ok := hexDigest(alg + ":" + hex); ok {
				add(r.byDigest, d, i)
			}
		}
		for _, ms := range a.Series {
			if ms.Version != "" {
				add(r.byName, ms.Ref(), i)
			}
		}
		for _, n := range a.Names {
			if n.Source == SourceID || n.Source == SourceGraphV0 && n.Basis == BasisName {
				add(r.byName, n.Name, i)
			} else {
				add(r.byRecord, n.Name, i)
			}
		}
	}
	return r
}

// placeText returns the uri of the file that text, an OpenLineage
// namespace/name with "@version" for a version, spells: "file//d/x" for
// file:///d/x, or "hdfs://h:8020//d/x" for hdfs://h:8020/d/x. It is "" for any
// other text. s3://b//k is the object with key "/k", although an event that
// names that key is imported as the place s3://b/k. A text with a character
// that a uri encodes, or with "%", is not read: "a b" and "a%20b" are two
// names, and one uri.
func placeText(text string) string {
	s := ""
	if path, ok := strings.CutPrefix(text, "file//"); ok {
		s = "file:///" + path
	} else if rest, ok := strings.CutPrefix(text, "hdfs://"); ok {
		// The name is a path, which starts with "/"; hdfs has no empty names.
		if host, path, ok := strings.Cut(rest, "//"); ok && !strings.Contains(host, "/") {
			s = "hdfs://" + host + "/" + path
		}
	}
	if u, err := NormalizeURI(s); err != nil || u != s || strings.Contains(s, "%") {
		return ""
	}
	return s
}

// recordedPlace returns the artifact that text names as OpenLineage names a
// file, or a version of one: the only one that a record gave that name, when
// the text alone also gives its uri (placeText). A record alone could give
// the name to anything; the text alone would accept a report that releases
// before v0.27.3 refuse.
func (r *Resolver) recordedPlace(text string) []int {
	u := placeText(text)
	l := r.byRecord[text]
	if u == "" || len(l) != 1 {
		return nil
	}
	if i, ok := r.byID[u]; ok && i == l[0] {
		return l
	}
	if v := r.byName[u]; len(v) == 1 && v[0] == l[0] {
		return l
	}
	return nil
}

// Find returns the index of the artifact text names. digest is the
// normalized digest when that is how it was found, else "".
func (r *Resolver) Find(text string) (i int, digest string, err error) {
	byID, isID := r.byID[text]
	if d, ok := FullDigest(text); ok {
		switch l := r.byDigest[d]; {
		case len(l) == 1:
			return l[0], d, nil
		case len(l) > 1:
			return 0, "", fmt.Errorf("%q is the digest of several artifacts (%s)", text, r.ids(l))
		case isID && len(r.artifacts[byID].Digests) == 0:
			return byID, "", nil
		case isID:
			return 0, "", fmt.Errorf("%q matches no artifact digest: it is the ID of an artifact with other digests", text)
		}
		return 0, "", fmt.Errorf("%q matches no artifact digest", text)
	}
	var other []int
	d, ok := hexDigest(text)
	if ok {
		other = r.byDigest[d]
	}
	named := r.byName[text]
	switch {
	case isID:
		named = []int{byID}
	case len(named) == 0 && len(other) == 0:
		named = r.recordedPlace(text)
	default:
		// A name a record gave finds nothing, but one that another artifact
		// has keeps the text ambiguous, as in releases before v0.27.3.
		named = union(named, r.byRecord[text])
	}
	switch {
	case len(named) > 1:
		return 0, "", fmt.Errorf("%q names several artifacts (%s)", text, r.ids(named))
	case len(other) > 1:
		return 0, "", fmt.Errorf("%q is the digest of several artifacts (%s)", text, r.ids(other))
	case len(named) == 1 && len(other) == 1 && named[0] != other[0]:
		return 0, "", fmt.Errorf("%q is the ID or a name of %s and the digest of %s", text, r.ids(named), r.ids(other))
	case len(other) == 1:
		return other[0], d, nil
	case len(named) == 1:
		return named[0], "", nil
	}
	if l := r.byRecord[text]; len(l) > 0 {
		return 0, "", fmt.Errorf("%q is only a name that a record gave %s: use its full digest or its ID", text, r.ids(l))
	}
	return 0, "", fmt.Errorf("%q matches no artifact ID or digest", text)
}

// union returns the indexes in a or b, in ascending order.
func union(a, b []int) []int {
	l := slices.Concat(a, b)
	slices.Sort(l)
	return slices.Compact(l)
}

func (r *Resolver) ids(l []int) string {
	ids := make([]string, len(l))
	for k, i := range l {
		ids[k] = r.artifacts[i].ID
	}
	return strings.Join(ids, ", ")
}
