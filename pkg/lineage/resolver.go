package lineage

import (
	"fmt"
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
//   - else a version (series@version), an ID the artifact had before, or the
//     OpenLineage namespace/name of a place, or of a version of one, without
//     digests, when that text alone gives its uri (spellsPlace);
//   - else a digest of another length than its algorithm's, as an artifact
//     has it. When an ID or a name found another artifact, that is an error.
//
// Two artifacts in one step are an error: nothing is chosen. So is a text
// that is only a name a record gave: any record can give any artifact that
// name, and the measurement would go where the record says.
type Resolver struct {
	artifacts []Artifact
	byID      map[string]int
	byDigest  map[string][]int
	byName    map[string][]int // versions, earlier IDs, OpenLineage names of places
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
			// On content, an OpenLineage name is only what a record says the
			// content is; on a place, it is what the ID was made from.
			if n.Source == SourceID || n.Source == SourceGraphV0 && n.Basis == BasisName || n.Source == SourceOpenLineage && len(a.Digests) == 0 && spellsPlace(a, n.Name) {
				add(r.byName, n.Name, i)
			} else {
				add(r.byRecord, n.Name, i)
			}
		}
	}
	return r
}

// spellsPlace reports whether text, an OpenLineage namespace/name with
// "@version" for a version, is another spelling of the uri of place a, or
// of the place a is a version of. It reads the text alone, so no record can
// make a text name another place: s3://b//k is the object with key "/k",
// although an event that names that key is imported as the place s3://b/k.
func spellsPlace(a Artifact, text string) bool {
	uri := func(s string) string {
		if path, ok := strings.CutPrefix(s, "file/"); ok { // namespace "file", name = path
			s = "file://" + path
		}
		u, err := NormalizeURI(s)
		if err != nil {
			return ""
		}
		return u
	}
	if u := uri(text); u != "" && (u == a.ID || u == a.URI) {
		return true
	}
	for _, m := range a.Series {
		if m.Version == "" {
			continue
		}
		if place, ok := strings.CutSuffix(text, "@"+m.Version); ok && m.Series != "" && uri(place) == m.Series {
			return true
		}
	}
	return false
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
	if isID {
		named = []int{byID}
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

func (r *Resolver) ids(l []int) string {
	ids := make([]string, len(l))
	for k, i := range l {
		ids[k] = r.artifacts[i].ID
	}
	return strings.Join(ids, ", ")
}
