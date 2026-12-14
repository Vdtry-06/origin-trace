package lineage

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Graph format v1 groups what records say about content into clusters,
// whatever order the records come in. A record can say that content has a
// digest ("sha256:…"), or that a version of a dataset (series@version) holds
// some content. Every key a record gives for one thing is joined; joins are
// never undone, so the clusters are the connected components of every claim
// recorded, which do not depend on the order of the claims.
//
// A place that a record names without content (a dataset, a uri, a table
// without a version) is a key of its own, its name: it is never joined to a
// digest or a version by these keys, and is related to content only as a
// series that a version of it belongs to.

// VersionRef is one version of a series, as a record names it.
type VersionRef struct {
	Series  string `json:"series"`
	Version string `json:"version"`
}

// String is series@version.
func (v VersionRef) String() string { return v.Series + "@" + v.Version }

// Claim is what one record says about one thing: the digests it gives for
// it ("<alg>:<lowercase hex>", as AcceptedDigests returns them), the
// versions of series it names it as, and the names it gives a thing it
// names without content (a place). Every key of one claim is the same
// thing.
type Claim struct {
	Digests  []string
	Versions []VersionRef
	Names    []string
}

// Cluster is one thing as every claim together says it is.
type Cluster struct {
	// ID is "<alg>:<first 12 hex>" of the cluster's digest in the first
	// algorithm of AcceptedDigestAlgorithms that it has (else the first of
	// its digests); for a cluster without a digest, its smallest version
	// series@version; else its smallest name.
	ID string
	// Digests are every digest of the cluster, "<alg>:<hex>", sorted.
	Digests []string
	// Versions are every version the cluster is, sorted.
	Versions []VersionRef
	// Names are the names of the cluster, sorted.
	Names []string
}

// Assembly is the result of Assemble.
type Assembly struct {
	Clusters []Cluster // sorted by ID
	byKey    map[key]int
}

// key is one key of a claim: a digest ("<alg>:<hex>" in s), a version
// (series in s, version in v) or a name (in s). A struct, not a string with
// a prefix: making a key allocates nothing, and two versions whose
// series@version reads the same (a series or version with "@" in it) stay
// two keys.
type key struct {
	kind byte // keyDigest, keyVersion or keyName
	s, v string
}

const (
	keyDigest  = 'd'
	keyVersion = 'v'
	keyName    = 'n'
)

func compareKeys(x, y key) int {
	return cmp.Or(cmp.Compare(x.kind, y.kind), cmp.Compare(x.s, y.s), cmp.Compare(x.v, y.v))
}

// ByDigest returns the ID of the cluster with digest d ("<alg>:<hex>").
func (a *Assembly) ByDigest(d string) (string, bool) { return a.id(key{keyDigest, d, ""}) }

// ByVersion returns the ID of the cluster that is version v.
func (a *Assembly) ByVersion(v VersionRef) (string, bool) {
	return a.id(key{keyVersion, v.Series, v.Version})
}

// ByName returns the ID of the cluster with name n.
func (a *Assembly) ByName(n string) (string, bool) { return a.id(key{keyName, n, ""}) }

// Cluster returns the index in Clusters of the cluster of claim c, which
// must be one of the claims assembled and have a key.
func (a *Assembly) Cluster(c Claim) int {
	for _, k := range claimKeys(c, nil) {
		if i, ok := a.byKey[k]; ok {
			return i
		}
	}
	return -1
}

func (a *Assembly) id(k key) (string, bool) {
	i, ok := a.byKey[k]
	if !ok {
		return "", false
	}
	return a.Clusters[i].ID, true
}

// AssemblyError is a cluster that names two contents: two different
// digests in one algorithm. Every order of the claims gives the same error.
type AssemblyError struct {
	Algorithm string
	Digests   []string // the conflicting digests, sorted
	Versions  []VersionRef
}

func (e *AssemblyError) Error() string {
	var vs []string
	for _, v := range e.Versions {
		vs = append(vs, v.String())
	}
	msg := fmt.Sprintf("one thing has two %s digests (%s): two contents", e.Algorithm, strings.Join(e.Digests, ", "))
	if len(vs) > 0 {
		msg += fmt.Sprintf("; the records join them through %s", strings.Join(vs, ", "))
	}
	return msg
}

// Assemble joins the keys of every claim and returns the clusters. Two
// clusters with the same ID (digests that differ beyond their first 12 hex
// digits) and a cluster with two digests in one algorithm are errors; the
// error is the first in ID order, so it does not depend on the order of the
// claims either.
func Assemble(claims []Claim) (*Assembly, error) {
	n := 0
	for _, c := range claims {
		n += len(c.Digests) + len(c.Versions) + len(c.Names)
	}
	uf := make(map[key]key, n)
	var find func(key) key
	find = func(k key) key {
		p, ok := uf[k]
		if !ok {
			uf[k] = k
			return k
		}
		if p == k {
			return k
		}
		r := find(p)
		uf[k] = r
		return r
	}
	union := func(a, b key) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		// The smaller key is the root: any root works for the components,
		// and a fixed choice keeps the work the same in every order.
		if compareKeys(rb, ra) < 0 {
			ra, rb = rb, ra
		}
		uf[rb] = ra
	}
	var keys []key
	for _, c := range claims {
		keys = claimKeys(c, keys[:0])
		for _, k := range keys {
			find(k)
		}
		for _, k := range keys[min(1, len(keys)):] {
			union(keys[0], k)
		}
	}
	members := make(map[key][]key, len(uf))
	for k := range uf {
		r := find(k)
		members[r] = append(members[r], k)
	}
	out := &Assembly{Clusters: make([]Cluster, 0, len(members)), byKey: make(map[key]int, len(uf))}
	var errs []error
	for _, keys := range members {
		slices.SortFunc(keys, compareKeys)
		var cl Cluster
		for _, k := range keys {
			switch k.kind {
			case keyDigest:
				cl.Digests = append(cl.Digests, k.s)
			case keyVersion:
				cl.Versions = append(cl.Versions, VersionRef{Series: k.s, Version: k.v})
			default:
				cl.Names = append(cl.Names, k.s)
			}
		}
		slices.SortFunc(cl.Versions, func(x, y VersionRef) int {
			return cmp.Or(cmp.Compare(x.Series, y.Series), cmp.Compare(x.Version, y.Version))
		})
		byAlg := map[string][]string{}
		for _, d := range cl.Digests {
			alg, _, _ := strings.Cut(d, ":")
			byAlg[alg] = append(byAlg[alg], d)
		}
		for _, alg := range AcceptedDigestAlgorithms {
			if len(byAlg[alg]) > 1 {
				errs = append(errs, &AssemblyError{Algorithm: alg, Digests: byAlg[alg], Versions: cl.Versions})
				break
			}
		}
		cl.ID = clusterID(cl, byAlg)
		out.Clusters = append(out.Clusters, cl)
	}
	// Two clusters have the same ID only by error; their keys, which no two
	// clusters share, still order them the same way every time.
	slices.SortFunc(out.Clusters, func(x, y Cluster) int {
		return cmp.Or(cmp.Compare(x.ID, y.ID), slices.Compare(x.Digests, y.Digests), slices.Compare(x.Names, y.Names),
			slices.CompareFunc(x.Versions, y.Versions, func(a, b VersionRef) int { return cmp.Compare(a.String(), b.String()) }))
	})
	for i, cl := range out.Clusters {
		if i > 0 && out.Clusters[i-1].ID == cl.ID {
			errs = append(errs, fmt.Errorf("ID %q names two things: %s and %s", cl.ID,
				describeCluster(out.Clusters[i-1]), describeCluster(cl)))
		}
		for _, k := range claimKeys(Claim{Digests: cl.Digests, Versions: cl.Versions, Names: cl.Names}, keys[:0]) {
			out.byKey[k] = i
		}
	}
	if len(errs) > 0 {
		slices.SortFunc(errs, func(a, b error) int { return cmp.Compare(a.Error(), b.Error()) })
		return nil, errs[0]
	}
	return out, nil
}

// claimKeys appends the keys of c to keys: its digests, versions and
// names.
func claimKeys(c Claim, keys []key) []key {
	for _, d := range c.Digests {
		keys = append(keys, key{keyDigest, d, ""})
	}
	for _, v := range c.Versions {
		keys = append(keys, key{keyVersion, v.Series, v.Version})
	}
	for _, n := range c.Names {
		keys = append(keys, key{keyName, n, ""})
	}
	return keys
}

// clusterID is the ID of cl (see Cluster.ID).
func clusterID(cl Cluster, byAlg map[string][]string) string {
	for _, alg := range AcceptedDigestAlgorithms {
		if ds := byAlg[alg]; len(ds) > 0 {
			return DigestID(ds[0])
		}
	}
	switch {
	case len(cl.Digests) > 0:
		return DigestID(cl.Digests[0])
	case len(cl.Versions) > 0:
		return cl.Versions[0].String()
	}
	return cl.Names[0]
}

// DigestID is the ID content with digest d ("<alg>:<hex>") gets:
// "<alg>:<first 12 hex>".
func DigestID(d string) string {
	alg, hex, ok := strings.Cut(d, ":")
	if !ok {
		return d[:min(12, len(d))]
	}
	return alg + ":" + hex[:min(12, len(hex))]
}
