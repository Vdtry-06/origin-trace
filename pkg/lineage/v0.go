package lineage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// VersionV0 is the graph format origin-trace wrote up to v0.21.0. Parse
// reads it and returns the graph in the current format (UpgradeV0).
const VersionV0 = "origin-trace/v0"

// artifactV0 is an artifact in format origin-trace/v0.
type artifactV0 struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	KindAssumed bool       `json:"kind_assumed,omitempty"`
	Name        string     `json:"name,omitempty"`
	Digest      string     `json:"digest,omitempty"`
	Version     string     `json:"version,omitempty"`
	Series      string     `json:"series,omitempty"`
	Aliases     []string   `json:"aliases,omitempty"`
	URI         string     `json:"uri,omitempty"`
	NameJoins   []NameJoin `json:"name_joins,omitempty"`
}

type graphV0 struct {
	Version   string       `json:"version"`
	Artifacts []artifactV0 `json:"artifacts"`
	Edges     []Edge       `json:"edges"`
	Policies  []Policy     `json:"policies,omitempty"`
}

// upgradeV0 returns g in the current format. Each artifact keeps its
// kind, name and uri, and its ID, except a place: format v0 gave a dataset
// at a uri (an OpenLineage file or object, without a digest or a version)
// the ID namespace/name, where format v1 gives it its normalized uri. Such
// a place, and each version of it without content (place@version), takes
// the ID format v1 gives it; the old ID stays a name of it (basis name,
// SourceGraphV0), and edges, series and policies follow. Content with a
// uri becomes a version of the place there, without a version (as import
// records it now); if its ID was that uri, it takes the ID of its digest. Its digest becomes its digest set; its version and
// series, and its aliases (the other versions with its content), become
// memberships; its name joins become names joined by URI. The format did
// not record the kind of record behind a version, an alias or a join:
// those carry SourceGraphV0. A version of an artifact with a digest has
// basis digest (an alias is one by definition), one without has basis
// name. FromV0 counts what carries these. An ID that the artifact's keys
// do not give (hand-written, or an OpenLineage dataset joined by its
// digest facet) is kept, and joins what names it, in either format (see
// Reassemble): it is not marked.
func upgradeV0(g graphV0) (*Graph, error) {
	// A graph without a version stays without one: Build warns about it.
	version := Version
	if g.Version == "" {
		version = ""
	}
	out := &Graph{Version: version, Edges: g.Edges, Policies: g.Policies, Artifacts: make([]Artifact, 0, len(g.Artifacts)),
		ReadFrom: VersionV0}
	ids := map[string]bool{}
	for _, a := range g.Artifacts {
		ids[a.ID] = true
	}
	aliasOf := map[string]string{}
	for _, a := range g.Artifacts {
		for _, al := range a.Aliases {
			switch {
			case ids[al]:
				return nil, fmt.Errorf("artifact %s: alias %q is also the ID of an artifact", a.ID, al)
			case aliasOf[al] != "":
				return nil, fmt.Errorf("artifact %s: alias %q is also an alias of %q", a.ID, al, aliasOf[al])
			}
			aliasOf[al] = a.ID
		}
	}
	// Places to rename: old ID -> uri, unless the uri is already an ID.
	place := map[string]string{}
	for _, a := range g.Artifacts {
		if a.Digest == "" && a.Version == "" && a.Series == "" && a.URI != "" && a.URI != a.ID && !ids[a.URI] {
			place[a.ID] = a.URI
		}
	}
	rename := map[string]string{}
	for old, uri := range place {
		rename[old] = uri
	}
	for _, a := range g.Artifacts {
		if uri, ok := place[a.Series]; ok && a.Digest == "" && a.Version != "" && a.ID == a.Series+"@"+a.Version && !ids[uri+"@"+a.Version] {
			rename[a.ID] = uri + "@" + a.Version
		}
	}
	// Content whose ID is its uri (a dataset v0.21 joined by its digest
	// facet) takes the ID of its digest, so that the uri can name the place
	// it is a version of.
	for _, a := range g.Artifacts {
		if _, _, ok := strings.Cut(a.Digest, ":"); ok && a.URI != "" && a.ID == a.URI && !ids[DigestID(a.Digest)] {
			rename[a.ID] = DigestID(a.Digest)
		}
	}
	seriesOf := func(s string) string {
		if uri, ok := place[s]; ok {
			return uri
		}
		return s
	}
	for _, a := range g.Artifacts {
		n := Artifact{ID: a.ID, Kind: a.Kind, KindAssumed: a.KindAssumed, Name: a.Name, URI: a.URI}
		if id, ok := rename[a.ID]; ok {
			n.ID = id
			n.Names = append(n.Names, Name{Name: a.ID, Basis: BasisName, Source: SourceGraphV0})
		}
		if a.Digest != "" {
			// A digest without an algorithm is kept under "": format v0
			// only warned about it, and so does Build.
			alg, v, ok := strings.Cut(a.Digest, ":")
			if !ok {
				alg, v = "", a.Digest
			}
			n.Digests = map[string]string{alg: v}
		}
		basis := BasisName
		if a.Digest != "" {
			basis = BasisDigest
		}
		if a.Series != "" || a.Version != "" {
			n.Series = append(n.Series, Membership{Series: seriesOf(a.Series), Version: a.Version, Basis: basis, Source: SourceGraphV0})
		}
		for _, al := range a.Aliases {
			v, ok := strings.CutPrefix(al, a.Series+"@")
			if !ok || a.Series == "" || v == "" {
				return nil, fmt.Errorf("artifact %s: alias %q is not a version of its series %q (series@version)", a.ID, al, a.Series)
			}
			n.Series = append(n.Series, Membership{Series: seriesOf(a.Series), Version: v, Basis: BasisDigest, Source: SourceGraphV0})
		}
		if a.Digest != "" && a.URI != "" && a.URI != a.Series && (!ids[a.URI] || a.URI == a.ID && n.ID != a.ID) {
			// Content at a uri is a version of the place there.
			n.Series = append(n.Series, Membership{Series: a.URI, Basis: BasisDigest, Source: SourceGraphV0})
		}
		for _, j := range a.NameJoins {
			// Format v0 wrote only "openlineage" here.
			n.Names = append(n.Names, Name{Name: j.Dataset, Basis: BasisURI, Source: SourceGraphV0, URI: j.URI})
		}
		out.Artifacts = append(out.Artifacts, n)
	}
	if len(rename) > 0 {
		to := func(id string) string {
			if r, ok := rename[id]; ok {
				return r
			}
			return id
		}
		out.Edges = make([]Edge, len(g.Edges))
		for i, e := range g.Edges {
			e.From, e.To = to(e.From), to(e.To)
			out.Edges[i] = e
		}
		out.Policies = make([]Policy, len(g.Policies))
		for i, p := range g.Policies {
			p.Source = to(p.Source)
			out.Policies[i] = p
		}
		if len(g.Policies) == 0 {
			out.Policies = g.Policies
		}
	}
	return out, nil
}

// parseV0 decodes a graph in format origin-trace/v0 (or without a
// version), rejecting unknown fields, and upgrades it.
func parseV0(b []byte) (*Graph, error) {
	var g graphV0
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return nil, fmt.Errorf("parse lineage (%s): %w", VersionV0, UnknownField(err))
	}
	return upgradeV0(g)
}

// ErrOlderFormat is returned by InPlaceError.
var ErrOlderFormat = errors.New("graph in an older format")

// InPlaceError returns an error, wrapping ErrOlderFormat, when g was read
// from an older format (Graph.ReadFrom): a command that would rewrite the
// file at path refuses it, so a graph is converted only by origin-trace
// migrate, into a new file, never in place. Nil otherwise.
func InPlaceError(path string, g *Graph) error {
	if g == nil || g.ReadFrom == "" {
		return nil
	}
	return fmt.Errorf("%w: %s is in format %s, and this release writes %s; it does not rewrite an older graph in place. Convert it first: origin-trace migrate %s -o <new graph.json>",
		ErrOlderFormat, path, g.ReadFrom, Version, path)
}
