// Package predicate builds an SLSA Provenance v1 predicate from what a build
// says it used. It builds the predicate only: no subject and no signature.
// Wrap it in an in-toto Statement and sign it, for example with
// actions/attest (predicate-type https://slsa.dev/provenance/v1,
// predicate-path the file this writes).
//
// Specifications (checked 2026-12-03):
//
//	SLSA Build Provenance v1.2      https://github.com/slsa-framework/slsa/blob/v1.2/docs/spec/v1.2/build-provenance.md
//	                                (tag v1.2, 19e4e2f005f8, 2025-11-24; predicateType
//	                                https://slsa.dev/provenance/v1). Required for Build L1:
//	                                buildDefinition.buildType and .externalParameters,
//	                                runDetails.builder.id. resolvedDependencies is an unordered
//	                                list of ResourceDescriptors; metadata times are Timestamps.
//	in-toto ResourceDescriptor      https://github.com/in-toto/attestation/blob/main/spec/v1/resource_descriptor.md
//	                                (one of uri, digest, content is required; uri scheme and
//	                                authority MUST be lowercase)
//	in-toto field types             https://github.com/in-toto/attestation/blob/7aefca35a0f74a6e0cb397a8c4a76558f54de571/spec/v1/field_types.md
//	                                (TypeURI: case-normalized URI; Timestamp: RFC 3339, UTC "Z")
//	actions/attest v4.2.2           https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/action.yml
//	                                (predicate-type with predicate or predicate-path, at most 16 MB)
package predicate

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/filedigest"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Type is the predicateType of what Build returns.
const Type = intoto.SLSAProvenance1

// Predicate is an SLSA Provenance v1 predicate, with the fields Build sets.
type Predicate struct {
	BuildDefinition BuildDefinition `json:"buildDefinition"`
	RunDetails      RunDetails      `json:"runDetails"`
}

// BuildDefinition is the predicate's buildDefinition.
type BuildDefinition struct {
	BuildType string `json:"buildType"`
	// ExternalParameters is always written, {} when empty: SLSA requires it
	// for Build L1.
	ExternalParameters   map[string]string `json:"externalParameters"`
	ResolvedDependencies []Descriptor      `json:"resolvedDependencies,omitempty"`
}

// Descriptor is an in-toto ResourceDescriptor.
type Descriptor struct {
	URI         string            `json:"uri,omitempty"`
	Name        string            `json:"name,omitempty"`
	Digest      map[string]string `json:"digest,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// RunDetails is the predicate's runDetails.
type RunDetails struct {
	Builder  Builder   `json:"builder"`
	Metadata *Metadata `json:"metadata,omitempty"`
}

// Builder is runDetails.builder.
type Builder struct {
	ID string `json:"id"`
}

// Metadata is runDetails.metadata.
type Metadata struct {
	StartedOn  string `json:"startedOn,omitempty"`
	FinishedOn string `json:"finishedOn,omitempty"`
}

// Dep is one dependency as given: a URI with an optional digest
// ("<uri>[=<alg>:<hex>]"), or a file to hash.
type Dep struct {
	Arg  string
	File bool
}

// Spec is what the build says.
type Spec struct {
	BuildType string
	Builder   string
	Deps      []Dep    // in the order given
	Versions  []string // "<table uri>=<version>"
	Params    []string // "<name>=<value>"
	StartedOn string
	// FinishedOn and StartedOn are RFC 3339 times, written in UTC.
	FinishedOn     string
	FollowSymlinks bool // for file dependencies
}

// digestLen is the hex length of each accepted algorithm (git: SHA-1 or
// SHA-256 object IDs).
var digestLen = map[string][]int{
	"sha256": {64}, "sha512": {128}, "sha384": {96},
	"sha3_256": {64}, "sha3_384": {96}, "sha3_512": {128}, "sha512_256": {64},
	"gitCommit": {40, 64}, "gitTree": {40, 64}, "gitBlob": {40, 64}, "gitTag": {40, 64},
}

// refused are algorithms origin-trace does not accept (lineage.AcceptedDigestAlgorithms).
var refused = map[string]bool{"md5": true, "sha1": true, "sha224": true}

var algName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// Build returns the predicate for s, and warnings about what import intoto
// will not join.
func Build(s Spec) (*Predicate, []string, error) {
	var warn []string
	if err := typeURI("-build-type", s.BuildType); err != nil {
		return nil, nil, err
	}
	if err := typeURI("-builder", s.Builder); err != nil {
		return nil, nil, err
	}
	p := &Predicate{
		BuildDefinition: BuildDefinition{BuildType: s.BuildType, ExternalParameters: map[string]string{}},
		RunDetails:      RunDetails{Builder: Builder{ID: s.Builder}},
	}
	for _, kv := range s.Params {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, nil, fmt.Errorf("-param %q: want <name>=<value>", kv)
		}
		if _, dup := p.BuildDefinition.ExternalParameters[k]; dup {
			return nil, nil, fmt.Errorf("-param %s is given twice", k)
		}
		p.BuildDefinition.ExternalParameters[k] = v
	}
	seen := map[string]bool{}
	for _, d := range s.Deps {
		var desc Descriptor
		var err error
		if d.File {
			desc, err = fileDep(d.Arg, s.FollowSymlinks, &warn)
		} else {
			desc, err = uriDep(d.Arg, &warn)
		}
		if err != nil {
			return nil, nil, err
		}
		key := "uri " + desc.URI
		if d.File {
			key = "name " + desc.Name
		}
		if seen[key] {
			return nil, nil, fmt.Errorf("dependency %s is given twice", strings.TrimPrefix(strings.TrimPrefix(key, "uri "), "name "))
		}
		seen[key] = true
		p.BuildDefinition.ResolvedDependencies = append(p.BuildDefinition.ResolvedDependencies, desc)
	}
	if err := setVersions(p.BuildDefinition.ResolvedDependencies, s.Versions); err != nil {
		return nil, nil, err
	}
	if len(p.BuildDefinition.ResolvedDependencies) == 0 {
		warn = append(warn, "no dependencies: import intoto will create no edge from this predicate")
	}
	md, err := metadata(s.StartedOn, s.FinishedOn)
	if err != nil {
		return nil, nil, err
	}
	p.RunDetails.Metadata = md
	return p, warn, nil
}

// typeURI checks an in-toto TypeURI: an absolute URI whose scheme and host
// are lowercase.
func typeURI(flag, s string) error {
	if s == "" {
		return fmt.Errorf("%s is required", flag)
	}
	if err := resourceURI(s); err != nil {
		return fmt.Errorf("%s %q: %v", flag, s, err)
	}
	if emptySegment(s) {
		return fmt.Errorf("%s %q: the URI has an empty segment, as when a variable in it is unset (e.g. ${GITHUB_REPOSITORY} outside GitHub Actions); give %s the full URI", flag, s, flag)
	}
	return nil
}

// emptySegment reports whether s, an absolute URI, has an empty authority
// after "//" or an empty path segment ("//" in the path). Neither is ever
// meant in a build type or a builder ID; both come from a variable that
// expanded to nothing.
func emptySegment(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if strings.HasPrefix(s, u.Scheme+"://") && u.Host == "" {
		return true
	}
	return strings.Contains(u.EscapedPath(), "//")
}

// resourceURI checks what in-toto requires of a uri: absolute, with a
// lowercase scheme and authority.
func resourceURI(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("not a URI")
	}
	if u.Scheme == "" {
		return errors.New("not an absolute URI (no scheme)")
	}
	if !strings.HasPrefix(s, u.Scheme+":") {
		return errors.New("the scheme must be lowercase (in-toto)")
	}
	if u.Host != strings.ToLower(u.Host) {
		return errors.New("the host must be lowercase (in-toto)")
	}
	return nil
}

// uriDep parses "<uri>[=<alg>:<hex>]". The text after the last "=" is a
// digest only when it starts with an accepted algorithm and ":"; otherwise
// the "=" belongs to the URI.
func uriDep(arg string, warn *[]string) (Descriptor, error) {
	uri, digest := arg, map[string]string(nil)
	if i := strings.LastIndexByte(arg, '='); i >= 0 {
		if alg, val, ok := strings.Cut(arg[i+1:], ":"); ok && algName.MatchString(alg) {
			switch {
			case digestLen[alg] != nil:
				if err := checkHex(alg, val); err != nil {
					return Descriptor{}, fmt.Errorf("-dep %s: %v", arg, err)
				}
				uri, digest = arg[:i], map[string]string{alg: strings.ToLower(val)}
			case refused[strings.ToLower(alg)]:
				return Descriptor{}, fmt.Errorf("-dep %s: digest algorithm %s is not accepted (use one of %s)", arg, alg, strings.Join(lineage.AcceptedDigestAlgorithms, ", "))
			}
		}
	}
	if uri == "" {
		return Descriptor{}, fmt.Errorf("-dep %s: no URI", arg)
	}
	if err := resourceURI(uri); err != nil {
		return Descriptor{}, fmt.Errorf("-dep %s: %v", uri, err)
	}
	if digest == nil {
		switch _, err := lineage.WarehouseTable(uri); {
		case errors.Is(err, lineage.ErrNotWarehouse):
			*warn = append(*warn, fmt.Sprintf("-dep %s has no digest: import intoto joins a dependency without a digest only when it names a warehouse table (docs/importing.md)", uri))
		case err != nil:
			*warn = append(*warn, fmt.Sprintf("-dep %s has no digest and is not a table named as OpenLineage names it (%v): import intoto will skip it", uri, err))
		}
	}
	return Descriptor{URI: uri, Digest: digest}, nil
}

func checkHex(alg, val string) error {
	for _, c := range val {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return fmt.Errorf("digest %s is not hex", alg)
		}
	}
	for _, n := range digestLen[alg] {
		if len(val) == n {
			return nil
		}
	}
	return fmt.Errorf("digest %s has %d hex digits, want %v", alg, len(val), digestLen[alg])
}

// fileDep hashes a file; its name is the path as typed.
func fileDep(path string, follow bool, warn *[]string) (Descriptor, error) {
	if path == "" {
		return Descriptor{}, errors.New("-dep-file: empty path")
	}
	d, err := filedigest.Sum(path, filedigest.Options{FollowSymlinks: follow})
	if err != nil {
		return Descriptor{}, fmt.Errorf("-dep-file: %w", err)
	}
	if isAbs(path) {
		*warn = append(*warn, fmt.Sprintf("-dep-file %s is an absolute path: it is written into the predicate as typed and, in a public attestation, may reveal host or user names; use a path relative to the build directory", path))
	}
	return Descriptor{Name: path, Digest: map[string]string{"sha256": d.SHA256}}, nil
}

// isAbs reports a path that is absolute on any system the attestation may be
// read on, not only this one.
func isAbs(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) ||
		len(p) >= 2 && p[1] == ':' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

// setVersions adds the originTrace_datasetVersion annotation to the
// dependencies that name a warehouse table without a digest.
func setVersions(deps []Descriptor, versions []string) error {
	for _, kv := range versions {
		uri, v, ok := strings.Cut(kv, "=")
		if !ok || uri == "" || v == "" {
			return fmt.Errorf("-dataset-version %q: want <table uri>=<version>", kv)
		}
		i := -1
		for j, d := range deps {
			if d.URI == uri {
				i = j
			}
		}
		if i < 0 {
			return fmt.Errorf("-dataset-version %s: no -dep has this uri", uri)
		}
		d := &deps[i]
		if d.Digest != nil {
			return fmt.Errorf("-dataset-version %s: the dependency has a digest, which identifies the version already", uri)
		}
		if _, err := lineage.WarehouseTable(uri); err != nil {
			return fmt.Errorf("-dataset-version %s: only a warehouse table named as OpenLineage names it takes a version: %v", uri, err)
		}
		if d.Annotations != nil {
			return fmt.Errorf("-dataset-version %s is given twice", uri)
		}
		d.Annotations = map[string]string{intoto.DatasetVersionAnnotation: v}
	}
	return nil
}

func metadata(started, finished string) (*Metadata, error) {
	if started == "" && finished == "" {
		return nil, nil
	}
	var md Metadata
	var ts, tf time.Time
	var err error
	if started != "" {
		if ts, err = time.Parse(time.RFC3339Nano, started); err != nil {
			return nil, fmt.Errorf("-started-on %q: not an RFC 3339 time", started)
		}
		md.StartedOn = ts.UTC().Format(time.RFC3339Nano)
	}
	if finished != "" {
		if tf, err = time.Parse(time.RFC3339Nano, finished); err != nil {
			return nil, fmt.Errorf("-finished-on %q: not an RFC 3339 time", finished)
		}
		md.FinishedOn = tf.UTC().Format(time.RFC3339Nano)
	}
	if started != "" && finished != "" && tf.Before(ts) {
		return nil, errors.New("-finished-on is before -started-on")
	}
	return &md, nil
}
