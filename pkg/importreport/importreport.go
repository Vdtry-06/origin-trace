// Package importreport builds and reads the report that import -report
// writes: counts of what an import read, added and left out, and why, with
// no data from the input. It holds no ID, name, URI, namespace, kind, signer,
// ref, file path or error message: every string in it is a field name or a
// value from a fixed list, and the rest are counts. Counts can still show
// how big a pipeline is and how it is built; see docs/pilot.md.
//
// The schema is docs/schemas/import-report-v2.json; Read also reads
// reports of docs/schemas/import-report-v1.json, written before v0.24.0.
//
// A v2 report also holds the sha256 of the graph file before and after the
// write (Graph): a digest, not the graph, so audit can tell whether the
// reports given lead to the graph it audits. It is not copied into stats.
package importreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Schema names this version of the report; SchemaV1 the one before, which
// has no Graph.
const (
	Schema   = "origin-trace/import-report/v2"
	SchemaV1 = "origin-trace/import-report/v1"
	// schemaPrefix starts every version's name: another version is from a
	// newer release.
	schemaPrefix = "origin-trace/import-report/"
)

// Formats are what wrote a report: the import formats, and the two other
// commands that write a graph, migrate and origin-trace-keyless verify
// -write (v2 only).
var Formats = []string{"intoto", "openlineage", "influence", FormatMigrate, FormatKeyless}

// The formats of the commands that write a graph without importing.
const (
	FormatMigrate = "migrate"
	FormatKeyless = "keyless_write"
)

// NoGraph is Graph.Before when the write created the graph.
const NoGraph = "none"

// Graph is the sha256 of the graph file's bytes before and after the write,
// as "sha256:<hex>". Before is NoGraph when there was no graph, and empty
// when it could not be read; After is empty when nothing was written.
type Graph struct {
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Digest is the digest a report gives a graph file's bytes b.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Outcomes of an import.
const (
	OK    = "ok"
	Error = "error"
)

// Error kinds: why an import failed, without its message.
const (
	ErrRead         = "read"          // an input or the graph could not be read
	ErrParse        = "parse"         // an input is not valid for its format
	ErrTrust        = "trust"         // the trust root could not be loaded
	ErrInvalidGraph = "invalid_graph" // the merged graph has errors; nothing written
	ErrWrite        = "write"         // the graph could not be written
	ErrLock         = "lock"          // another import held the graph
)

// ErrorKinds lists every error kind.
var ErrorKinds = []string{ErrRead, ErrParse, ErrTrust, ErrInvalidGraph, ErrWrite, ErrLock}

// Report is one import's report.
type Report struct {
	Schema      string `json:"schema"`
	ToolVersion string `json:"tool_version"`
	Format      string `json:"format"`
	Outcome     string `json:"outcome"`
	// Graph is set in every v2 report; nil in v1.
	Graph *Graph `json:"graph,omitempty"`
	// ErrorKind is set when Outcome is "error".
	ErrorKind string `json:"error_kind,omitempty"`
	// Files is the number of input files given.
	Files int `json:"files"`
	// RecordsRead counts statements (intoto), events (openlineage) or
	// reports (influence) parsed.
	RecordsRead int `json:"records_read"`
	// Results counts influence results; influence only.
	Results *int `json:"results,omitempty"`
	// Runs counts OpenLineage runs; openlineage only.
	Runs *Runs `json:"runs,omitempty"`
	// Artifacts, Edges and EvidenceAdded compare the graph before and after.
	// All zero when nothing was written.
	Artifacts     Artifacts `json:"artifacts"`
	Edges         Edges     `json:"edges"`
	EvidenceAdded int       `json:"evidence_added"`
	// Verification counts imported records by verification status.
	Verification map[string]int `json:"verification"`
	// Skipped counts records, or parts of them, left out, by reason code;
	// Warnings and Errors count the other issues by code.
	Skipped  map[string]int `json:"skipped"`
	Warnings map[string]int `json:"warnings"`
	Errors   map[string]int `json:"errors"`
}

// Runs counts OpenLineage runs.
type Runs struct {
	Total    int `json:"total"`
	Complete int `json:"complete"`
	Failed   int `json:"failed"`
	Skipped  int `json:"skipped"`
	Static   int `json:"static_events"`
}

// Artifacts compares the artifact count before and after the import.
type Artifacts struct {
	Before  int `json:"before"`
	After   int `json:"after"`
	Created int `json:"created"`
}

// Edges compares the edges before and after the import.
type Edges struct {
	Before  int `json:"before"`
	After   int `json:"after"`
	Created int `json:"created"`
	// ExistingWithNewEvidence counts edges that were already there and
	// gained evidence.
	ExistingWithNewEvidence int `json:"existing_with_new_evidence"`
	// LeftOut counts left_out_edges after the import (edges left out for a
	// cycle, or with one artifact at both ends), which
	// Before and After do not count. Created and ExistingWithNewEvidence do:
	// an edge that moves in or out of left_out_edges is not a new one.
	// Absent when 0.
	LeftOut int `json:"left_out,omitempty"`
}

// New returns an empty report for format, by tool version.
func New(format, toolVersion string) *Report {
	return &Report{Schema: Schema, ToolVersion: toolVersion, Format: format, Outcome: OK, Graph: &Graph{},
		Verification: map[string]int{}, Skipped: map[string]int{}, Warnings: map[string]int{}, Errors: map[string]int{}}
}

// Fail marks the import as failed for kind.
func (r *Report) Fail(kind string) {
	r.Outcome = Error
	r.ErrorKind = kind
}

// AddIssues counts issues by code. An issue without a known code counts as
// graph_validation, never by its message.
func (r *Report) AddIssues(issues []lineage.Issue) {
	for _, is := range issues {
		code := is.Code
		if !code.Known() {
			code = lineage.CodeGraphValidation
		}
		switch {
		case is.Severity == "error":
			r.Errors[string(code)]++
		case code.Skip():
			r.Skipped[string(code)]++
		default:
			r.Warnings[string(code)]++
		}
	}
}

// AddVerification counts one imported record with status v.
func (r *Report) AddVerification(v lineage.Verification) {
	key := string(v)
	if !knownVerification(v) {
		key = "other"
	}
	r.Verification[key]++
}

// Compare fills Artifacts, Edges and EvidenceAdded from the graph before
// (nil when the import created it) and after the import.
func (r *Report) Compare(before, after *lineage.Graph) {
	type edgeKey struct{ from, relation, to string }
	ids := map[string]bool{}
	evidence := map[edgeKey]int{}
	if before != nil {
		r.Artifacts.Before = len(before.Artifacts)
		r.Edges.Before = len(before.Edges)
		for _, a := range before.Artifacts {
			ids[a.ID] = true
		}
		for _, e := range before.RecordedEdges() {
			evidence[edgeKey{e.From, e.Relation, e.To}] += len(e.Evidence)
		}
	}
	if after == nil {
		return
	}
	r.Artifacts.After = len(after.Artifacts)
	r.Edges.After, r.Edges.LeftOut = len(after.Edges), len(after.LeftOutEdges)
	for _, a := range after.Artifacts {
		if !ids[a.ID] {
			r.Artifacts.Created++
		}
	}
	afterEvidence := map[edgeKey]int{}
	for _, e := range after.RecordedEdges() {
		afterEvidence[edgeKey{e.From, e.Relation, e.To}] += len(e.Evidence)
	}
	for k, n := range afterEvidence {
		old, existed := evidence[k]
		switch {
		case !existed:
			r.Edges.Created++
			r.EvidenceAdded += n
		case n > old:
			r.Edges.ExistingWithNewEvidence++
			r.EvidenceAdded += n - old
		}
	}
}

// Write writes r as indented JSON.
func (r *Report) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// openKey is the pattern of the open lists, as in the schema: reason codes
// and verification statuses. A newer release may add values.
var openKey = regexp.MustCompile(`^[a-z0-9_]+$`)

// Read reads one report and checks it against the schema: no unknown field,
// this schema version, closed lists (format, outcome, error kind) from their
// values, and open lists (reason codes, verification statuses) of the form
// openKey, so that a report from a newer release, which may add codes, is
// read. Errors never quote the report's content.
func Read(rd io.Reader) (*Report, error) {
	data, err := io.ReadAll(rd)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		// The field's name is not quoted: it is the report's content.
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return nil, fmt.Errorf("import report: a field this release does not know; %s", lineage.NewerHint)
		}
		return nil, fmt.Errorf("not an import report (invalid JSON)")
	}
	if dec.More() {
		return nil, fmt.Errorf("not an import report (more than one JSON value)")
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return &r, nil
}

func (r *Report) check() error {
	switch {
	case r.Schema != Schema && r.Schema != SchemaV1 && strings.HasPrefix(r.Schema, schemaPrefix):
		return fmt.Errorf("import report: a schema this release does not know; %s", lineage.NewerHint)
	case r.Schema != Schema && r.Schema != SchemaV1:
		return fmt.Errorf("not an import report of schema %s or %s", Schema, SchemaV1)
	case r.Schema == SchemaV1 && r.Graph != nil:
		return fmt.Errorf("import report: graph digests are not in schema %s", SchemaV1)
	case r.Schema == Schema && r.Graph == nil:
		return fmt.Errorf("import report: graph digests missing")
	case r.Graph != nil && !(validDigest(r.Graph.Before) || r.Graph.Before == NoGraph || r.Graph.Before == "") || r.Graph != nil && !(validDigest(r.Graph.After) || r.Graph.After == ""):
		return fmt.Errorf("import report: malformed graph digest")
	case r.Schema == SchemaV1 && (r.Format == FormatMigrate || r.Format == FormatKeyless):
		return fmt.Errorf("import report: unknown format")
	case !in(r.Format, Formats):
		return fmt.Errorf("import report: unknown format")
	case r.Outcome != OK && r.Outcome != Error:
		return fmt.Errorf("import report: unknown outcome")
	case r.Outcome == OK && r.ErrorKind != "":
		return fmt.Errorf("import report: error_kind without outcome error")
	case r.Outcome == Error && !in(r.ErrorKind, ErrorKinds):
		return fmt.Errorf("import report: unknown error_kind")
	case r.Verification == nil || r.Skipped == nil || r.Warnings == nil || r.Errors == nil:
		return fmt.Errorf("import report: missing counts")
	}
	ints := []int{r.Files, r.RecordsRead, r.Artifacts.Before, r.Artifacts.After, r.Artifacts.Created,
		r.Edges.Before, r.Edges.After, r.Edges.Created, r.Edges.ExistingWithNewEvidence, r.Edges.LeftOut, r.EvidenceAdded}
	if r.Results != nil {
		ints = append(ints, *r.Results)
	}
	if r.Runs != nil {
		ints = append(ints, r.Runs.Total, r.Runs.Complete, r.Runs.Failed, r.Runs.Skipped, r.Runs.Static)
	}
	for _, n := range ints {
		if n < 0 {
			return fmt.Errorf("import report: negative count")
		}
	}
	for k, n := range r.Verification {
		if !openKey.MatchString(k) || n < 0 {
			return fmt.Errorf("import report: malformed verification status or negative count")
		}
	}
	for _, m := range []map[string]int{r.Skipped, r.Warnings, r.Errors} {
		for k, n := range m {
			if !openKey.MatchString(k) || n < 0 {
				return fmt.Errorf("import report: malformed reason code or negative count")
			}
		}
	}
	return nil
}

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func validDigest(s string) bool { return digestPattern.MatchString(s) }

// Verifications lists the verification statuses a report counts by name.
func Verifications() []lineage.Verification {
	return []lineage.Verification{lineage.SignatureValid, lineage.ValidAtSigningRevokedNow, lineage.OutOfScope, lineage.RevokedKey,
		lineage.InvalidSignature, lineage.IdentityMismatch, lineage.UnknownKey, lineage.Unsigned, lineage.Unverified}
}

func knownVerification(v lineage.Verification) bool {
	for _, k := range Verifications() {
		if v == k {
			return true
		}
	}
	return false
}

func in(s string, list []string) bool {
	for _, x := range list {
		if s == x {
			return true
		}
	}
	return false
}

// SortedKeys returns the keys of m, sorted.
func SortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
