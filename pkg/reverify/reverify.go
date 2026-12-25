// Package reverify re-checks recorded evidence against the records it was
// imported from.
//
// graph.json stores a verification status per evidence; whoever can edit the
// graph can edit that status. Verify re-reads each evidence's source file
// (in-toto attestation or influence report), finds the record by
// source_digest, verifies its signature again with pkg/trust, and checks that
// the record really produces this evidence on this edge with these fields.
// It reports where the graph claims more than the records support.
//
// Files are read only through an os.Root opened on the base directory, so
// "..", absolute paths and symlinks cannot reach files outside it.
package reverify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/textenc"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Result classifies one evidence after re-verification.
type Result string

const (
	// OK: the record verifies with the stored status and produces this evidence.
	OK Result = "ok"
	// Upgraded: stored status is weaker than the record's (e.g. unverified, now valid).
	Upgraded Result = "upgraded"
	// StatusChanged: both statuses are below valid but differ.
	StatusChanged Result = "status_changed"
	// Downgraded: stored valid, the record does not verify as valid.
	Downgraded Result = "downgraded"
	// ContentMismatch: the record verifies, but does not produce this evidence:
	// wrong edge, or a field differs.
	ContentMismatch Result = "content_mismatch"
	// RecordNotFound: the source file holds no record with source_digest
	// (replaced or edited), or cannot be parsed.
	RecordNotFound Result = "record_not_found"
	// SourceMissing: the source file does not exist.
	SourceMissing Result = "source_missing"
	// OutsideBase: the source is outside the base directory; not opened.
	OutsideBase Result = "outside_base"
	// UnbackedValid: stored valid or valid_at_signing_revoked_now, but there
	// is no source file to back it.
	UnbackedValid Result = "unbacked_valid"
	// Skipped: nothing to re-verify (unsigned evidence, no source, not a file).
	Skipped Result = "skipped"
	// NeedsKeyless: the record is a Sigstore bundle signed keyless, or the
	// evidence holds checks that origin-trace-keyless wrote; only
	// origin-trace-keyless can verify it. Not a discrepancy: Apply counts
	// it as unverified.
	NeedsKeyless Result = "needs_keyless"
)

// N returns how many findings have result r.
func (rep *Report) N(r Result) int {
	for _, c := range rep.Counts {
		if c.Result == r {
			return c.N
		}
	}
	return 0
}

// Results lists every result in report order.
var Results = []Result{OK, Upgraded, StatusChanged, Downgraded, ContentMismatch, RecordNotFound,
	SourceMissing, OutsideBase, UnbackedValid, NeedsKeyless, Skipped}

// NoRecordReason is the reason given for revoked_key evidence with no source
// record: skipped, and Apply drops its signed_at and checks.
const NoRecordReason = "no source record; signing claims dropped"

// KeylessHint is the advice for evidence only origin-trace-keyless can check.
const KeylessHint = "only origin-trace-keyless can verify it: run origin-trace-keyless verify"

// Outcome is a Sigstore verification of one record, as a SigstoreVerifier
// gives it.
type Outcome struct {
	Status lineage.Verification
	// Signer is the trust-root key or identity that verified the signature
	// (valid, revoked_key, valid_at_signing_revoked_now).
	Signer   string
	Checks   *lineage.Checks
	SignedAt string
	// Reason explains a failed check (invalid signature, identity mismatch).
	Reason string
}

// SigstoreVerifier verifies a Sigstore bundle (keyless or signed with a
// key) that should produce evidence ev, whose subject is the artifact with
// digest toDigest. origin-trace-keyless implements it with sigstore-go.
// The outcome must depend on the bundle and toDigest only: Verify asks once
// for each record and digest, one call at a time, and gives the outcome to
// every evidence from that record about that artifact.
type SigstoreVerifier interface {
	VerifyBundle(bundle []byte, ev lineage.Evidence, toDigest string) Outcome
}

// Finding is the outcome for one evidence.
type Finding struct {
	Edge string `json:"edge"`
	// List names the graph's list the edge is in when that is not "edges":
	// ListLeftOut. EdgeIndex is the index in that list.
	List          string               `json:"list,omitempty"`
	EdgeIndex     int                  `json:"edge_index"`
	EvidenceIndex int                  `json:"evidence_index"`
	Type          lineage.EvidenceType `json:"type"`
	Source        string               `json:"source,omitempty"`
	Stored        lineage.Verification `json:"stored"`
	Actual        lineage.Verification `json:"actual,omitempty"`
	Result        Result               `json:"result"`
	Reason        string               `json:"reason,omitempty"`
	// Discrepancy: the graph claims more than the records support.
	Discrepancy bool `json:"discrepancy"`
	// Checks and SignedAt are the Sigstore results, when a SigstoreVerifier
	// verified the record.
	Checks   *lineage.Checks `json:"checks,omitempty"`
	SignedAt string          `json:"signed_at,omitempty"`
	// signer is the key that verified the record when Actual is valid or
	// revoked_key: Apply records it, since the evidence's own signer may be
	// a key ID the record only claimed (#33).
	signer string
}

// ListLeftOut is Finding.List for an edge left out for a cycle.
const ListLeftOut = "left_out_edges"

// EdgeNumber returns the number of f's edge in g, the graph verified
// (lineage.Graph.RecordedEdge).
func (f Finding) EdgeNumber(g *lineage.Graph) int {
	if f.List == ListLeftOut {
		return len(g.Edges) + f.EdgeIndex
	}
	return f.EdgeIndex
}

// Count is the number of findings with one result.
type Count struct {
	Result Result `json:"result"`
	N      int    `json:"n"`
}

// Schema names the layout of Report as JSON, as verify -o writes it. A
// release may add fields to it under the same name; a change that is not
// compatible gets a new name.
const Schema = "origin-trace/verify-report/v1"

// Report is the outcome of Verify.
type Report struct {
	// Schema names the JSON layout: Schema.
	Schema        string    `json:"schema"`
	Base          string    `json:"base"`
	Evidence      int       `json:"evidence"`
	Discrepancies int       `json:"discrepancies"`
	Counts        []Count   `json:"counts"`
	Findings      []Finding `json:"findings"`
}

// Options control Verify.
type Options struct {
	// GraphDir is the directory of the graph file; sources are relative to it.
	GraphDir string
	// Base is the only directory files may be read from (default GraphDir).
	Base string
	// Trust is the trust root signatures are checked against.
	Trust *trust.Root
	// Sigstore, when set, verifies every record that comes from a Sigstore
	// bundle. Without it, keyless records and evidence with checks are
	// NeedsKeyless.
	Sigstore SigstoreVerifier
}

// Verify re-verifies every evidence of g.
func Verify(g *lineage.Graph, opt Options) (*Report, error) {
	if opt.Base == "" {
		opt.Base = opt.GraphDir
	}
	graphDir, err := filepath.Abs(opt.GraphDir)
	if err != nil {
		return nil, err
	}
	base, err := filepath.Abs(opt.Base)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	defer root.Close()

	v := &verifier{g: g, graphDir: graphDir, base: base, shownBase: filepath.ToSlash(opt.Base), root: root, trust: opt.Trust, sigstore: opt.Sigstore,
		byID: map[string]lineage.Artifact{}, byDigest: map[string]string{}, files: map[string]*parsed{}, bundles: map[bundleKey]Outcome{},
		digests: map[string][]string{}}
	for _, a := range g.Artifacts {
		v.byID[a.ID] = a
		dgs, _ := lineage.AcceptedDigests(a.Digests)
		for _, d := range dgs {
			v.byDigest[d] = a.ID
		}
	}
	for id, a := range v.byID {
		for alg, hex := range a.Digests {
			if alg != "" {
				v.digests[id] = append(v.digests[id], normDigest(alg+":"+hex))
			}
		}
	}
	rep := &Report{Schema: Schema, Base: filepath.ToSlash(opt.Base)}
	type at struct{ ei, vi int }
	var all []at
	for ei, e := range g.RecordedEdges() {
		for vi := range e.Evidence {
			all = append(all, at{ei, vi})
		}
	}
	// Each evidence is checked on its own: the files, signatures and
	// provenance it reads are shared, loaded and verified once each (see
	// parsed). So the evidence are checked in parallel, in chunks, and each
	// finding goes to its place: findings stay in graph order.
	rep.Findings = make([]Finding, len(all))
	const chunk = 64
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), (len(all)+chunk-1)/chunk) {
		wg.Go(func() {
			for {
				lo := int(next.Add(chunk)) - chunk
				if lo >= len(all) {
					return
				}
				for j := lo; j < min(lo+chunk, len(all)); j++ {
					x := all[j]
					e, leftOut := g.RecordedEdge(x.ei)
					ev := &e.Evidence[x.vi]
					f := v.check(e, ev)
					f.Edge, f.EdgeIndex, f.EvidenceIndex, f.Type = e.Key(), x.ei, x.vi, ev.Type
					if leftOut {
						f.List, f.EdgeIndex = ListLeftOut, x.ei-len(g.Edges)
					}
					f.Stored = ev.Verification
					rep.Findings[j] = f
				}
			}
		})
	}
	wg.Wait()
	for _, f := range rep.Findings {
		if f.Discrepancy {
			rep.Discrepancies++
		}
	}
	rep.Evidence = len(rep.Findings)
	for _, r := range Results {
		n := 0
		for _, f := range rep.Findings {
			if f.Result == r {
				n++
			}
		}
		if n > 0 {
			rep.Counts = append(rep.Counts, Count{Result: r, N: n})
		}
	}
	return rep, nil
}

// Apply returns a copy of g in which each verification is the re-verified
// one: actual status for ok / upgraded / status_changed / downgraded, with
// the key that verified the record as signer when it verifies;
// invalid_signature when the record does not produce the evidence or cannot
// be found; unverified when there is no source to check. Skipped evidence
// keeps its status; a skipped revoked_key (no source record) loses signed_at
// and checks. A record recorded as invalid_signature stays so when there is
// no source to check: not finding it does not make it count. Neither does an
// unsigned measurement become unverified, which means signed.
//
// An influence measurement that is not confirmed is marked Unconfirmed
// (unconfirmed). Applying the findings of a second Verify to the result
// never loses a mark that the records do not lift.
func Apply(g *lineage.Graph, rep *Report) (*lineage.Graph, error) {
	out, err := g.Clone()
	if err != nil {
		return nil, err
	}
	for _, f := range rep.Findings {
		e, _ := out.RecordedEdge(f.EdgeNumber(out))
		ev := &e.Evidence[f.EvidenceIndex]
		if ev.Type == lineage.Influence && f.Result != Skipped {
			ev.Unconfirmed = unconfirmed(f, stored(*ev), ev.Unconfirmed)
		}
		switch f.Result {
		case OK, Upgraded, StatusChanged, Downgraded:
			ev.Verification = f.Actual
			if verifiedBy(f.Actual) {
				ev.Signer = f.signer
			}
			ev.Checks, ev.SignedAt = f.Checks, f.SignedAt
		case ContentMismatch, RecordNotFound:
			ev.Verification, ev.Checks, ev.SignedAt = lineage.InvalidSignature, nil, ""
		case SourceMissing, OutsideBase, UnbackedValid, NeedsKeyless:
			if st := stored(*ev); st != lineage.InvalidSignature && !(st == lineage.Unsigned && ev.Type == lineage.Influence) {
				ev.Verification = lineage.Unverified
			}
			ev.Checks, ev.SignedAt = nil, ""
		case Skipped:
			if stored(*ev) == lineage.RevokedKey {
				ev.Checks, ev.SignedAt = nil, ""
			}
		}
	}
	return out, nil
}

// unconfirmed reports whether finding f leaves a measurement, recorded with
// status st, unconfirmed; marked says that it was before. A record that
// gives the measurement confirms it when its signature verifies, or, for a
// measurement not marked, when its status is still the one recorded. Any
// other status says that the record is not as it was: unverified means that
// it was signed. A record that cannot be read confirms nothing, except that
// an unsigned measurement claims no signature that could be checked: it
// counts, or not, as it did.
func unconfirmed(f Finding, st lineage.Verification, marked bool) bool {
	switch f.Result {
	case ContentMismatch, RecordNotFound:
		return true
	case OK, Upgraded, StatusChanged, Downgraded:
		return !verifiedBy(f.Actual) && (marked || f.Actual != st)
	}
	return marked || st != lineage.Unsigned
}

// parsed is one source file, read once (once) by whichever check needs it
// first, while the others wait. Each record's signature, and each
// statement's provenance, is worked out once, when an evidence first needs
// it: it depends on the record and the trust root, not on the evidence.
type parsed struct {
	once    sync.Once
	stmts   []intoto.Statement
	reports []influence.Report
	err     error
	// byDigest indexes stmts or reports by their digest: the positions of
	// the records with that digest, in file order. An evidence names its
	// record by source_digest, so it is found without reading the others.
	byDigest map[string][]int
	sigs     []recordSig  // per record, as stmts or reports
	provs    []recordProv // per statement
}

// recordSig is the outcome of verifying one record's signature.
type recordSig struct {
	once   sync.Once
	status lineage.Verification
	signer string
	// scope says why the record is out_of_scope.
	scope string
}

// recordProv is one statement's SLSA provenance, and the digests it names.
type recordProv struct {
	once       sync.Once
	prov       intoto.Provenance
	err        error
	deps, subj digestsOf
}

// bundleKey names a Sigstore verification: a record, and the digest of the
// artifact it should be about.
type bundleKey struct {
	p        *parsed
	i        int
	toDigest string
}

// records returns the positions, in file order, of the records an evidence
// with source_digest digest may come from: those with that digest, or every
// record when the evidence names none (graphs from before source_digest).
func (p *parsed) records(digest string) []int {
	if digest != "" {
		return p.byDigest[digest]
	}
	n := len(p.stmts) + len(p.reports) // one of them is empty
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	return all
}

type verifier struct {
	g              *lineage.Graph
	graphDir, base string
	// shownBase is the base as the caller gave it, for messages: reports
	// never print an absolute path the user did not type.
	shownBase string
	root      *os.Root
	trust     *trust.Root
	sigstore  SigstoreVerifier
	byID      map[string]lineage.Artifact
	byDigest  map[string]string // each accepted digest -> artifact ID
	// digests holds each artifact's digests as "<alg>:<hex>", normalized.
	digests map[string][]string
	// nameOf counts the artifacts that have each name (nameCount).
	nameOnce sync.Once
	nameOf   map[string]int
	// paths holds within's answer for each source path seen (a pathResult).
	paths   sync.Map
	filesMu sync.Mutex
	files   map[string]*parsed
	// bundles holds the Sigstore verifications done so far; bundlesMu also
	// keeps the SigstoreVerifier to one call at a time.
	bundlesMu sync.Mutex
	bundles   map[bundleKey]Outcome
}

func stored(ev lineage.Evidence) lineage.Verification {
	if ev.Verification == "" {
		return lineage.Unverified
	}
	return ev.Verification
}

// kind is the importer that produces evidence of type t: "intoto",
// "influence" or "" (no signed record).
func kind(t lineage.EvidenceType) string {
	switch t {
	case lineage.Execution, lineage.Integrity:
		return "intoto"
	case lineage.Influence:
		return "influence"
	}
	return ""
}

// verifiedBy reports whether a status means a trust-root key or identity
// verified the signature, so the signer is that key or identity.
func verifiedBy(s lineage.Verification) bool {
	return s == lineage.SignatureValid || s == lineage.RevokedKey || s == lineage.ValidAtSigningRevokedNow || s == lineage.OutOfScope
}

func (v *verifier) check(e *lineage.Edge, ev *lineage.Evidence) Finding {
	st := stored(*ev)
	// valid: the graph claims the signature verified with a trusted signer,
	// now or when it was made.
	valid := st == lineage.SignatureValid || st == lineage.ValidAtSigningRevokedNow
	k := kind(ev.Type)
	path := ev.Source
	if path == "" && k == "intoto" && ev.SourceDigest == "" && pathLike(ev.Ref) {
		path = ev.Ref // graphs from before source: the in-toto ref is the file
	}
	f := Finding{Source: path}
	if ev.RecordPath() == "" {
		// A claim that counts (valid, or valid when signed) needs a record:
		// without one Apply makes it unverified. A revoked_key claims nothing
		// that counts and stays as recorded, but whatever it says about the
		// signature (signed_at, checks) is dropped by Apply.
		switch {
		case valid:
			f.Result, f.Discrepancy = UnbackedValid, true
			f.Reason = fmt.Sprintf("verification %s but no source file to re-verify", st)
		case st == lineage.RevokedKey:
			f.Result, f.Reason = Skipped, NoRecordReason
		default:
			f.Result, f.Reason = Skipped, "no signed record to re-verify"
		}
		return f
	}

	rel, ok := v.within(path)
	if !ok {
		f.Result, f.Discrepancy = OutsideBase, true
		f.Reason = fmt.Sprintf("source is outside the base %s; not opened", v.shownBase)
		return f
	}
	p := v.load(rel, k)
	if p.err != nil {
		switch {
		case errors.Is(p.err, fs.ErrNotExist):
			f.Result, f.Discrepancy = SourceMissing, valid
			f.Reason = "source file does not exist"
			if !valid {
				f.Reason += " (the graph records no verified status for it, so nothing is contradicted)"
			}
		case isEscape(p.err):
			f.Result, f.Discrepancy = OutsideBase, true
			f.Reason = "source resolves outside the base directory (symlink?); not opened"
		default:
			f.Result, f.Discrepancy = RecordNotFound, valid
			f.Reason = "source cannot be read: " + p.err.Error()
		}
		return f
	}

	var actual lineage.Verification
	var actualSigner, scope string
	var mismatch []string
	var sig *Outcome
	found := false
	if k == "intoto" {
		for _, i := range p.records(ev.SourceDigest) {
			s := &p.stmts[i]
			if v.sigstore == nil && (s.Keyless || ev.Checks != nil) {
				f.Result, f.Reason = NeedsKeyless, "Sigstore bundle signed keyless; "+KeylessHint
				if !s.Keyless {
					f.Reason = "checked by origin-trace-keyless (checks, signed_at); " + KeylessHint
				}
				return f
			}
			var o *Outcome
			var a lineage.Verification
			var signer, why string
			if v.sigstore != nil && s.Bundle != nil {
				out := v.verifyBundle(p, i, *ev, v.subjectDigest(p, i, e.To))
				o, a, signer = &out, out.Status, out.Signer
			} else {
				a, signer, why = v.statementSig(p, i)
			}
			m := v.checkIntoto(e, ev, p, i, a, signer)
			if o != nil && ev.SignedAt != "" && a == st && ev.SignedAt != o.SignedAt {
				m = append(m, fmt.Sprintf("signed_at %q, record %q", ev.SignedAt, o.SignedAt))
			}
			if !found || (len(m) == 0 && len(mismatch) > 0) {
				actual, actualSigner, mismatch, found, sig, scope = a, signer, m, true, o, why
			}
			if len(m) == 0 {
				break
			}
		}
	} else {
		for _, i := range p.records(ev.SourceDigest) {
			r := &p.reports[i]
			a, signer, why := v.reportSig(p, i)
			m := v.checkInfluence(e, ev, r, a, signer)
			if !found || (len(m) == 0 && len(mismatch) > 0) {
				actual, actualSigner, mismatch, found, scope = a, signer, m, true, why
			}
			if len(m) == 0 {
				break
			}
		}
	}
	if !found {
		f.Result, f.Discrepancy = RecordNotFound, valid
		f.Reason = "no record in the source has source_digest " + ev.SourceDigest
		if ev.SourceDigest == "" {
			f.Reason = "no record in the source"
		}
		return f
	}
	f.Actual, f.signer = actual, actualSigner
	if sig != nil {
		f.Checks, f.SignedAt = sig.Checks, sig.SignedAt
	}
	if len(mismatch) > 0 {
		if ev.SourceDigest == "" {
			// Old graph without a record digest: no record matched at all.
			f.Result, f.Discrepancy = RecordNotFound, valid
			f.Reason = "no record in the source produces this evidence (" + strings.Join(mismatch, "; ") + ")"
			return f
		}
		f.Result, f.Discrepancy = ContentMismatch, true
		f.Reason = strings.Join(mismatch, "; ")
		return f
	}
	switch {
	case actual == st:
		f.Result = OK
	case valid:
		f.Result, f.Discrepancy = Downgraded, true
		f.Reason = fmt.Sprintf("graph says %s, record verifies as %s", st, actual)
	case actual == lineage.SignatureValid:
		f.Result = Upgraded
		f.Reason = statusReason(*ev, st, actual, actualSigner)
	default:
		f.Result = StatusChanged
		f.Reason = statusReason(*ev, st, actual, actualSigner)
	}
	if sig != nil && sig.Reason != "" && actual != lineage.SignatureValid {
		f.Reason = strings.TrimPrefix(f.Reason+"; "+sig.Reason, "; ")
	}
	if scope != "" {
		f.Reason = strings.TrimPrefix(f.Reason+"; "+scope, "; ")
	}
	return f
}

// statusReason describes an upgraded or changed status. When the record
// verifies with a key other than the signer the graph names (a key ID the
// envelope only claimed), it names both: this is a note, not a discrepancy,
// because the graph never said that key verified the record (#33).
func statusReason(ev lineage.Evidence, st, actual lineage.Verification, signer string) string {
	if verifiedBy(actual) && ev.Signer != "" && ev.Signer != signer {
		return fmt.Sprintf("graph says %s (signer %s), record verifies as %s, signed by %s", st, ev.Signer, actual, signer)
	}
	return fmt.Sprintf("graph says %s, record verifies as %s", st, actual)
}

// within maps a source path (relative to the graph directory, "/"
// separators) to a path relative to the base, or false if it would leave
// the base. Absolute paths are rejected.
func (v *verifier) within(path string) (string, bool) {
	if r, ok := v.paths.Load(path); ok {
		pr := r.(pathResult)
		return pr.rel, pr.ok
	}
	rel, ok := v.withinBase(path)
	v.paths.Store(path, pathResult{rel, ok})
	return rel, ok
}

type pathResult struct {
	rel string
	ok  bool
}

func (v *verifier) withinBase(path string) (string, bool) {
	p := filepath.FromSlash(path)
	if filepath.IsAbs(p) || filepath.VolumeName(p) != "" || strings.HasPrefix(path, "/") {
		return "", false
	}
	rel, err := filepath.Rel(v.base, filepath.Join(v.graphDir, p))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// normDigest lower-cases the hex part of "<alg>:<hex>" and keeps the
// algorithm name as is (in-toto names such as gitCommit are case-sensitive),
// matching lineage.AcceptedDigests.
func normDigest(d string) string {
	alg, hex, ok := strings.Cut(d, ":")
	if !ok {
		return d
	}
	return alg + ":" + strings.ToLower(hex)
}

// pathLike reports whether a ref looks like a file path rather than an
// identifier such as an OpenLineage runId or a URL.
func pathLike(ref string) bool {
	return ref != "" && !strings.Contains(ref, "://") && strings.ContainsAny(ref, `/\.`)
}

// isEscape reports whether err is os.Root refusing a path outside the root.
func isEscape(err error) bool {
	return err != nil && strings.Contains(err.Error(), "escapes from parent")
}

func (v *verifier) load(rel, k string) *parsed {
	key := k + "\x00" + rel
	v.filesMu.Lock()
	p, ok := v.files[key]
	if !ok {
		p = &parsed{}
		v.files[key] = p
	}
	v.filesMu.Unlock()
	p.once.Do(func() { v.read(p, rel, k) })
	return p
}

func (v *verifier) read(p *parsed, rel, k string) {
	f, err := v.root.Open(rel)
	if err != nil {
		p.err = err
		return
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err == nil {
		data, err = textenc.Bytes(rel, data)
	}
	if err != nil {
		p.err = err
		return
	}
	p.byDigest = map[string][]int{}
	if k == "intoto" {
		p.stmts, p.err = intoto.Parse(bytes.NewReader(data))
		for i := range p.stmts {
			p.byDigest[p.stmts[i].Digest] = append(p.byDigest[p.stmts[i].Digest], i)
		}
		p.sigs, p.provs = make([]recordSig, len(p.stmts)), make([]recordProv, len(p.stmts))
	} else {
		p.reports, _, p.err = influence.Parse(bytes.NewReader(data))
		for i := range p.reports {
			p.byDigest[p.reports[i].Digest] = append(p.byDigest[p.reports[i].Digest], i)
		}
		p.sigs = make([]recordSig, len(p.reports))
	}
}

// statementSig verifies statement i of p, once, as intoto.Verify does. It
// verifies a copy: intoto.VerifyAs records the result in the statement it
// is given. The claim the scopes are checked against comes from the
// provenance parsed once for the statement (provenance), not parsed again.
func (v *verifier) statementSig(p *parsed, i int) (lineage.Verification, string, string) {
	r := &p.sigs[i]
	r.once.Do(func() {
		st := p.stmts[i]
		rp := v.provenance(p, i)
		c := intoto.ClaimFrom(st, rp.prov, rp.err)
		intoto.VerifyAs(&st, v.trust, &c)
		r.status, r.signer, r.scope = st.Verification, st.Signer, st.ScopeReason
	})
	return r.status, r.signer, r.scope
}

// reportSig verifies report i of p, once, as statementSig does.
func (v *verifier) reportSig(p *parsed, i int) (lineage.Verification, string, string) {
	r := &p.sigs[i]
	r.once.Do(func() {
		rs := []influence.Report{p.reports[i]}
		influence.Verify(rs, v.trust)
		r.status, r.signer, r.scope = rs[0].Verification, rs[0].Signer, rs[0].ScopeReason
	})
	return r.status, r.signer, r.scope
}

// verifyBundle verifies the Sigstore bundle of statement i of p for an
// artifact with digest toDigest, once per record and digest: the outcome
// depends on nothing else. The SigstoreVerifier gets one call at a time.
// Each caller gets its own copy of Checks.
func (v *verifier) verifyBundle(p *parsed, i int, ev lineage.Evidence, toDigest string) Outcome {
	key := bundleKey{p, i, toDigest}
	v.bundlesMu.Lock()
	o, ok := v.bundles[key]
	if !ok {
		o = v.sigstore.VerifyBundle(p.stmts[i].Bundle, ev, toDigest)
		v.bundles[key] = o
	}
	v.bundlesMu.Unlock()
	if o.Checks != nil {
		c := *o.Checks
		o.Checks = &c
	}
	return o
}

// provenance parses statement i of p as SLSA provenance, once, with the
// digests of its dependencies and subjects.
func (v *verifier) provenance(p *parsed, i int) *recordProv {
	r := &p.provs[i]
	r.once.Do(func() {
		r.prov, r.err = intoto.ParseProvenance(p.stmts[i])
		if r.err == nil {
			r.deps, r.subj = digestSet(r.prov.ResolvedDependencies), digestSet(p.stmts[i].Subject)
		}
	})
	return r
}

// signerMismatch: a stored signer is only checked when the graph claims a
// verified key (valid or revoked_key).
func signerMismatch(ev *lineage.Evidence, actual lineage.Verification, signer string) string {
	st := stored(*ev)
	if verifiedBy(st) && actual == st && ev.Signer != signer {
		return fmt.Sprintf("signer %q, record %q", ev.Signer, signer)
	}
	return ""
}

// digestsOf holds the digests a record names artifacts by: true for those
// that are the first, in order of preference, of a descriptor. Import
// records that one in integrity evidence.
type digestsOf map[string]bool

func digestSet(rds []intoto.ResourceDescriptor) digestsOf {
	out := digestsOf{}
	for _, d := range rds {
		dgs, _ := lineage.AcceptedDigests(d.Digest)
		for i, x := range dgs {
			out[x] = out[x] || i == 0
		}
	}
	return out
}

// anyDigest reports whether set names one of artifact id's digests.
func (v *verifier) anyDigest(id string, set digestsOf) bool {
	for _, d := range v.digests[id] {
		if _, ok := set[d]; ok {
			return true
		}
	}
	return false
}

// recorded returns, sorted, the digests of artifact id that import records
// from set. The artifact may have others by now, from other records.
func (v *verifier) recorded(id string, set digestsOf) []string {
	var out []string
	for _, d := range v.digests[id] {
		if set[d] {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

// subjectDigest is the digest statement i of p names artifact id by, which
// a Sigstore bundle is verified for; the artifact's own when it names none.
func (v *verifier) subjectDigest(p *parsed, i int, id string) string {
	if rp := v.provenance(p, i); rp.err == nil {
		if ds := v.recorded(id, rp.subj); len(ds) > 0 {
			return ds[0]
		}
	}
	return v.byID[id].Digest()
}

// namesTable reports whether a dependency without a digest names the
// warehouse table artifact a stands for, as import intoto records it: its
// uri is the table and its originTrace_datasetVersion annotation a version
// of the table that a is, or, without the annotation, a is the table
// itself (its uri, and no version).
func namesTable(deps []intoto.ResourceDescriptor, a lineage.Artifact) bool {
	for _, d := range deps {
		if dgs, _ := lineage.AcceptedDigests(d.Digest); len(dgs) > 0 {
			continue
		}
		table, err := lineage.WarehouseTable(d.URI)
		if err != nil || table != a.URI && !a.InSeries(table) {
			continue
		}
		version := ""
		if raw, ok := d.Annotations[intoto.DatasetVersionAnnotation]; ok {
			if json.Unmarshal(raw, &version) != nil {
				version = ""
			}
		}
		if version == "" && a.URI == table && len(a.Series) == 0 || version != "" && slices.ContainsFunc(a.Series, func(m lineage.Membership) bool {
			return m.Series == table && m.Version == version
		}) {
			return true
		}
	}
	return false
}

// namesLocation reports whether a dependency without a digest names the
// place a stands for, as import intoto records it: a file or object at a
// uri (not a warehouse table), named by that uri.
func namesLocation(deps []intoto.ResourceDescriptor, a lineage.Artifact) bool {
	if a.URI == "" || len(a.Digests) > 0 || a.HasVersion() || lineage.IsWarehouseTable(a.URI) {
		return false
	}
	for _, d := range deps {
		if dgs, _ := lineage.AcceptedDigests(d.Digest); len(dgs) > 0 || d.URI == "" {
			continue
		}
		if u, err := lineage.NormalizeURI(d.URI); err == nil && u == a.URI {
			return true
		}
	}
	return false
}

// checkIntoto lists how record s fails to produce evidence ev on edge e.
func (v *verifier) checkIntoto(e *lineage.Edge, ev *lineage.Evidence, p *parsed, i int, actual lineage.Verification, signer string) []string {
	rp := v.provenance(p, i)
	if rp.err != nil {
		return []string{"record is not SLSA provenance: " + rp.err.Error()}
	}
	prov := &rp.prov
	var m []string
	from := v.byID[e.From]
	deps, subj := rp.deps, rp.subj
	// How the record names the input: by digest, or without one (a
	// warehouse table, or a file or object by its uri). The evidence's
	// by_name flag says which the import used.
	// named is only needed when the input is not named by digest, or the
	// evidence says it is named without one.
	byDigest := v.anyDigest(e.From, deps)
	named := false
	if !byDigest || ev.ByName {
		named = namesTable(prov.ResolvedDependencies, from) || namesLocation(prov.ResolvedDependencies, from)
	}
	if !byDigest && !named || !v.anyDigest(e.To, subj) {
		return []string{fmt.Sprintf("wrong edge: the record does not derive %s from %s", e.To, e.From)}
	}
	claimed := prov.FinishedOn
	if _, err := time.Parse(time.RFC3339, claimed); err != nil {
		claimed = ""
	}
	if ev.ClaimedAt != claimed {
		m = append(m, fmt.Sprintf("claimed_at %q, record %q", ev.ClaimedAt, claimed))
	}
	// by_name caps the edge at needs_review: a graph that drops it claims
	// more than the record, which names the input without a digest.
	switch {
	case !ev.ByName && !byDigest:
		// The usual cause is an import by a release that did not write the
		// field yet; editing the graph gives the same result, so both are
		// named.
		m = append(m, fmt.Sprintf("by_name missing: the record names %s without a digest. Releases before v0.20.0 did not write by_name: "+
			"if this graph was imported by one, import the attestation again with v0.20.0 or later (the graph is updated in place). "+
			"If it was imported by v0.20.0 or later, the graph was changed after import", e.From))
	case ev.ByName && !named:
		m = append(m, fmt.Sprintf("by_name set, but the record names %s by digest", e.From))
	}
	switch ev.Type {
	case lineage.Execution:
		if ev.Builder != prov.BuilderID {
			m = append(m, fmt.Sprintf("builder %q, record %q", ev.Builder, prov.BuilderID))
		}
	case lineage.Integrity:
		// The digests the record names, not the ones the artifacts have
		// now: a later record may have added one.
		wantFrom, wantTo := v.recorded(e.From, deps), v.recorded(e.To, subj)
		if ev.ByName {
			wantFrom = []string{""} // the record binds no digest for this input
		}
		if !slices.Contains(wantFrom, normDigest(ev.FromDigest)) || !slices.Contains(wantTo, normDigest(ev.ToDigest)) {
			m = append(m, fmt.Sprintf("digests %s -> %s, record %s -> %s", ev.FromDigest, ev.ToDigest, strings.Join(wantFrom, ", "), strings.Join(wantTo, ", ")))
		}
	}
	if s := signerMismatch(ev, actual, signer); s != "" {
		m = append(m, s)
	}
	return m
}

// names reports whether val, an end of a result, names artifact id, and
// whether it does so for certain: as import finds it in the graph as it is
// now. Import may have run on an earlier graph, where val was the ID the
// artifact had, or a name only it had; then it names id, but not for
// certain. A full digest names content, so it is always certain.
func (v *verifier) names(val, id string) (names, certain bool) {
	if d, ok := lineage.FullDigest(val); ok {
		return v.byDigest[d] == id, true
	}
	if val == id || v.byDigest[normDigest(val)] == id {
		return true, true
	}
	a := v.byID[id]
	n := slices.ContainsFunc(a.Series, func(m lineage.Membership) bool { return m.Version != "" && m.Ref() == val }) ||
		slices.ContainsFunc(a.Names, func(n lineage.Name) bool { return n.Name == val })
	if n {
		_, isID := v.byID[val]
		return true, !isID && v.nameCount(val) == 1
	}
	// The ID content gets from a digest: it changes when a record adds a
	// digest of a preferred algorithm.
	return slices.ContainsFunc(v.digests[id], func(d string) bool { return lineage.DigestID(d) == val }), false
}

// nameCount returns how many artifacts have n as a version or a name.
func (v *verifier) nameCount(n string) int {
	v.nameOnce.Do(func() {
		v.nameOf = map[string]int{}
		for _, a := range v.byID {
			seen := map[string]bool{}
			for _, m := range a.Series {
				if m.Version != "" {
					seen[m.Ref()] = true
				}
			}
			for _, x := range a.Names {
				seen[x.Name] = true
			}
			for x := range seen {
				v.nameOf[x]++
			}
		}
	})
	return v.nameOf[n]
}

// candidates returns the results of r that evidence ev on edge e can come
// from. A result with ev's ref comes before one without a ref, whose
// evidence has the report file as ref; one that names both ends for certain
// (names) before one that does not. Several are left when one report
// measured what were two edges then.
func (v *verifier) candidates(e *lineage.Edge, ev *lineage.Evidence, r *influence.Report) []*influence.Result {
	var best []*influence.Result
	top := -1
	for i := range r.Results {
		x := &r.Results[i]
		if x.Relation != "" && x.Relation != e.Relation || x.Ref != "" && x.Ref != ev.Ref {
			continue
		}
		from, sureFrom := v.names(x.From, e.From)
		to, sureTo := v.names(x.To, e.To)
		if !from || !to {
			continue
		}
		rank := 0
		if x.Ref != "" {
			rank += 2
		}
		if sureFrom && sureTo {
			rank++
		}
		if rank > top {
			top, best = rank, nil
		}
		if rank == top {
			best = append(best, x)
		}
	}
	return best
}

// checkInfluence lists how report r fails to produce evidence ev on edge e.
func (v *verifier) checkInfluence(e *lineage.Edge, ev *lineage.Evidence, r *influence.Report, actual lineage.Verification, signer string) []string {
	results := v.candidates(e, ev, r)
	if len(results) == 0 {
		return []string{fmt.Sprintf("wrong edge: the report has no result for %s -> %s", e.From, e.To)}
	}
	var m []string
	for i, res := range results {
		x := checkResult(ev, res)
		if i == 0 || len(x) == 0 {
			m = x
		}
		if len(x) == 0 {
			break
		}
	}
	if ev.Method != r.Method {
		m = append(m, fmt.Sprintf("method %q, record %q", ev.Method, r.Method))
	}
	if ev.ClaimedAt != r.MeasuredAt {
		m = append(m, fmt.Sprintf("claimed_at %q, record %q", ev.ClaimedAt, r.MeasuredAt))
	}
	if s := signerMismatch(ev, actual, signer); s != "" {
		m = append(m, s)
	}
	return m
}

// checkResult lists how the numbers of ev differ from those of res.
func checkResult(ev *lineage.Evidence, res *influence.Result) []string {
	var m []string
	if ev.Score == nil || *ev.Score != *res.Score {
		got := "none"
		if ev.Score != nil {
			got = fmt.Sprint(*ev.Score)
		}
		m = append(m, fmt.Sprintf("score %s, record %v", got, *res.Score))
	}
	if (ev.StdErr == nil) != (res.StdErr == nil) || (ev.StdErr != nil && *ev.StdErr != *res.StdErr) {
		m = append(m, "stderr differs from the record")
	}
	return m
}

// WriteText writes the report as origin-trace verify prints it: the counts,
// then one line per finding that is neither ok nor skipped.
func WriteText(w io.Writer, rep *Report) {
	var counts []string
	for _, c := range rep.Counts {
		counts = append(counts, fmt.Sprintf("%s=%d", c.Result, c.N))
	}
	fmt.Fprintf(w, "verified %d evidence: %s\n", rep.Evidence, strings.Join(counts, " "))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, f := range rep.Findings {
		if f.Result == OK || f.Result == Skipped {
			continue
		}
		mark := ""
		if f.Discrepancy {
			mark = "DISCREPANCY"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s [%s]\t%s\n", mark, strings.ToUpper(string(f.Result)), f.Edge, f.Type, f.Reason)
	}
	tw.Flush()
}
