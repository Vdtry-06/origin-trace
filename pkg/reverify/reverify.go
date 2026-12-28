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
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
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
	// Stored is the status the graph holds now: that of the last check when
	// there is one, else the import's.
	Stored lineage.Verification `json:"stored"`
	// Actual is what the record verifies as now: for evidence a key or
	// identity verified, by that key or identity (invalid_signature when it
	// no longer does).
	Actual lineage.Verification `json:"actual,omitempty"`
	Result Result               `json:"result"`
	Reason string               `json:"reason,omitempty"`
	// Discrepancy: the graph claims more than the records support.
	Discrepancy bool `json:"discrepancy"`
	// Checks and SignedAt are the Sigstore results, when a SigstoreVerifier
	// verified the record.
	Checks   *lineage.Checks `json:"checks,omitempty"`
	SignedAt string          `json:"signed_at,omitempty"`
	// recheck is what this check leaves on the evidence: Apply puts it in
	// the graph. nil when it found what the import stored.
	recheck *lineage.Recheck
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
		byID: map[string]lineage.Artifact{}, files: map[string]*parsed{}, bundles: map[bundleKey]Outcome{},
		digests: map[string][]string{}}
	for _, a := range g.Artifacts {
		v.byID[a.ID] = a
	}
	v.names = sync.OnceValue(func() *lineage.Resolver { return lineage.NewResolver(g.Artifacts) })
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
					f.Stored = ev.Current().Verification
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

// Apply returns a copy of g in which each evidence holds what rep found as
// its Recheck. What the import stored is not changed: a check adds what it
// found next to it, so no check loses what the import, or a signature an
// earlier check saw, said. The status that then holds (Evidence.Current) is
//   - what the record verifies as, by the key or identity that verified it
//     before when there is one, else by the best of its signatures;
//   - invalid_signature when the record does not produce the evidence or is
//     not in its file, or when the key or identity no longer verifies it;
//   - unverified when there is no file to check, or only
//     origin-trace-keyless can;
//   - invalid_signature still, for evidence imported so, until its record
//     verifies as valid.
//
// Skipped evidence keeps its status; a skipped revoked_key (no source
// record) loses signed_at and checks.
func Apply(g *lineage.Graph, rep *Report) (*lineage.Graph, error) {
	out, err := g.Clone()
	if err != nil {
		return nil, err
	}
	for _, f := range rep.Findings {
		e, _ := out.RecordedEdge(f.EdgeNumber(out))
		e.Evidence[f.EvidenceIndex].Recheck = f.recheck
	}
	return out, nil
}

// sigResult is one outcome of checking a record: one signature by one key,
// or a Sigstore bundle.
type sigResult struct {
	status   lineage.Verification
	signer   string
	checks   *lineage.Checks
	signedAt string
	reason   string // why it is not valid, when there is more to say
	sigstore bool   // from a SigstoreVerifier: checks and signedAt are known
}

// best returns the outcome that decides among rs: the first in the order of
// trust.Rank, then by the signer's name, then the latest signing time (none
// counts as the latest). It does not depend on the order of rs.
func best(rs []sigResult) sigResult {
	return slices.MinFunc(rs, func(a, b sigResult) int {
		return cmp.Or(cmp.Compare(trust.Rank(b.status), trust.Rank(a.status)), cmp.Compare(a.signer, b.signer), laterFirst(a.signedAt, b.signedAt))
	})
}

func laterFirst(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return -1
	case b == "":
		return 1
	}
	at, errA := time.Parse(time.RFC3339, a)
	bt, errB := time.Parse(time.RFC3339, b)
	if errA != nil || errB != nil {
		return cmp.Compare(b, a)
	}
	return bt.Compare(at)
}

// newRecheck is what a check that gave r leaves on ev. found says that the
// check read the record and that it produces ev; keys are the ones that
// verified a signature of the record.
func newRecheck(ev *lineage.Evidence, r sigResult, found bool, keys []string) *lineage.Recheck {
	was := stored(*ev)
	c := &lineage.Recheck{Verification: r.status, Signer: r.signer, Checks: r.checks, SignedAt: r.signedAt}
	if was == lineage.InvalidSignature && r.status != lineage.SignatureValid {
		// Evidence imported as invalid_signature counts again only when its
		// record verifies as valid.
		c.Verification, c.Signer, c.Checks, c.SignedAt = was, ev.Signer, ev.Checks, ev.SignedAt
	}
	c.Signers = lineage.SortedSigners(keys, earlierSigners(ev))
	if found && c.Verification == was && c.Signer == ev.Signer && c.SignedAt == ev.SignedAt && reflect.DeepEqual(c.Checks, ev.Checks) &&
		!slices.ContainsFunc(c.Signers, func(k string) bool { return !verifiedBy(was) || k != ev.Signer }) {
		return nil
	}
	return c
}

func earlierSigners(ev *lineage.Evidence) []string {
	if ev.Recheck == nil {
		return nil
	}
	return ev.Recheck.Signers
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

// recordSig is the outcome of verifying one record's signatures.
type recordSig struct {
	once sync.Once
	all  []sigResult
}

// recordProv is one statement's SLSA provenance, and the digests it names.
type recordProv struct {
	once       sync.Once
	prov       intoto.Provenance
	err        error
	deps, subj map[string]bool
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

// digest returns the digest of record i.
func (p *parsed) digest(i int) string {
	if len(p.stmts) > 0 {
		return p.stmts[i].Digest
	}
	return p.reports[i].Digest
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
	// names finds the artifacts influence reports name, as their import
	// does. Made when the first report is checked.
	names func() *lineage.Resolver
	// digests holds each artifact's digests as "<alg>:<hex>", normalized.
	digests map[string][]string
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
	cur := ev.Current()
	st := stored(cur)
	// valid: the graph claims the signature verified with a trusted signer,
	// now or when it was made.
	valid := st == lineage.SignatureValid || st == lineage.ValidAtSigningRevokedNow
	k := kind(ev.Type)
	path := ev.Source
	if path == "" && k == "intoto" && ev.SourceDigest == "" && pathLike(ev.Ref) {
		path = ev.Ref // graphs from before source: the in-toto ref is the file
	}
	f := Finding{Source: path}
	unverified := sigResult{status: lineage.Unverified}
	if ev.RecordPath() == "" {
		// A claim that counts (valid, or valid when signed) needs a record:
		// without one it is unverified. A revoked_key claims nothing that
		// counts and stays as recorded, but whatever it says about the
		// signature (signed_at, checks) is dropped.
		f.recheck = ev.Recheck
		switch {
		case valid:
			f.Result, f.Discrepancy = UnbackedValid, true
			f.Reason = fmt.Sprintf("verification %s but no source file to re-verify", st)
			f.recheck = newRecheck(ev, unverified, false, nil)
		case st == lineage.RevokedKey:
			f.Result, f.Reason = Skipped, NoRecordReason
			if cur.Checks != nil || cur.SignedAt != "" {
				f.recheck = newRecheck(ev, sigResult{status: st, signer: cur.Signer}, false, nil)
			}
		default:
			f.Result, f.Reason = Skipped, "no signed record to re-verify"
		}
		return f
	}

	rel, ok := v.within(path)
	if !ok {
		f.Result, f.Discrepancy = OutsideBase, true
		f.Reason = fmt.Sprintf("source is outside the base %s; not opened", v.shownBase)
		f.recheck = newRecheck(ev, unverified, false, nil)
		return f
	}
	invalid := sigResult{status: lineage.InvalidSignature}
	p := v.load(rel, k)
	if p.err != nil {
		f.recheck = newRecheck(ev, unverified, false, nil)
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
			f.recheck = newRecheck(ev, invalid, false, nil)
		}
		return f
	}

	rec := v.lookUp(e, ev, p, k)
	needsKeyless := func(why string) Finding {
		f.Result, f.Reason = NeedsKeyless, why+"; "+KeylessHint
		f.recheck = newRecheck(ev, unverified, false, rec.keys)
		return f
	}
	switch {
	case rec.unchecked && !rec.matched && (rec.mismatch == nil || ev.SourceDigest == ""):
		return needsKeyless("Sigstore bundle signed keyless")
	case v.sigstore == nil && k == "intoto" && cur.Checks != nil && (rec.matched || rec.unchecked || rec.mismatch != nil):
		return needsKeyless("checked by origin-trace-keyless (checks, signed_at)")
	case !rec.matched:
		// When the evidence has no source_digest, a record that does not
		// produce it is another record.
		f.recheck = newRecheck(ev, invalid, false, rec.keys)
		switch {
		case rec.mismatch != nil && ev.SourceDigest == "":
			f.Result, f.Discrepancy = RecordNotFound, valid
			f.Reason = "no record in the source produces this evidence (" + strings.Join(rec.mismatch, "; ") + ")"
		case rec.mismatch != nil:
			f.Result, f.Discrepancy = ContentMismatch, true
			f.Reason = strings.Join(rec.mismatch, "; ")
		case ev.SourceDigest == "":
			f.Result, f.Discrepancy = RecordNotFound, valid
			f.Reason = "no record in the source"
		default:
			f.Result, f.Discrepancy = RecordNotFound, valid
			f.Reason = "no record in the source has source_digest " + ev.SourceDigest
		}
		return f
	}

	top := best(rec.results)
	if rec.unchecked && !verifiedBy(stored(*ev)) && top.status != lineage.SignatureValid {
		return needsKeyless("one of the record's envelopes is a Sigstore bundle signed keyless")
	}
	r, gone := top, false
	if verifiedBy(stored(*ev)) && top.status != lineage.Unverified {
		// A key or identity verified the record before: what it says now
		// decides, not what another one says.
		var own []sigResult
		for _, x := range rec.results {
			if verifiedBy(x.status) && x.signer == ev.Signer {
				own = append(own, x)
			}
		}
		if gone = len(own) == 0; gone {
			r = invalid
		} else {
			r = best(own)
		}
	}
	f.Actual, f.Checks, f.SignedAt = r.status, r.checks, r.signedAt
	left := r
	if r.sigstore && ev.SignedAt != "" && r.status == stored(*ev) && r.signedAt != ev.SignedAt {
		left = invalid
	}
	// A record that is there but could not be checked (a report signed
	// keyless) confirms nothing, as one that is not found.
	f.recheck = newRecheck(ev, left, r.status != lineage.Unverified, rec.keys)

	var differs []string
	if verifiedBy(st) && !slices.Contains(rec.keys, cur.Signer) {
		var same []sigResult
		for _, x := range rec.results {
			if x.status == st {
				same = append(same, x)
			}
		}
		if len(same) > 0 {
			differs = append(differs, fmt.Sprintf("signer %q, record %q", cur.Signer, best(same).signer))
		}
	}
	if r.sigstore && cur.SignedAt != "" && r.status == st && cur.SignedAt != r.signedAt {
		differs = append(differs, fmt.Sprintf("signed_at %q, record %q", cur.SignedAt, r.signedAt))
	}
	if len(differs) > 0 {
		f.Result, f.Discrepancy = ContentMismatch, true
		f.Reason = strings.Join(differs, "; ")
		return f
	}
	switch {
	case r.status == st:
		f.Result = OK
	case valid:
		f.Result, f.Discrepancy = Downgraded, true
		f.Reason = fmt.Sprintf("graph says %s, record verifies as %s", st, r.status)
	case r.status == lineage.SignatureValid:
		f.Result = Upgraded
		f.Reason = statusReason(cur, st, r.status, r.signer)
	default:
		f.Result = StatusChanged
		f.Reason = statusReason(cur, st, r.status, r.signer)
	}
	if gone && f.Result != OK {
		f.Reason = fmt.Sprintf("graph says %s, but %s does not verify the record, which verifies as %s", st, orNone(ev.Signer), top.status)
		if verifiedBy(top.status) {
			f.Reason += ", signed by " + top.signer
		}
	}
	if r.reason != "" && r.status != lineage.SignatureValid {
		f.Reason = strings.TrimPrefix(f.Reason+"; "+r.reason, "; ")
	}
	if f.Result == StatusChanged && f.recheckStatus(ev) != r.status {
		f.Reason += fmt.Sprintf("; imported as %s, so it stays that until its record verifies as valid", stored(*ev))
	}
	return f
}

// recheckStatus is the status ev has after f.
func (f *Finding) recheckStatus(ev *lineage.Evidence) lineage.Verification {
	if f.recheck != nil {
		return f.recheck.Verification
	}
	return stored(*ev)
}

func orNone(signer string) string {
	if signer == "" {
		return "no named signer"
	}
	return signer
}

// lookedUp is what a source file says about one evidence.
type lookedUp struct {
	// matched: a record that could be checked produces the evidence;
	// results are the outcomes of every signature of every envelope that
	// holds it.
	matched bool
	results []sigResult
	// keys verified a signature of the record, whether or not the record
	// produces the evidence.
	keys []string
	// mismatch says how the record fails to produce the evidence.
	mismatch []string
	// unchecked: an envelope only origin-trace-keyless can check holds the
	// record.
	unchecked bool
}

// lookUp checks every envelope of p that holds the record of ev, with every
// signature: one file can hold the same record signed by two keys.
func (v *verifier) lookUp(e *lineage.Edge, ev *lineage.Evidence, p *parsed, k string) lookedUp {
	var out lookedUp
	mismatch := func(i int) []string {
		if k == "intoto" {
			return v.checkIntoto(e, ev, p, i)
		}
		return v.checkInfluence(e, ev, &p.reports[i])
	}
	unchecked := func(i int) bool { return k == "intoto" && v.sigstore == nil && p.stmts[i].Keyless }
	recs := p.records(ev.SourceDigest)
	if ev.SourceDigest == "" {
		// Graphs from before source_digest: the record is the first one
		// that produces the evidence.
		all := recs
		recs = nil
		for _, i := range all {
			if unchecked(i) {
				out.unchecked = true
				continue
			}
			m := mismatch(i)
			if len(m) == 0 {
				recs, out.unchecked = p.byDigest[p.digest(i)], false
				break
			}
			if out.mismatch == nil {
				out.mismatch = m
			}
		}
	}
	for _, i := range recs {
		if unchecked(i) {
			out.unchecked = true
			continue
		}
		var rs []sigResult
		if k == "intoto" {
			rs = v.statementSigs(p, i)
		} else {
			rs = v.reportSigs(p, i)
		}
		for _, r := range rs {
			if verifiedBy(r.status) {
				out.keys = append(out.keys, r.signer)
			}
		}
		if k == "intoto" && v.sigstore != nil && p.stmts[i].Bundle != nil {
			// The bundle's own check decides, with its timestamps.
			o := v.verifyBundle(p, i, *ev, v.byID[e.To].Digest())
			rs = []sigResult{{status: o.Status, signer: o.Signer, checks: o.Checks, signedAt: o.SignedAt, reason: o.Reason, sigstore: true}}
			if verifiedBy(o.Status) {
				out.keys = append(out.keys, o.Signer)
			}
		}
		if m := mismatch(i); len(m) > 0 {
			if out.mismatch == nil {
				out.mismatch = m
			}
			continue
		}
		out.matched = true
		out.results = append(out.results, rs...)
	}
	return out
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

// statementSigs verifies every signature of statement i of p, once, with
// every key. The claim the scopes are checked against comes from the
// provenance parsed once for the statement (provenance), not parsed again.
func (v *verifier) statementSigs(p *parsed, i int) []sigResult {
	r := &p.sigs[i]
	r.once.Do(func() {
		rp := v.provenance(p, i)
		c := intoto.ClaimFrom(p.stmts[i], rp.prov, rp.err)
		r.all = sigResults(intoto.VerifyEach(p.stmts[i], v.trust, &c))
	})
	return r.all
}

// reportSigs verifies every signature of report i of p, once, as
// statementSigs does.
func (v *verifier) reportSigs(p *parsed, i int) []sigResult {
	r := &p.sigs[i]
	r.once.Do(func() { r.all = sigResults(influence.VerifyEach(p.reports[i], v.trust)) })
	return r.all
}

func sigResults(rs []trust.Result) []sigResult {
	out := make([]sigResult, len(rs))
	for i, r := range rs {
		out[i] = sigResult{status: r.Status, signer: r.KeyID, reason: r.Reason}
	}
	return out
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

func digestSet(rds []intoto.ResourceDescriptor) map[string]bool {
	out := map[string]bool{}
	for _, d := range rds {
		dgs, _ := lineage.AcceptedDigests(d.Digest)
		for _, x := range dgs {
			out[x] = true
		}
	}
	return out
}

// anyDigest reports whether one of artifact id's digests is in set.
func (v *verifier) anyDigest(id string, set map[string]bool) bool {
	for _, d := range v.digests[id] {
		if set[d] {
			return true
		}
	}
	return false
}

// namedDigest reports whether d is in set, the digests a record names, and is
// one of artifact id's digests.
func (v *verifier) namedDigest(id, d string, set map[string]bool) bool {
	d = normDigest(d)
	return set[d] && slices.Contains(v.digests[id], d)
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
func (v *verifier) checkIntoto(e *lineage.Edge, ev *lineage.Evidence, p *parsed, i int) []string {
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
			"if this graph was imported by one, import its attestations into a new graph (importing again into this one keeps the old evidence). "+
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
		// Any digest the record names and the artifact has: a later record
		// can give the artifact a digest of a preferred algorithm.
		if ev.ByName {
			if ev.FromDigest != "" {
				m = append(m, fmt.Sprintf("from_digest %s, but the record binds no digest for this input", ev.FromDigest))
			}
		} else if !v.namedDigest(e.From, ev.FromDigest, deps) {
			m = append(m, fmt.Sprintf("from_digest %q is not a digest of %s that the record names", ev.FromDigest, e.From))
		}
		if !v.namedDigest(e.To, ev.ToDigest, subj) {
			m = append(m, fmt.Sprintf("to_digest %q is not a digest of %s that the record names", ev.ToDigest, e.To))
		}
	}
	return m
}

// checkInfluence lists how report r fails to produce evidence ev on edge e:
// nil when one of its results gives this measurement of this edge. A report
// can have several results for one edge, so all are looked at. A result
// without a ref got its ref from the path given to import, which is not known
// here, so it matches any.
func (v *verifier) checkInfluence(e *lineage.Edge, ev *lineage.Evidence, r *influence.Report) []string {
	means := func(text, id string) bool {
		i, _, err := v.names().Find(text)
		return err == nil && v.g.Artifacts[i].ID == id
	}
	var first []string
	for i := range r.Results {
		x := &r.Results[i]
		if x.Relation != "" && x.Relation != e.Relation || x.Ref != "" && x.Ref != ev.Ref || !means(x.From, e.From) || !means(x.To, e.To) {
			continue
		}
		m := measurementDiffers(ev, r, x)
		if len(m) == 0 {
			return nil
		}
		if first == nil {
			first = m
		}
	}
	if first == nil {
		return []string{fmt.Sprintf("wrong edge: the report has no result for %s -> %s", e.From, e.To)}
	}
	return first
}

// measurementDiffers lists the fields of ev that are not those of result x
// of r.
func measurementDiffers(ev *lineage.Evidence, r *influence.Report, x *influence.Result) []string {
	var m []string
	if ev.Method != r.Method {
		m = append(m, fmt.Sprintf("method %q, record %q", ev.Method, r.Method))
	}
	if ev.Score == nil || *ev.Score != *x.Score {
		got := "none"
		if ev.Score != nil {
			got = fmt.Sprint(*ev.Score)
		}
		m = append(m, fmt.Sprintf("score %s, record %v", got, *x.Score))
	}
	if (ev.StdErr == nil) != (x.StdErr == nil) || (ev.StdErr != nil && *ev.StdErr != *x.StdErr) {
		m = append(m, "stderr differs from the record")
	}
	if ev.ClaimedAt != r.MeasuredAt {
		m = append(m, fmt.Sprintf("claimed_at %q, record %q", ev.ClaimedAt, r.MeasuredAt))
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
