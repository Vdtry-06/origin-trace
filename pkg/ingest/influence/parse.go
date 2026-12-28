// Package influence imports influence measurements (ablation, training-data
// attribution, ...) into an origin-trace graph as influence evidence on
// existing edges.
//
// Formats:
//
//	influence report v0 (this project)  docs/schemas/influence-report.json
//	  {"version": "origin-trace/influence-report/v0", "method": "...",
//	   "measured_at": "<RFC 3339>", "results": [{"from": "<id|digest>",
//	   "to": "<id|digest>", "relation": "...", "score": 0..1, "ref": "..."}]}
//
//	signed report: an in-toto Statement v1 whose predicateType is
//	PredicateType and whose predicate is the report, in a DSSE envelope.
//	Decoding and signature checks reuse pkg/ingest/intoto and pkg/trust,
//	which cite the in-toto, DSSE and bundle specifications they follow.
//
// A report says what someone measured. The score's meaning depends on the
// method, so scores from different methods are not comparable.
package influence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const (
	// Version identifies the report format.
	Version = "origin-trace/influence-report/v0"
	// PredicateType marks an in-toto Statement whose predicate is a report.
	PredicateType = "https://github.com/Vdtry-06/origin-trace/influence-report/v0"
)

// Report is one influence report.
type Report struct {
	Version    string   `json:"version"`
	Method     string   `json:"method"`
	MeasuredAt string   `json:"measured_at"`
	Results    []Result `json:"results"`

	// Source locates the report (file path); set by the caller. It is the
	// default evidence ref.
	Source string `json:"-"`
	// SourceFile is the report file relative to the graph's directory (set by
	// the caller); it becomes evidence.source.
	SourceFile string `json:"-"`
	// Digest identifies the record in the file (see intoto.RecordDigest); it
	// becomes evidence.source_digest.
	Digest string `json:"-"`
	// Statement is the in-toto Statement the report came from; nil for a
	// bare report.
	Statement *intoto.Statement `json:"-"`
	// Signer and Verification are set by Verify.
	Signer       string               `json:"-"`
	Verification lineage.Verification `json:"-"`
	// ScopeReason says why the report is out_of_scope; set by Verify.
	ScopeReason string `json:"-"`
}

// Claim is what report r says about itself, for a trust-root scope (RFC
// 0004): influence evidence by method r.Method about each result's to.
func (r Report) Claim() trust.Claim {
	c := trust.Claim{Evidence: []lineage.EvidenceType{lineage.Influence}, Method: r.Method}
	for _, res := range r.Results {
		c.Subjects = append(c.Subjects, res.To)
	}
	return c
}

// Result is one measurement: how much From influenced To.
type Result struct {
	From     string   `json:"from"`
	To       string   `json:"to"`
	Relation string   `json:"relation,omitempty"`
	Score    *float64 `json:"score"`
	// StdErr is the standard error of Score, if the method reports one.
	StdErr *float64 `json:"stderr,omitempty"`
	Ref    string   `json:"ref,omitempty"`
}

// Signed reports whether the report came from a DSSE envelope.
func (r Report) Signed() bool { return r.Statement != nil && r.Statement.Envelope != nil }

// Parse reads reports from r. Each JSON value is a bare report, a DSSE
// envelope, or a bare in-toto Statement; JSON Lines bundles work. In-toto
// statements with another predicateType, and envelopes that are not in-toto,
// are skipped and reported in the returned warnings.
func Parse(r io.Reader) ([]Report, []string, error) {
	dec := json.NewDecoder(r)
	var reports []Report
	var warns []string
	for n := 1; ; n++ {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("value %d: %w", n, err)
		}
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, nil, fmt.Errorf("value %d: not a JSON object", n)
		}
		_, isEnv := probe["payloadType"]
		_, isStmt := probe["_type"]
		if !isEnv && !isStmt {
			rep, err := decodeReport(raw)
			rep.Digest = intoto.RecordDigest(raw)
			if err != nil {
				return nil, nil, fmt.Errorf("value %d: %w", n, err)
			}
			reports = append(reports, rep)
			continue
		}
		stmts, err := intoto.Parse(bytes.NewReader(raw))
		if err != nil {
			if errors.Is(err, intoto.ErrNoAttestation) {
				warns = append(warns, fmt.Sprintf("value %d: skipped: DSSE payload is not an in-toto statement", n))
				continue
			}
			return nil, nil, fmt.Errorf("value %d: %w", n, err)
		}
		for i := range stmts {
			st := stmts[i]
			if st.PredicateType != PredicateType {
				warns = append(warns, fmt.Sprintf("value %d: skipped: predicateType %q is not %s", n, st.PredicateType, PredicateType))
				continue
			}
			rep, err := decodeReport(st.Predicate)
			if err != nil {
				return nil, nil, fmt.Errorf("value %d: predicate: %w", n, err)
			}
			rep.Statement = &st
			rep.Digest = st.Digest
			reports = append(reports, rep)
		}
	}
	if len(reports) == 0 {
		return nil, warns, errors.New("no influence report found")
	}
	return reports, warns, nil
}

// decodeReport decodes and checks one report, rejecting unknown fields.
func decodeReport(b []byte) (Report, error) {
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return rep, fmt.Errorf("influence report: %w", err)
	}
	if rep.Version != Version {
		return rep, fmt.Errorf("version %q is not %q", rep.Version, Version)
	}
	if rep.Method == "" {
		return rep, errors.New("method is required")
	}
	if _, err := time.Parse(time.RFC3339, rep.MeasuredAt); err != nil {
		return rep, fmt.Errorf("measured_at %q is not RFC 3339", rep.MeasuredAt)
	}
	if len(rep.Results) == 0 {
		return rep, errors.New("results is empty")
	}
	for i, r := range rep.Results {
		switch {
		case r.From == "" || r.To == "":
			return rep, fmt.Errorf("results[%d]: from and to are required", i)
		case r.Score == nil:
			return rep, fmt.Errorf("results[%d]: score is required", i)
		case *r.Score < 0 || *r.Score > 1:
			return rep, fmt.Errorf("results[%d]: score %v is outside [0,1]", i, *r.Score)
		case r.StdErr != nil && (*r.StdErr < 0 || *r.StdErr > 1):
			return rep, fmt.Errorf("results[%d]: stderr %v is outside [0,1]", i, *r.StdErr)
		}
	}
	return rep, nil
}

// Verify sets Signer and Verification on each report:
//   - bare report, or in-toto Statement without an envelope: unsigned;
//   - DSSE envelope without a trust root: unverified (Signer = claimed keyid);
//   - DSSE envelope with a trust root: as for in-toto attestations.
func Verify(reports []Report, root *trust.Root) {
	for i := range reports {
		r := &reports[i]
		if !r.Signed() {
			r.Signer, r.Verification = "", lineage.Unsigned
			continue
		}
		st := *r.Statement
		c := r.Claim()
		intoto.VerifyAs(&st, root, &c)
		r.Signer, r.Verification, r.ScopeReason = st.Signer, st.Verification, st.ScopeReason
	}
}

// VerifyEach returns the outcome of every signature of r with every key of
// root, as intoto.VerifyEach does.
func VerifyEach(r Report, root *trust.Root) []trust.Result {
	if !r.Signed() {
		return []trust.Result{{Status: lineage.Unsigned}}
	}
	c := r.Claim()
	return intoto.VerifyEach(*r.Statement, root, &c)
}
