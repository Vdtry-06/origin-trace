// Package audit assembles one report for an auditor from the three analyses
// origin-trace already has: verify (re-reading the source records, when a
// trust root is given), coverage (what the graph does not back) and impact
// (what an event reaches, and why). It adds no analysis of its own; it
// joins the three on the edges they share and states their limits.
package audit

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
)

// Schema names the JSON layout of Report, described by
// docs/schemas/audit-report-v1.json. A release may add fields to it under
// the same name; a change that is not compatible gets a new name.
const Schema = "origin-trace/audit-report/v1"

// Version is the name the JSON layout had before Schema. It is kept in
// every report, unchanged, for readers that check it.
const Version = "origin-trace/audit-report/v0"

// Exit codes, as the CLI uses them.
const (
	ExitOK          = 0
	ExitImpact      = 3
	ExitDiscrepancy = 4
)

// File is an input file: its path exactly as the user gave it, and the
// sha256 of its bytes.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Settings records how the report was produced.
type Settings struct {
	Mode     impact.Mode `json:"mode"`
	Policy   string      `json:"policy,omitempty"`
	Reverify bool        `json:"reverify"`
	// Base is the -base directory as given; empty means the graph's directory.
	Base string `json:"base,omitempty"`
}

// EvidenceRow is one piece of evidence on a hop.
type EvidenceRow struct {
	Type lineage.EvidenceType `json:"type"`
	// Recorded is the verification stored in the graph.
	Recorded lineage.Verification `json:"recorded,omitempty"`
	// Reverified is verify's result for this evidence ("" when verify did not run).
	Reverified  reverify.Result      `json:"reverified,omitempty"`
	Actual      lineage.Verification `json:"actual,omitempty"`
	Discrepancy bool                 `json:"discrepancy,omitempty"`
	// Checks and SignedAt are the separate results origin-trace-keyless
	// recorded (signature, identity) and its verified signing time.
	Checks   *lineage.Checks `json:"checks,omitempty"`
	SignedAt string          `json:"signed_at,omitempty"`
	Signer   string          `json:"signer,omitempty"`
	Ref      string          `json:"ref,omitempty"`
	Source   string          `json:"source,omitempty"`
	Score    *float64        `json:"score,omitempty"`
	Method   string          `json:"method,omitempty"`
}

// Hop is one edge of an explanation path, with its evidence.
type Hop struct {
	Edge     string        `json:"edge"`
	Verdict  impact.Status `json:"verdict"`
	Note     string        `json:"note"`
	Evidence []EvidenceRow `json:"evidence"`
}

// Finding is the outcome for one artifact under one policy.
type Finding struct {
	Artifact string `json:"artifact"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Digest   string `json:"digest,omitempty"`
	Version  string `json:"version,omitempty"`
	Series   string `json:"series,omitempty"`
	// Aliases are other versions of the series with the same content.
	Aliases []string      `json:"aliases,omitempty"`
	Status  impact.Status `json:"status"`
	Reason  string        `json:"reason"`
	Caveat  string        `json:"caveat,omitempty"`
	// NoMargin: cleared, resting on a measurement with no margin
	// (impact.Finding.NoMargin).
	NoMargin bool `json:"no_clear_margin,omitempty"`
	// NameJoins are the records joined to this artifact by URI alone (a
	// name), not by digest.
	NameJoins []lineage.NameJoin `json:"name_joins,omitempty"`

	// The explanation path is read from the impact finding, with each hop's
	// evidence looked up when it is written: a report never holds the paths
	// of all findings at once (#35). Path, OwnHops and Parent read it.
	imp    impact.Finding
	rows   *evidenceRows
	anchor string // the HTML id of this finding's section
	parent string // the anchor of the finding whose path this one continues
	hole   string // set only while Report.JSON marshals a skeleton
}

// findingJSON is a finding as JSON has it: the whole path, every hop with
// its evidence.
type findingJSON struct {
	Artifact  string             `json:"artifact"`
	Name      string             `json:"name,omitempty"`
	Kind      string             `json:"kind,omitempty"`
	Digest    string             `json:"digest,omitempty"`
	Version   string             `json:"version,omitempty"`
	Series    string             `json:"series,omitempty"`
	Aliases   []string           `json:"aliases,omitempty"`
	Status    impact.Status      `json:"status"`
	Basis     string             `json:"basis,omitempty"`
	Reason    string             `json:"reason"`
	Caveat    string             `json:"caveat,omitempty"`
	NoMargin  bool               `json:"no_clear_margin,omitempty"`
	NameJoins []lineage.NameJoin `json:"name_joins,omitempty"`
	Path      []Hop              `json:"path"`
}

// MarshalJSON writes the finding with its whole path.
func (f Finding) MarshalJSON() ([]byte, error) {
	if f.hole != "" {
		return json.Marshal(f.hole)
	}
	return json.Marshal(findingJSON{Artifact: f.Artifact, Name: f.Name, Kind: f.Kind, Digest: f.Digest, Version: f.Version,
		Series: f.Series, Aliases: f.Aliases, Status: f.Status, Basis: f.imp.Basis(), Reason: f.Reason, Caveat: f.Caveat, NoMargin: f.NoMargin, NameJoins: f.NameJoins,
		Path: f.Path()})
}

// versionOf returns the version of a that a finding shows, its series, and
// the other versions of that series with a's content (aliases), sorted: the
// version that is a's ID if there is one, else the first by series and
// version.
func versionOf(a lineage.Artifact) (version, series string, aliases []string) {
	own, ok := a.Version()
	if !ok {
		return "", "", nil
	}
	for _, m := range a.Series {
		if m.Version != "" && m.Ref() == a.ID {
			own = m
		}
	}
	for _, m := range a.Series {
		if m.Series == own.Series && m.Version != "" && m.Version != own.Version && !slices.Contains(aliases, m.Ref()) {
			aliases = append(aliases, m.Ref())
		}
	}
	slices.Sort(aliases)
	return own.Version, own.Series, aliases
}

// Path returns the whole explanation path from the source, each hop with
// its evidence.
func (f Finding) Path() []Hop { return f.hopsFrom(0) }

// OwnHops returns the hops of the path after the ones it shares with its
// parent (see Parent): all of them when there is no parent.
func (f Finding) OwnHops() []Hop {
	_, n := f.imp.Parent()
	return f.hopsFrom(n)
}

func (f Finding) hopsFrom(from int) []Hop {
	path := []Hop{}
	for _, h := range f.imp.Hops(from) {
		path = append(path, f.rows.hop(h))
	}
	return path
}

// Len returns the number of hops on the path.
func (f Finding) Len() int { return f.imp.Len() }

// Source returns the artifact the path starts from.
func (f Finding) Source() string { return f.imp.Source() }

// Parent returns the artifact whose path this one continues and the number
// of hops they share ("", 0 when there is none); both findings are under
// the same policy.
func (f Finding) Parent() (string, int) { return f.imp.Parent() }

// Anchor is the id of the finding's section in HTML and Markdown: its
// position, not its ID, which is data (#35).
func (f Finding) Anchor() string { return f.anchor }

// ParentAnchor is the anchor of the parent's section ("" when none).
func (f Finding) ParentAnchor() string { return f.parent }

// evidenceRows builds the evidence rows of a hop from the recorded graph
// and verify's results.
type evidenceRows struct {
	recorded *lineage.Graph
	verified map[[2]int]reverify.Finding
}

func (r *evidenceRows) hop(h impact.Hop) Hop {
	hop := Hop{Edge: h.Edge, Verdict: h.Verdict, Note: h.Note, Evidence: []EvidenceRow{}}
	if r == nil {
		return hop
	}
	// The hop's edge by index, not by its key: two edges can share a key
	// (#43). The re-verified copy impact ran on has the edges in the same
	// order as Recorded; the key check guards against any other graph.
	if ei, ok := h.EdgeIndex(); ok && ei < r.recorded.NumRecorded() {
		e, _ := r.recorded.RecordedEdge(ei)
		if e.Key() != h.Edge {
			return hop
		}
		for vi, ev := range e.Evidence {
			ev = ev.Current()
			row := EvidenceRow{Type: ev.Type, Recorded: ev.Verification, Checks: ev.Checks, SignedAt: ev.SignedAt, Signer: ev.Signer,
				Ref: ev.Ref, Source: ev.Source, Score: ev.Score, Method: ev.Method}
			if vf, ok := r.verified[[2]int{ei, vi}]; ok {
				row.Reverified, row.Actual, row.Discrepancy = vf.Result, vf.Actual, vf.Discrepancy
			}
			hop.Evidence = append(hop.Evidence, row)
		}
	}
	return hop
}

// PolicyResult is the outcome under one policy.
type PolicyResult struct {
	Policy      lineage.Policy `json:"policy"`
	Affected    int            `json:"affected"`
	NeedsReview int            `json:"needs_review"`
	Cleared     int            `json:"cleared"`
	Findings    []Finding      `json:"findings"`
	// Gaps ranks what to fill first; present only when the policy has
	// needs_review findings (docs/rfc/0002-gap-leverage.md).
	Gaps *impact.GapReport `json:"gaps,omitempty"`
}

// leftOutGap is the Metric of a Gap that is an edge left out for a cycle,
// named after the coverage report's list.
const leftOutGap = "left_out_edges"

// Gap is a coverage gap that lies on a path the event reaches.
type Gap struct {
	Metric string `json:"metric"`
	Item   string `json:"item"`
}

// Coverage is the coverage section: the gaps on the event's paths first,
// then the whole graph's metrics.
type Coverage struct {
	OnPaths []Gap           `json:"on_paths"`
	Graph   coverage.Report `json:"graph"`
}

// Verify is the verify section; nil in Report when verify did not run.
type Verify struct {
	Evidence      int                `json:"evidence"`
	Discrepancies int                `json:"discrepancies"`
	Counts        []reverify.Count   `json:"counts"`
	Findings      []reverify.Finding `json:"findings"` // only results other than ok and skipped
}

// Summary is the short conclusion.
type Summary struct {
	Affected      int  `json:"affected"`
	NeedsReview   int  `json:"needs_review"`
	Cleared       int  `json:"cleared"`
	VerifyRan     bool `json:"verify_ran"`
	Discrepancies int  `json:"discrepancies"`
	// NeedsKeyless counts the evidence verify did not check because only
	// origin-trace-keyless can (keyless Sigstore records); OnPaths those on
	// an edge between artifacts the event reaches. Both 0 when verify did
	// not run: then it is not known.
	NeedsKeyless        int `json:"needs_keyless"`
	NeedsKeylessOnPaths int `json:"needs_keyless_on_paths"`
	// Text is the conclusion as sentences, the same in every format. It
	// contains data (policy IDs), so renderers escape it as data.
	Text []string `json:"text"`
}

// Report is the audit report.
type Report struct {
	Schema      string        `json:"schema"`
	Version     string        `json:"version"`
	ToolVersion string        `json:"tool_version"`
	GeneratedAt string        `json:"generated_at"`
	Graph       File          `json:"graph"`
	Trust       *File         `json:"trust,omitempty"`
	Settings    Settings      `json:"settings"`
	Event       lineage.Event `json:"event"`
	// Sources are the artifacts the event's target names when it names a
	// dataset series: every version (see impact.Report.Sources).
	Sources     []string       `json:"sources,omitempty"`
	Summary     Summary        `json:"summary"`
	Notes       []string       `json:"notes,omitempty"`
	Policies    []PolicyResult `json:"policies"`
	Coverage    Coverage       `json:"coverage"`
	Verify      *Verify        `json:"verify,omitempty"`
	Imports     Imports        `json:"imports"`
	Limitations []string       `json:"limitations"`
}

// Imports adds up the import reports given to the audit (import -report).
// Reports is 0 when none was given: whether an import left out records is
// then not known, not "none". The counts are of the reports on the chain
// (Chain): a stray report is of another graph's history, or cannot be
// placed in this one's.
type Imports struct {
	Reports int `json:"reports"`
	// Chain says whether the reports lead to the audited graph.
	Chain ImportChain `json:"chain"`
	// Failed counts imports that failed, by error kind in FailedKinds:
	// their records are not in the graph.
	Failed      int            `json:"failed"`
	FailedKinds map[string]int `json:"failed_kinds"`
	RecordsRead int            `json:"records_read"`
	// LeftOut counts records, or parts of them, left out, by reason code
	// in Skipped.
	LeftOut int            `json:"left_out"`
	Skipped map[string]int `json:"skipped"`
}

// ImportChain is importreport.Chain of the reports against the audited
// graph: its status (importreport.ChainUnknown, ChainComplete, ChainStale
// or ChainBroken), how many reports are on the chain, the breaks in it,
// and how many reports are stray, not counted.
type ImportChain struct {
	Status  string `json:"status"`
	OnChain int    `json:"on_chain"`
	Gaps    int    `json:"gaps"`
	Stray   int    `json:"stray"`
}

// importsOf adds up the reports on the chain that leads to the graph whose
// file has the sha256 graph (hex).
func importsOf(reports []*importreport.Report, graph string) Imports {
	ch := importreport.Chain(reports, "sha256:"+graph)
	im := Imports{Reports: len(reports), FailedKinds: map[string]int{}, Skipped: map[string]int{},
		Chain: ImportChain{Status: ch.Status, OnChain: len(reports) - ch.Stray(), Gaps: ch.Gaps, Stray: ch.Stray()}}
	for i, r := range reports {
		if !ch.OnChain[i] {
			continue
		}
		if r.Outcome == importreport.Error {
			im.Failed++
			im.FailedKinds[r.ErrorKind]++
		}
		im.RecordsRead += r.RecordsRead
		for code, n := range r.Skipped {
			im.Skipped[code] += n
			im.LeftOut += n
		}
	}
	return im
}

// countList is "a: 1, b: 2" in key order.
func countList(m map[string]int) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("`%s`: %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// Input is everything Build joins. Recorded is the graph as stored; when
// Settings.Reverify is set, the impact and coverage reports were computed on
// the re-verified copy.
type Input struct {
	ToolVersion string
	GeneratedAt string
	Graph       File
	Trust       *File
	Settings    Settings
	Event       lineage.Event
	Recorded    *lineage.Graph
	Impact      *impact.Report
	Coverage    coverage.Report
	Verify      *reverify.Report // nil when verify did not run
	// ImportReports are the reports import -report wrote; none means not
	// known.
	ImportReports []*importreport.Report
	// Gaps is impact.RankGaps of Impact: one entry per result, nil when
	// none was ranked.
	Gaps []*impact.GapReport
}

// Build joins the analyses into one report.
func Build(in Input) *Report {
	r := &Report{
		Schema: Schema, Version: Version, ToolVersion: in.ToolVersion, GeneratedAt: in.GeneratedAt,
		Graph: in.Graph, Trust: in.Trust, Settings: in.Settings, Event: in.Event,
		Sources: in.Impact.Sources, Notes: in.Impact.Notes,
	}
	// impact may have normalized the target (a Postgres host typed in
	// uppercase, #54); the report names what the analysis used.
	if t := in.Impact.Event.Target; t != "" {
		r.Event.Target = t
	}
	artifacts := map[string]lineage.Artifact{}
	for _, a := range in.Recorded.Artifacts {
		artifacts[a.ID] = a
	}
	rows := &evidenceRows{recorded: in.Recorded, verified: map[[2]int]reverify.Finding{}}
	if in.Verify != nil {
		for _, f := range in.Verify.Findings {
			rows.verified[[2]int{f.EdgeNumber(in.Recorded), f.EvidenceIndex}] = f
		}
	}

	reached := map[string]bool{r.Event.Target: true}
	for _, s := range in.Impact.Sources {
		reached[s] = true
	}
	for k, pr := range in.Impact.Results {
		res := PolicyResult{Policy: pr.Policy, Findings: []Finding{}}
		if k < len(in.Gaps) {
			res.Gaps = in.Gaps[k]
		}
		anchors := map[string]string{}
		for i, f := range pr.Findings {
			anchors[f.Artifact] = fmt.Sprintf("p%d-f%d", k+1, i+1)
		}
		for _, f := range pr.Findings {
			a := artifacts[f.Artifact]
			version, series, aliases := versionOf(a)
			out := Finding{Artifact: f.Artifact, Name: a.Name, Kind: a.Kind, Digest: a.Digest(), Version: version, Series: series, Aliases: aliases, NameJoins: a.NameJoins(),
				Status: f.Status, Reason: f.Reason(), Caveat: f.Caveat, NoMargin: f.NoMargin, imp: f, rows: rows, anchor: anchors[f.Artifact]}
			if p, _ := f.Parent(); p != "" {
				out.parent = anchors[p]
			}
			switch f.Status {
			case impact.Affected:
				res.Affected++
			case impact.NeedsReview:
				res.NeedsReview++
			default:
				res.Cleared++
			}
			reached[f.Artifact] = true
			if s := f.Source(); s != "" && in.Event.Type != lineage.KeyRevoked {
				// A source, or the table a finding of a version event
				// derives from without a version (impact's table scope).
				// A key revocation's paths start at signed edges, not at
				// what the event names: unchanged.
				reached[s] = true
			}
			res.Findings = append(res.Findings, out)
		}
		r.Summary.Affected += res.Affected
		r.Summary.NeedsReview += res.NeedsReview
		r.Summary.Cleared += res.Cleared
		r.Policies = append(r.Policies, res)
	}

	graphCov := in.Coverage
	graphCov.Schema = ""
	r.Coverage = Coverage{OnPaths: onPaths(in.Coverage, in.Recorded, reached), Graph: graphCov}
	if in.Verify != nil {
		v := &Verify{Evidence: in.Verify.Evidence, Discrepancies: in.Verify.Discrepancies,
			Counts: in.Verify.Counts, Findings: []reverify.Finding{}}
		for _, f := range in.Verify.Findings {
			if f.Result != reverify.OK && f.Result != reverify.Skipped {
				v.Findings = append(v.Findings, f)
			}
		}
		r.Verify = v
		r.Summary.VerifyRan, r.Summary.Discrepancies = true, v.Discrepancies
		for _, f := range v.Findings {
			if f.Result != reverify.NeedsKeyless {
				continue
			}
			r.Summary.NeedsKeyless++
			if j := f.EdgeNumber(in.Recorded); j >= 0 && j < in.Recorded.NumRecorded() {
				if e, _ := in.Recorded.RecordedEdge(j); reached[e.From] && reached[e.To] {
					r.Summary.NeedsKeylessOnPaths++
				}
			}
		}
	}
	r.Imports = importsOf(in.ImportReports, in.Graph.SHA256)
	r.Summary.Text = summaryText(r)
	r.Limitations = limitations(r)
	return r
}

// onPaths keeps the coverage gaps that concern the event: edges leaving the
// target or a reached artifact, and reached artifacts themselves.
//
// Edge items are matched by their edge's index and artifact items by ID, so
// an artifact whose ID reads like an edge key is not taken for one (#43).
// The metrics about edges do not count those left out for a cycle, so these
// are added as gaps of their own: a path can depend on one alone.
func onPaths(c coverage.Report, g *lineage.Graph, reached map[string]bool) []Gap {
	gaps := []Gap{}
	for _, m := range c.Metrics {
		for i, it := range m.Items {
			on := reached[it]
			if j, isEdge := m.ItemEdge(i); isEdge {
				on = false
				if j < g.NumRecorded() {
					e, _ := g.RecordedEdge(j)
					on = reached[e.From] && reached[e.To]
				}
			}
			if on {
				gaps = append(gaps, Gap{Metric: m.Name, Item: it})
			}
		}
	}
	for _, e := range g.LeftOutEdges {
		if reached[e.From] && reached[e.To] {
			gaps = append(gaps, Gap{Metric: leftOutGap, Item: e.Key()})
		}
	}
	return gaps
}

// ExitCode is the CLI's exit code for a report that was built: a verify
// discrepancy (4) outranks impact (3), which outranks ok (0). Usage errors
// (2) and errors (1) happen before a report exists.
func (r *Report) ExitCode() int {
	if r.Verify != nil && r.Verify.Discrepancies > 0 {
		return ExitDiscrepancy
	}
	if r.Summary.Affected+r.Summary.NeedsReview > 0 {
		return ExitImpact
	}
	return ExitOK
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func summaryText(r *Report) []string {
	var out []string
	for _, p := range r.Policies {
		out = append(out, fmt.Sprintf("Under policy %s (trigger %s): %d affected, %d needs review, %d cleared.",
			p.Policy.ID, p.Policy.Trigger, p.Affected, p.NeedsReview, p.Cleared))
	}
	if len(r.Policies) == 0 {
		out = append(out, "No policy produced findings for this event.")
	}
	switch {
	case r.Verify == nil:
		out = append(out, "Signatures were not re-checked: no trust root was given, so verification statuses are as recorded in the graph.")
	default:
		// Evidence counts every evidence verify met, those it left to
		// origin-trace-keyless too: what it did not check follows its
		// conclusion in the same sentence.
		k := r.Summary.NeedsKeyless
		var s string
		switch {
		case k > 0 && k == r.Verify.Evidence:
			s = fmt.Sprintf("Verify checked no evidence itself: all %d (%d on the paths of this event) %s from keyless Sigstore records it did not check (run origin-trace-keyless verify)",
				k, r.Summary.NeedsKeylessOnPaths, plural(k, "comes", "come"))
		case r.Verify.Discrepancies > 0:
			s = fmt.Sprintf("Verify found %d %s in %d evidence: the graph claims more than its records support",
				r.Verify.Discrepancies, plural(r.Verify.Discrepancies, "discrepancy", "discrepancies"), r.Verify.Evidence-k)
		default:
			s = fmt.Sprintf("Verify re-read the source records of %d evidence and found no discrepancy", r.Verify.Evidence-k)
		}
		if k > 0 && k < r.Verify.Evidence {
			s += fmt.Sprintf("; %d more (%d on the paths of this event) %s from keyless Sigstore records it did not check (run origin-trace-keyless verify)",
				k, r.Summary.NeedsKeylessOnPaths, plural(k, "comes", "come"))
		}
		if k > 0 && r.Settings.Reverify {
			s += ", and this analysis counted them as unverified"
		}
		out = append(out, s+".")
	}
	if n := len(r.Coverage.OnPaths); n > 0 {
		out = append(out, fmt.Sprintf("%d coverage %s on the paths of this event (see Coverage).", n, plural(n, "gap lies", "gaps lie")))
	} else {
		out = append(out, "No coverage gap lies on the paths of this event.")
	}
	return out
}

// limitations are fixed statements, plus those that depend on how the report
// was produced.
func limitations(r *Report) []string {
	out := []string{
		"`cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.",
	}
	out = append(out, importLimitations(r.Imports)...)
	out = append(out,
		"Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).",
		"Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.",
	)
	switch {
	case r.Verify == nil:
		out = append(out, "Verify did not run. Recorded verification statuses are stored results, not proof: whoever can edit the graph can edit them.")
	case !r.Settings.Reverify:
		out = append(out, "Verify ran, but the analysis used the recorded statuses (downgraded by the trust root), not the re-verified ones; use -reverify for that.")
	}
	if r.Verify != nil && verifyCount(r.Verify, reverify.NeedsKeyless) > 0 {
		s := "Some evidence comes from Sigstore records that only origin-trace-keyless can verify (needs_keyless): verify did not check them"
		if r.Settings.Reverify {
			s += ", and the analysis counted them as unverified"
		}
		out = append(out, s+". Run origin-trace-keyless verify to check them.")
	}
	for _, m := range r.Coverage.Graph.Metrics {
		if m.Name == coverage.FromGraphV0 && m.N > 0 {
			out = append(out, fmt.Sprintf("%d %s names, versions or joins carried over from a graph in format v0 (artifacts_from_graph_v0): format v0's rules made them, and importing the source records again into a new graph may give other statuses.",
				m.N, plural(m.N, "artifact holds", "artifacts hold")))
		}
	}
	if n, self := len(r.Coverage.Graph.LeftOutEdges), r.Coverage.Graph.SelfEdges; n > 0 {
		why := "Every record on such an edge names its input without a digest, or is of a run that did not complete"
		switch self {
		case 0:
		case n:
			why = "Records give the two ends of such an edge one digest, version or name, so they are one artifact here; they can still be two things, such as a file and its copy"
		default:
			why = "Every record on an edge left out for a cycle names its input without a digest, or is of a run that did not complete; records give the two ends of every other left-out edge one digest, version or name, so they are one artifact here, and can still be two things, such as a file and its copy"
		}
		out = append(out, fmt.Sprintf("The graph holds %d %s left out of edges %s (coverage: left_out_edges). %s. %s. The gap ranking gives no numbers on such a graph: what an import would give there is not predicted.",
			n, plural(n, "edge", "edges"), lineage.LeftOutWhy(n, self), why, leftOutRule(r.Settings.Mode)))
	}
	if r.Settings.Mode == impact.ModeAncestry {
		out = append(out, "Mode ancestry: every descendant is reported affected, whatever its evidence.")
	}
	if len(r.Coverage.Graph.ProvenanceConflicts) > 0 {
		out = append(out, "A provenance conflict means a signed record for an artifact does not mention an input that another source records. Not mentioned is not denied: a build may list only some of its inputs, or another system may record an input the build did not use. origin-trace does not decide which is right, and conflicts change no status or exit code.")
	}
	for _, g := range r.Coverage.OnPaths {
		if g.Metric == coverage.JoinedByName {
			out = append(out, "Some paths cross an artifact that a record names by URI alone (a name, not a digest): naming a location does not say which content was there.")
			break
		}
	}
	for _, g := range r.Coverage.OnPaths {
		if g.Metric == coverage.SameNameOtherNamespace {
			out = append(out, "Some paths cross a Postgres table that the graph also holds under another namespace (another host or port). If both namespaces name the same server, lineage recorded under the other one is not followed from here; origin-trace does not merge them, since a different port or host may be a different server.")
			break
		}
	}
	for _, g := range r.Coverage.OnPaths {
		if g.Metric == coverage.MixedVersionTables {
			out = append(out, "Some paths cross a dataset (a table, a file location) that the graph holds both without a version and with versions. Lineage recorded on the dataset and lineage recorded on a version do not meet: what derives from the dataset may have used any version, so it is marked needs_review at least; neither affected nor cleared can be decided from the records.")
			break
		}
	}
	for _, m := range r.Coverage.Graph.Metrics {
		if m.Name != coverage.RunsWithTwoVersions || m.N == 0 {
			continue
		}
		// m.N counts runs; RunsWithTwoVersions has one entry per run,
		// side and dataset.
		n := m.N
		// Runs with an entry that counts a version whose dataset is not
		// recorded (a graph written before v0.27.0): such an entry may be
		// no conflict at all.
		unsure := map[string]bool{}
		for _, c := range r.Coverage.Graph.RunsWithTwoVersions {
			if len(c.NotRecorded) > 0 {
				unsure[c.Run] = true
			}
		}
		text := fmt.Sprintf("The graph holds %d run(s) whose records name two or more versions of one dataset, as output or as input (coverage: runs_with_two_versions). A run writes one version of an output and reads one version of an input, so a record is wrong or the run wrote or read several; the records do not say which. Every version keeps its edges, so what derives from any of them is reached.", n)
		if k := len(unsure); k > 0 {
			text += fmt.Sprintf(" %d of them name a version that is a version of more than one dataset, with no record of which the run named it as (dataset not recorded: a graph written before v0.27.0): counted for each, so no conflict is missed, and they may be none.", k)
		}
		out = append(out, text)
	}
	// Not only on paths: the artifact a record split off by its digest
	// algorithm is, by definition, not on the event's paths.
	for _, m := range r.Coverage.Graph.Metrics {
		if m.Name == coverage.DigestAlgorithmUnmatched && m.N > 0 {
			out = append(out, fmt.Sprintf("The graph holds %d artifact(s) known by a digest in another algorithm than the rest (coverage: digest_algorithm_unmatched). A record that names content by another algorithm than an earlier record is not joined to it: if they are one content, lineage stops there, and what derives from it is not reached. origin-trace cannot tell from the records whether they are one content.", m.N))
		}
	}
	for _, g := range r.Coverage.OnPaths {
		if g.Metric == coverage.NameJoinsWithoutVersion {
			out = append(out, "Some paths cross a warehouse table that a build names without a version: it may have used any version of the table. Such artifacts are marked needs_review when the event is on one version; neither affected nor cleared can be decided from the records.")
			break
		}
	}
	return out
}

// leftOutRule says how an analysis in mode counts an edge left out for a
// cycle.
func leftOutRule(mode impact.Mode) string {
	if mode == impact.ModeAncestry {
		return "Mode ancestry counts it as any other edge"
	}
	return "Impact counts it needs_review at most"
}

// importLimitations say what the import reports tell of records left out
// at import, or that it is not known.
func importLimitations(im Imports) []string {
	if im.Reports == 0 {
		return []string{"Whether an import left out records is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`."}
	}
	var out []string
	n, stray := im.Chain.OnChain, im.Chain.Stray
	head := fmt.Sprintf("%d import %s given: ", n, plural(n, "report", "reports"))
	if stray > 0 {
		head = fmt.Sprintf("%d import %s on this graph's chain: ", n, plural(n, "report", "reports"))
	}
	switch {
	case n == 0:
	case im.LeftOut == 0:
		out = append(out, head+"no record was left out.")
	default:
		out = append(out, head+fmt.Sprintf("%d %s left out (%s; see docs/importing.md#issue-codes). Lineage in them is not in the graph.",
			im.LeftOut, plural(im.LeftOut, "record or part of a record", "records or parts of records"), countList(im.Skipped)))
	}
	if im.Failed > 0 {
		out = append(out, fmt.Sprintf("%d %s failed (%s): %s records are not in the graph.",
			im.Failed, plural(im.Failed, "import", "imports"), countList(im.FailedKinds), plural(im.Failed, "its", "their")))
	}
	out = append(out, chainLimitation[im.Chain.Status])
	if stray > 0 {
		out = append(out, fmt.Sprintf("%d import %s not on this graph's chain, and not counted: of another graph, given twice, or between two writes that have no report.",
			stray, plural(stray, "report is", "reports are")))
	}
	return out
}

// chainLimitation says, by importreport.Chain status, what the digests in
// the import reports tell of the reports and the graph.
var chainLimitation = map[string]string{
	importreport.ChainUnknown: "At least one import report holds no graph digest (written by a release before v0.24.0): origin-trace cannot check that the reports are of the imports that built this graph.",
	importreport.ChainComplete: "The import reports lead from no graph to this one: every write to it by `import`, `migrate` or `origin-trace-keyless verify -write` has a report here. " +
		"The reports are not signed: this shows that they fit the graph, not who wrote them.",
	importreport.ChainStale: "No import report given ends at this graph: it was written after the last of them (by a write without `-report`, or by hand), or they are of another graph. " +
		"What was left out since is not known.",
	importreport.ChainBroken: "The import reports given do not lead back to the start of this graph: at least one earlier write to it has no report here. " +
		"What that write left out is not known.",
}

func verifyCount(v *Verify, r reverify.Result) int {
	for _, c := range v.Counts {
		if c.Result == r {
			return c.N
		}
	}
	return 0
}
