package audit

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

const fixedTime = "2026-12-01T00:00:00Z"

// fixture builds a report from testdata/graph.json (a copy of
// examples/model-lineage) for dataset_right_revoked:D. verify, when non-nil,
// stands in for a verify run.
func fixture(t *testing.T, verify *reverify.Report) *Report {
	t.Helper()
	g, err := lineage.Load(filepath.Join("testdata", "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}
	imp, err := impact.Analyze(ix, ev, impact.Options{Mode: impact.ModeEvidence})
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		ToolVersion: "test", GeneratedAt: fixedTime,
		Graph:    File{Path: "testdata/graph.json", SHA256: strings.Repeat("ab", 32)},
		Settings: Settings{Mode: impact.ModeEvidence},
		Event:    ev, Recorded: g, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{}),
		Verify:   verify,
		Gaps:     impact.RankGaps(ix, imp, impact.Options{Mode: impact.ModeEvidence}, 3),
	}
	if verify != nil {
		in.Trust = &File{Path: "trust.json", SHA256: strings.Repeat("cd", 32)}
	}
	return Build(in)
}

// oneDiscrepancy is a verify report with a content mismatch on the first
// evidence of D -[trained_on]-> M1.
func oneDiscrepancy(t *testing.T) *reverify.Report {
	g, err := lineage.Load(filepath.Join("testdata", "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range g.Edges {
		if e.From == "D" && e.To == "M1" {
			return &reverify.Report{Evidence: 1, Discrepancies: 1,
				Counts: []reverify.Count{{Result: reverify.ContentMismatch, N: 1}},
				Findings: []reverify.Finding{{Edge: e.Key(), EdgeIndex: i, EvidenceIndex: 0, Type: e.Evidence[0].Type,
					Stored: e.Evidence[0].Verification, Result: reverify.ContentMismatch, Reason: "builder differs", Discrepancy: true}}}
		}
	}
	t.Fatal("no edge D -> M1 in the fixture")
	return nil
}

func render(t *testing.T, r *Report, format string) string {
	t.Helper()
	var b bytes.Buffer
	var err error
	switch format {
	case "md":
		err = r.Markdown(&b)
	case "html":
		err = r.HTML(&b)
	case "json":
		err = r.JSON(&b)
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	r := fixture(t, oneDiscrepancy(t))
	for _, format := range []string{"md", "html", "json"} {
		got := render(t, r, format)
		path := filepath.Join("testdata", "report."+format)
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v (run go test ./pkg/audit -update)", err)
		}
		if got != string(want) {
			t.Errorf("%s differs from %s (run go test ./pkg/audit -update and review the diff)", format, path)
		}
	}
}

func TestSummaryAndSections(t *testing.T) {
	r := fixture(t, oneDiscrepancy(t))
	// lic-D: 4 affected, 1 needs review; consent-D: 1 affected, 3 needs review, 1 cleared.
	if r.Summary.Affected != 5 || r.Summary.NeedsReview != 4 || r.Summary.Cleared != 1 {
		t.Fatalf("summary %+v", r.Summary)
	}
	// The verify result is joined onto the evidence of the hop it concerns.
	found := false
	for _, f := range r.Policies[0].Findings {
		for _, h := range f.Path() {
			for _, ev := range h.Evidence {
				if ev.Discrepancy && ev.Reverified == reverify.ContentMismatch && strings.HasPrefix(h.Edge, "D -[") {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("verify finding not joined to its evidence")
	}
	// Coverage gaps on the event's paths: only edges and artifacts reached from D.
	if len(r.Coverage.OnPaths) == 0 {
		t.Fatal("no coverage gap on the paths, but the fixture has declared-only edges from D")
	}
	reached := map[string]bool{"D": true}
	for _, p := range r.Policies {
		for _, f := range p.Findings {
			reached[f.Artifact] = true
		}
	}
	for _, g := range r.Coverage.OnPaths {
		ok := reached[g.Item]
		if !ok {
			from, rest, _ := strings.Cut(g.Item, " -[")
			_, to, _ := strings.Cut(rest, "]-> ")
			ok = reached[from] && reached[to]
		}
		if !ok {
			t.Errorf("gap %v is not on a path of the event", g)
		}
	}
	if !strings.Contains(strings.Join(r.Limitations, "\n"), "`cleared` holds only within the lineage") {
		t.Error("fixed limitation missing")
	}
}

func TestExitCode(t *testing.T) {
	if got := fixture(t, oneDiscrepancy(t)).ExitCode(); got != ExitDiscrepancy {
		t.Errorf("discrepancy and impact: %d, want %d", got, ExitDiscrepancy)
	}
	clean := &reverify.Report{Evidence: 3, Counts: []reverify.Count{{Result: reverify.OK, N: 3}}}
	if got := fixture(t, clean).ExitCode(); got != ExitImpact {
		t.Errorf("impact only: %d, want %d", got, ExitImpact)
	}
	if got := fixture(t, nil).ExitCode(); got != ExitImpact {
		t.Errorf("no verify, impact: %d, want %d", got, ExitImpact)
	}
	empty := &Report{Summary: Summary{Cleared: 2}}
	if got := empty.ExitCode(); got != ExitOK {
		t.Errorf("only cleared: %d, want %d", got, ExitOK)
	}
	// Coverage gaps never change the exit code.
	gaps := &Report{Coverage: Coverage{OnPaths: []Gap{{Metric: "x", Item: "y"}}}}
	if got := gaps.ExitCode(); got != ExitOK {
		t.Errorf("coverage gaps: %d, want %d", got, ExitOK)
	}
}

func TestNoTrustSaysNotRechecked(t *testing.T) {
	r := fixture(t, nil)
	md := render(t, r, "md")
	for _, want := range []string{"Signatures were not re-checked", "none: signatures not re-checked", "Verify did not run", "Did not run: no trust root was given."} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if r.Verify != nil || r.Trust != nil {
		t.Error("no trust root, but a verify section")
	}
}

func TestHTMLSelfContained(t *testing.T) {
	html := render(t, fixture(t, oneDiscrepancy(t)), "html")
	csp := `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`
	if !strings.Contains(html, csp) {
		t.Fatalf("CSP meta missing")
	}
	if strings.Index(html, csp) > strings.Index(html, "<style>") {
		t.Error("the CSP must come before any content it governs")
	}
	lower := strings.ToLower(html)
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "<object", "src=", "@import", "url(", "javascript:"} {
		if strings.Contains(lower, bad) {
			t.Errorf("HTML contains %q", bad)
		}
	}
	// The only links are to sections of the page itself (#35).
	for _, m := range regexp.MustCompile(`href=("[^"]*"|'[^']*'|[^\s>]*)`).FindAllStringSubmatch(lower, -1) {
		if !regexp.MustCompile(`^"#p\d+-f\d+"$`).MatchString(m[1]) {
			t.Errorf("HTML links outside the page: href=%s", m[1])
		}
	}
}

// hostile is an ID with every character class the renderers must neutralise.
const hostile = "evil|id`code`\nnext\r\tbell\x07<script>alert(1)</script>*x*_y_[l](u)#h~s~‮dir​zw\\nliteral"

func hostileReport() *Report {
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: "S", Kind: "dataset"}, {ID: hostile, Name: hostile, Kind: hostile, Series: []lineage.Membership{{Series: hostile, Version: hostile, Basis: "name", Source: "graph_v0"}}}}}
	edge := lineage.Edge{From: "S", To: hostile, Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: hostile}}}
	g.Edges = []lineage.Edge{edge}
	imp := &impact.Report{Event: lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, Mode: impact.ModeEvidence,
		Results: []impact.PolicyResult{{Policy: lineage.Policy{ID: hostile, Trigger: lineage.TriggerUse},
			Findings: []impact.Finding{impact.NewFinding(hostile, impact.Affected,
				[]impact.Hop{{Edge: edge.Key(), Verdict: impact.Affected, Note: hostile}}, "")}}},
		Notes: []string{hostile}}
	return Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: hostile, SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence, Base: hostile}, Event: imp.Event, Recorded: g, Impact: imp,
		Coverage: coverage.Report{Metrics: []coverage.Metric{{Name: "artifacts_without_digest", N: 1, Total: 2, Items: []string{hostile}}}}})
}

func TestMarkdownEscaping(t *testing.T) {
	md := render(t, hostileReport(), "md")
	for _, bad := range []string{"\r", "\t", "\x07", "‮", "​", "<script>", "`code`", "*x*", "_y_", "[l](u)", "~s~"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown contains raw %q", bad)
		}
	}
	// Every line that starts a table row must also end it: no ID may split a row.
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "|") && !strings.HasSuffix(line, "|") {
			t.Errorf("broken table row: %q", line)
		}
	}
	// Each row of the findings table has exactly 7 unescaped pipes (6 columns).
	unescaped := regexp.MustCompile(`(^|[^\\])(\\\\)*\|`)
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| **AFFECTED**") {
			if n := len(unescaped.FindAllString(line, -1)); n != 7 {
				t.Errorf("findings row has %d cell separators: %q", n, line)
			}
		}
	}
	for _, want := range []string{
		`evil\|id\` + "`" + `code\` + "`", // pipe and backticks escaped
		`\\n` + "next",                    // a real newline, made visible
		`\\x07`,                           // a control character
		`&lt;script&gt;`,                  // HTML metacharacters
		`\\u{202e}`, `\\u{200b}`,          // bidi and zero-width characters
		`\\\\nliteral`, // a literal backslash-n stays distinct from a newline
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestHTMLEscaping(t *testing.T) {
	html := render(t, hostileReport(), "html")
	for _, bad := range []string{"<script>", "\x07", "‮", "​", "\r"} {
		if strings.Contains(html, bad) {
			t.Errorf("HTML contains raw %q", bad)
		}
	}
	for _, want := range []string{"&lt;script&gt;", `\n` + "next", `\x07`, `\u{202e}`, `\\nliteral`} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
}

func TestVisible(t *testing.T) {
	cases := map[string]string{
		"plain":        "plain",
		"a\nb":         `a\nb`,
		"a\\nb":        `a\\nb`,
		"\x00\x1b\x7f": `\x00\x1b\x7f`,
		"‮":            `\u{202e}`,
		"\u0085":       `\u{0085}`,
		"tiếng Việt":   "tiếng Việt",
	}
	for in, want := range cases {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJSONIsStable(t *testing.T) {
	r := fixture(t, oneDiscrepancy(t))
	var back Report
	if err := json.Unmarshal([]byte(render(t, r, "json")), &back); err != nil {
		t.Fatal(err)
	}
	if back.Version != Version || back.Summary.Affected != r.Summary.Affected || back.GeneratedAt != fixedTime {
		t.Fatalf("round trip: %+v", back.Summary)
	}
}

func TestVersionsInReport(t *testing.T) {
	exec := []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "T@1", Kind: "dataset", Series: []lineage.Membership{{Series: "T", Version: "1", Basis: "name", Source: "graph_v0"}}},
		{ID: "T@2", Kind: "dataset", Series: []lineage.Membership{{Series: "T", Version: "2", Basis: "name", Source: "graph_v0"}}},
		{ID: "M", Kind: "model"},
	}, Edges: []lineage.Edge{
		{From: "T@1", To: "T@2", Relation: "daily", Evidence: exec},
		{From: "T@2", To: "M", Relation: "train", Evidence: exec},
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T"}
	imp, err := impact.Analyze(ix, ev, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: g, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{})})
	if strings.Join(r.Sources, " ") != "T@1 T@2" {
		t.Fatalf("sources %v", r.Sources)
	}
	md, html := render(t, r, "md"), render(t, r, "html")
	for _, want := range []string{"| Applies to | 2 artifacts of the dataset: T@1, T@2 |", "| Version |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if !strings.Contains(html, "2 artifacts of the dataset: T@1, T@2") || !strings.Contains(html, "<th>Version</th>") {
		t.Error("HTML lacks the versions")
	}

	// A finding that is a version shows it.
	ev2 := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "T@1"}
	imp2, err := impact.Analyze(ix, ev2, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r2 := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence}, Event: ev2, Recorded: g, Impact: imp2,
		Coverage: coverage.Compute(ix, coverage.Options{})})
	if md := render(t, r2, "md"); !strings.Contains(md, "| T@2 |  | dataset | 2 of T |") {
		t.Errorf("version cell missing:\n%s", md)
	}
}

func TestAliasesInReport(t *testing.T) {
	f := Finding{Version: "1", Series: "t", Aliases: []string{"t@2", "t@3"}}
	if got := versionCell(f); got != "1 of t; same content as t@2, t@3" {
		t.Errorf("versionCell = %q", got)
	}
}

func TestNameJoinsInReport(t *testing.T) {
	exec := []lineage.Evidence{{Type: lineage.Execution, Ref: "run"}}
	join := lineage.NameJoin{Source: "openlineage", Dataset: "s3://raw/export", URI: "s3://raw/export"}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "pg/photos", Kind: "dataset"},
		{ID: "sha256:aa", Kind: "dataset", Digests: lineage.DigestSet("sha256:aa"), URI: "s3://raw/export", Names: []lineage.Name{{Name: join.Dataset, Basis: lineage.BasisURI, Source: join.Source, URI: join.URI}}},
		{ID: "M", Kind: "model"},
	}, Edges: []lineage.Edge{
		{From: "pg/photos", To: "sha256:aa", Relation: "export", Evidence: exec},
		{From: "sha256:aa", To: "M", Relation: "train", Evidence: exec},
	}}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "pg/photos"}
	imp, err := impact.Analyze(ix, ev, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := Build(Input{ToolVersion: "test", GeneratedAt: fixedTime, Graph: File{Path: "g.json", SHA256: "00"},
		Settings: Settings{Mode: impact.ModeEvidence}, Event: ev, Recorded: g, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{})})
	md, html := render(t, r, "md"), render(t, r, "html")
	for _, want := range []string{
		`Named by URI alone (a name, not a digest): openlineage record names it s3://raw/export at s3://raw/export`,
		`| artifacts\_joined\_by\_name | sha256:aa |`, // coverage gap on the event's paths
		`Some paths cross an artifact that a record names by URI alone`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if !strings.Contains(html, `<p class="caveat">Named by URI alone (a name, not a digest): openlineage record names it s3://raw/export at s3://raw/export</p>`) {
		t.Error("HTML lacks the join")
	}
	// Without joins on the paths, no such limitation.
	plain := fixture(t, nil)
	if strings.Contains(strings.Join(plain.Limitations, "\n"), "joined to an OpenLineage dataset") {
		t.Error("join limitation without a join")
	}
}

// TestImports: without import reports, the audit says that records left out
// at import are not known, and how to tell; with reports, it adds them up
// by reason and names failed imports.
func TestImports(t *testing.T) {
	r := fixture(t, nil)
	if r.Imports.Reports != 0 || r.Imports.Skipped == nil || r.Imports.FailedKinds == nil {
		t.Fatalf("imports %+v", r.Imports)
	}
	if !slices.ContainsFunc(r.Limitations, func(l string) bool {
		return strings.Contains(l, "is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`.")
	}) {
		t.Errorf("limitations %q", r.Limitations)
	}
	if md := render(t, r, "md"); !strings.Contains(md, "## Imports\n\nNo import report was given") {
		t.Errorf("markdown:\n%s", md)
	}

	a, b := importreport.Digest([]byte("a")), importreport.Digest([]byte("b"))
	hexOf := func(d string) string { return strings.TrimPrefix(d, "sha256:") }
	ok1 := importreport.New("openlineage", "v")
	ok1.RecordsRead = 10
	ok1.Skipped = map[string]int{"openlineage_run_failed": 2, "openlineage_job_event": 1}
	ok1.Graph.Before, ok1.Graph.After = importreport.NoGraph, a
	ok2 := importreport.New("intoto", "v")
	ok2.RecordsRead = 3
	ok2.Skipped = map[string]int{"openlineage_run_failed": 1}
	ok2.Graph.Before, ok2.Graph.After = a, b
	failed := importreport.New("intoto", "v")
	failed.Fail(importreport.ErrParse)
	failed.Graph.Before = b
	// A stray report, of another graph: not counted.
	stray := importreport.New("intoto", "v")
	stray.RecordsRead = 100
	stray.Skipped = map[string]int{"x": 7}
	stray.Graph.Before, stray.Graph.After = importreport.Digest([]byte("x")), importreport.Digest([]byte("y"))
	im := importsOf([]*importreport.Report{ok1, stray, ok2, failed}, hexOf(b))
	want := Imports{Reports: 4, Chain: ImportChain{Status: importreport.ChainComplete, OnChain: 3, Stray: 1},
		Failed: 1, FailedKinds: map[string]int{"parse": 1}, RecordsRead: 13, LeftOut: 4,
		Skipped: map[string]int{"openlineage_run_failed": 3, "openlineage_job_event": 1}}
	if !reflect.DeepEqual(im, want) {
		t.Errorf("imports %+v, want %+v", im, want)
	}
	got := strings.Join(importLimitations(im), "\n")
	for _, w := range []string{
		"3 import reports on this graph's chain: 4 records or parts of records left out (`openlineage_job_event`: 1, `openlineage_run_failed`: 3; see docs/importing.md#issue-codes)",
		"1 import failed (`parse`: 1): its records are not in the graph.",
		"The import reports lead from no graph to this one",
		"1 import report is not on this graph's chain, and not counted",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("limitations lack %q:\n%s", w, got)
		}
	}
	if s := importsLine(im); s != "4 import reports, 3 on this graph's chain: 13 records read, 4 left out, 1 failed. Chain of reports: complete, from no graph to this one." {
		t.Errorf("imports line %q", s)
	}
	one := importreport.New("intoto", "v")
	one.Graph.Before, one.Graph.After = importreport.NoGraph, a
	got = strings.Join(importLimitations(importsOf([]*importreport.Report{one}, hexOf(a))), "\n")
	if !strings.Contains(got, "1 import report given: no record was left out.") || strings.Contains(got, "failed") || strings.Contains(got, "chain, and not counted") {
		t.Errorf("limitations:\n%s", got)
	}
}

// TestImportChainLimitations: each chain status has its own limitation and
// line; a report without digests (v1) makes the chain unknown and every
// report counts; when no report is on the chain, no count is given.
func TestImportChainLimitations(t *testing.T) {
	a, b := importreport.Digest([]byte("a")), importreport.Digest([]byte("b"))
	rep := func(before, after string, read int) *importreport.Report {
		r := importreport.New("openlineage", "v")
		r.Graph.Before, r.Graph.After, r.RecordsRead = before, after, read
		return r
	}
	v1 := rep("", "", 5)
	v1.Schema, v1.Graph = importreport.SchemaV1, nil
	for _, tc := range []struct {
		name    string
		reports []*importreport.Report
		graph   string
		status  string
		read    int
		want    []string
		absent  []string
	}{
		{"stale", []*importreport.Report{rep(importreport.NoGraph, a, 2)}, b, importreport.ChainStale, 2,
			[]string{"1 import report given: no record was left out.", "No import report given ends at this graph", "Chain of reports: stale"}, nil},
		{"broken", []*importreport.Report{rep(a, b, 3)}, b, importreport.ChainBroken, 3,
			[]string{"do not lead back to the start of this graph", "Chain of reports: broken"}, nil},
		{"unknown", []*importreport.Report{rep(importreport.NoGraph, a, 2), v1}, b, importreport.ChainUnknown, 7,
			[]string{"2 import reports given:", "holds no graph digest (written by a release before v0.24.0)", "Chain of reports: not known"}, []string{"chain, and not counted"}},
		{"all stray", []*importreport.Report{rep(a, b, 3)}, importreport.Digest([]byte("c")), importreport.ChainStale, 0,
			[]string{"No import report given ends at this graph", "1 import report is not on this graph's chain"}, []string{"no record was left out", "given: "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			im := importsOf(tc.reports, strings.TrimPrefix(tc.graph, "sha256:"))
			if im.Chain.Status != tc.status || im.RecordsRead != tc.read {
				t.Errorf("chain %+v, records read %d; want %s, %d", im.Chain, im.RecordsRead, tc.status, tc.read)
			}
			got := strings.Join(importLimitations(im), "\n") + "\n" + importsLine(im)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("lacks %q:\n%s", w, got)
				}
			}
			for _, w := range tc.absent {
				if strings.Contains(got, w) {
					t.Errorf("has %q:\n%s", w, got)
				}
			}
		})
	}
}

// TestClearedLabel: in Markdown, a cleared finding reads as resting on
// influence, which is experimental; other statuses and JSON are unchanged.
func TestClearedLabel(t *testing.T) {
	if s := statusLabel(impact.Cleared); s != "CLEARED (influence, experimental)" {
		t.Errorf("cleared label %q", s)
	}
	if s := statusLabel(impact.NeedsReview); s != "NEEDS_REVIEW" {
		t.Errorf("needs review label %q", s)
	}
	r := fixture(t, nil)
	md, js := render(t, r, "md"), render(t, r, "json")
	if !strings.Contains(md, "**CLEARED (influence, experimental)**") || !strings.Contains(md, "Note: 1 cleared result rests on influence measurements, which are experimental") {
		t.Errorf("markdown:\n%s", md)
	}
	if strings.Contains(js, "influence, experimental") || !strings.Contains(js, `"status": "cleared",
          "basis": "influence",`) {
		t.Errorf("json:\n%s", js)
	}
	if n := strings.Count(js, `"basis"`); n != 1 {
		t.Errorf("%d findings with a basis, want 1 (the cleared one):\n%s", n, js)
	}
}

// Gaps not ranked are counted by kind and reason in Markdown and HTML.
func TestGapsNotRankedRender(t *testing.T) {
	r := fixture(t, oneDiscrepancy(t))
	var g *impact.GapReport
	for i := range r.Policies {
		if r.Policies[i].Gaps != nil {
			g = r.Policies[i].Gaps
			break
		}
	}
	if g == nil {
		t.Fatal("no gap ranking in the fixture")
	}
	g.NotRanked = []impact.NotRankedGap{
		{Kind: impact.GapUnverified, At: impact.GapAt{Run: "r1"}, Reason: "its edges end at a place <x>"},
		{Kind: impact.GapUnverified, At: impact.GapAt{Run: "r2"}, Reason: "its edges end at a place <x>"},
		{Kind: impact.GapInvalidByName, At: impact.GapAt{Run: "r3"}, Reason: "no import refutes it today"},
		{Kind: impact.GapUnverified, At: impact.GapAt{Run: "r4"}, Reason: "too costly to predict exactly (raise -gaps-exact)", Action: "sign report <r4>"},
	}
	md := render(t, r, "md")
	for _, want := range []string{"Not ranked:", "- 2 unverified gaps: its edges end at a place &lt;x&gt;.", "- 1 invalid\\_by\\_name gap: no import refutes it today."} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown lacks %q", want)
		}
	}
	if !strings.Contains(md, "- 1 unverified gap: too costly to predict exactly (raise -gaps-exact).") ||
		!strings.Contains(md, "| unverified | run r4 | sign report &lt;r4&gt; |") {
		t.Errorf("Markdown lacks the costly gap and its action:\n%s", md)
	}
	html := render(t, r, "html")
	if !strings.Contains(html, "<tr><td><code>unverified</code></td><td class=\"id\">run r4</td><td>sign report &lt;r4&gt;</td></tr>") {
		t.Error("HTML lacks the costly gap and its action")
	}
	for _, want := range []string{"<p>Not ranked:</p>", "<li>2 unverified gaps: its edges end at a place &lt;x&gt;.</li>", "<li>1 invalid_by_name gap: no import refutes it today.</li>"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	if !strings.Contains(render(t, r, "json"), `"not_ranked"`) {
		t.Error("JSON lacks not_ranked")
	}
}
