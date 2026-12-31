package audit

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/jsonstream"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// JSON writes the report as indented JSON, exactly as json.Encoder with
// SetIndent("", "  ") writes it, but one finding at a time: the paths of
// all findings together can be much larger than the graph (#35).
func (r *Report) JSON(w io.Writer) error {
	sp, err := jsonstream.New()
	if err != nil {
		return err
	}
	skel := *r
	skel.Policies = nil
	if r.Policies != nil {
		skel.Policies = make([]PolicyResult, len(r.Policies))
	}
	var all []*Finding
	for k, pol := range r.Policies {
		skel.Policies[k] = pol
		if pol.Findings == nil {
			continue
		}
		skel.Policies[k].Findings = make([]Finding, len(pol.Findings))
		for i := range pol.Findings {
			skel.Policies[k].Findings[i].hole = sp.Token(len(all))
			all = append(all, &r.Policies[k].Findings[i])
		}
	}
	b, err := json.MarshalIndent(&skel, "", "  ")
	if err != nil {
		return err
	}
	return sp.Write(w, append(b, '\n'), len(all), func(w io.Writer, i int, indent string) error {
		b, err := json.MarshalIndent(all[i], indent, "  ")
		if err == nil {
			_, err = w.Write(b)
		}
		return err
	})
}

// Visible makes every character of s visible: control characters become
// escapes such as \n, \t or \x07, and invisible formatting characters that
// can reorder or hide text (bidi controls, zero-width characters) become
// \u{...}. A backslash is doubled so the escapes cannot be forged. IDs come
// from imported records; this keeps one from posing as another, or from
// breaking a table row.
func Visible(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, c)
		case unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == unicode.ReplacementChar:
			fmt.Fprintf(&b, `\u{%04x}`, c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// mdText escapes s for Markdown text, including table cells: after Visible,
// backslashes and the characters that open Markdown constructs (table cells,
// code, emphasis, links, headings, strikethrough) are backslash-escaped, and
// HTML metacharacters become entities. Escaping the backslash again keeps a
// literal backslash-n in an ID distinct from an escaped newline.
func mdText(s string) string {
	var b strings.Builder
	for _, c := range Visible(s) {
		switch c {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '\\', '|', '`', '*', '_', '[', ']', '#', '~':
			b.WriteRune('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// mdProse renders the report's own sentences: `code` spans are kept as code,
// everything else is escaped like data.
func mdProse(s string) string {
	parts := strings.Split(s, "`")
	for i := range parts {
		if i%2 == 1 && i < len(parts)-1 {
			parts[i] = "`" + parts[i] + "`"
		} else {
			parts[i] = mdText(parts[i])
		}
	}
	return strings.Join(parts, "")
}

// statusLabel is a finding's status for people. A cleared finding rests on
// an influence measurement, which is experimental (impact.ClearedNote): the
// label says so. JSON keeps the status itself.
func statusLabel(s impact.Status) string {
	if s == impact.Cleared {
		return "CLEARED (influence, experimental)"
	}
	return strings.ToUpper(s.String())
}

// Markdown writes the report as GitHub-flavoured Markdown.
func (r *Report) Markdown(w io.Writer) error {
	b := bufio.NewWriter(w)
	p := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }

	p("# Audit report: %s %s", mdText(string(r.Event.Type)), mdText(r.Event.Target))
	p("")
	p("## Inputs")
	p("")
	p("| | |")
	p("|---|---|")
	p("| Graph | %s (sha256 %s) |", mdText(r.Graph.Path), r.Graph.SHA256)
	if r.Trust != nil {
		p("| Trust root | %s (sha256 %s) |", mdText(r.Trust.Path), r.Trust.SHA256)
	} else {
		p("| Trust root | none: signatures not re-checked |")
	}
	p("| Event | %s %s |", mdText(string(r.Event.Type)), mdText(r.Event.Target))
	if len(r.Sources) > 0 {
		p("| Applies to | %s |", mdText(sourcesLine(r.Sources)))
	}
	settings := fmt.Sprintf("mode %s, reverify %t", r.Settings.Mode, r.Settings.Reverify)
	if r.Settings.Policy != "" {
		settings += ", policy " + r.Settings.Policy
	}
	if r.Settings.Base != "" {
		settings += ", base " + r.Settings.Base
	}
	p("| Settings | %s |", mdText(settings))
	p("| Tool | origin-trace %s, report format %s |", mdText(r.ToolVersion), mdText(r.Version))
	p("| Generated | %s |", mdText(r.GeneratedAt))
	p("")

	p("## Conclusion")
	p("")
	for _, s := range r.Summary.Text {
		p("- %s", mdText(s)) // contains data (policy IDs): never rendered as prose
	}
	for _, n := range r.Notes {
		p("- Note: %s", mdText(n))
	}
	p("")

	if r.HasGaps() {
		p("## Gaps to fill first")
		p("")
		p("%s", mdProse(gapsIntro))
		p("")
		for _, pol := range r.Policies {
			g := pol.Gaps
			if g == nil {
				continue
			}
			p("### Policy %s", mdText(pol.Policy.ID))
			p("")
			p("%s", mdText(gapsLine(g)))
			p("")
			p("%s", mdText(exactLine(g)))
			p("")
			if len(g.Ranked) > 0 {
				p("| # | Gap | Where | Settles if confirmed | Settles either way | Settles if refuted | Findings settled | Action |")
				p("|---:|---|---|---:|---:|---:|---|---|")
				for i, x := range shownGaps(g) {
					p("| %d | %s | %s | %s | %s | %s | %s | %s |", i+1, mdText(string(x.Kind)), mdText(gapWhere(x)), gapNum(x.IfConfirmed),
						gapNum(x.EitherWay), gapNum(x.IfRefuted), mdText(gapFindings(x)), mdText(x.Action))
				}
				p("")
				if n := len(g.Ranked) - len(shownGaps(g)); n > 0 {
					p("%d more %s in the JSON report.", n, plural(n, "gap is", "gaps are"))
					p("")
				}
			}
			if s := suggestionLine(g); s != "" {
				p("%s", mdText(s))
				p("")
			}
			if nr := notRankedLines(g); len(nr) > 0 {
				p("Not ranked:")
				p("")
				for _, l := range nr {
					p("- %s", mdText(l))
				}
				p("")
			}
			if rows := costlyRows(g); len(rows) > 0 {
				p("Too costly to predict, with the action that fills each:")
				p("")
				p("| Gap | Where | Action |")
				p("|---|---|---|")
				for _, x := range rows {
					p("| %s | %s | %s |", mdText(string(x.Kind)), mdText(gapWhere(impact.Gap{At: x.At})), mdText(x.Action))
				}
				p("")
				if n := costlyMore(g); n > 0 {
					p("%d more in the JSON report.", n)
					p("")
				}
			}
		}
		p("How to read these numbers:")
		p("")
		for _, l := range impact.GapLimits {
			p("- %s.", mdText(l))
		}
		p("")
	}

	p("## Findings")
	p("")
	for _, pol := range r.Policies {
		p("### Policy %s", mdText(pol.Policy.ID))
		p("")
		p("%s", mdText(policyLine(pol)))
		p("")
		if len(pol.Findings) == 0 {
			p("No artifact is reached.")
			p("")
			continue
		}
		p("| Status | Artifact | Name | Kind | Version | Reason |")
		p("|---|---|---|---|---|---|")
		for _, f := range pol.Findings {
			p("| **%s** | %s | %s | %s | %s | %s |", statusLabel(f.Status), mdText(f.Artifact), mdText(f.Name), mdText(f.Kind),
				mdText(versionCell(f)), mdText(f.Reason))
		}
		p("")
		for _, f := range pol.Findings {
			p("#### %s: %s <a id=\"%s\"></a>", statusLabel(f.Status), mdText(f.Artifact), f.Anchor())
			p("")
			if f.Digest != "" {
				p("Digest: %s", mdText(f.Digest))
				p("")
			}
			if f.Caveat != "" {
				p("Caveat: %s", mdText(f.Caveat))
				p("")
			}
			if f.NoMargin {
				p("**Cleared with no margin:** %s.", mdText(impact.NoMarginReason))
				p("")
			}
			for _, j := range f.NameJoins {
				p("%s", mdText(joinLine(j)))
				p("")
			}
			parent, shared := f.Parent()
			if parent != "" {
				p("Path: %d hops from %s. %s the path of [%s](#%s).", f.Len(), mdText(f.Source()), sharedHops(shared),
					mdText(parent), f.ParentAnchor())
				p("")
			}
			for i, h := range f.OwnHops() {
				p("%d. %s **\\[%s\\]**: %s", shared+i+1, mdText(h.Edge), h.Verdict, mdText(h.Note))
				for _, ev := range h.Evidence {
					p("   - %s", mdText(evidenceLine(ev)))
				}
			}
			p("")
		}
	}

	p("## Coverage")
	p("")
	p("Valid means: %s.", mdText(r.Coverage.Graph.Verification))
	p("")
	p("### On the paths of this event")
	p("")
	if len(r.Coverage.OnPaths) == 0 {
		p("No gap.")
	} else {
		p("| Gap | Item |")
		p("|---|---|")
		for _, g := range r.Coverage.OnPaths {
			p("| %s | %s |", mdText(g.Metric), mdText(g.Item))
		}
	}
	p("")
	p("### Whole graph")
	p("")
	p("%s", mdText(graphLine(r)))
	p("")
	p("| Gap | Count | Meaning |")
	p("|---|---|---|")
	for _, m := range r.Coverage.Graph.Shown() {
		p("| %s | %s | %s |", mdText(m.Name), mdText(ratio(m.N, m.Total)), mdText(m.Description))
	}
	p("")
	if len(r.Coverage.Graph.ProvenanceConflicts) > 0 {
		p("### Provenance conflicts")
		p("")
		p("%s", mdText(conflictIntro))
		p("")
		for _, c := range r.Coverage.Graph.ProvenanceConflicts {
			p("- %s", mdText(c.Line()))
		}
		p("")
	}
	if len(r.Coverage.Graph.ProvenanceUnchecked) > 0 {
		p("### Provenance not compared (joined by name)")
		p("")
		p("%s", mdText(uncheckedIntro))
		p("")
		for _, c := range r.Coverage.Graph.ProvenanceUnchecked {
			p("- %s", mdText(c.Line()))
		}
		p("")
	}

	p("## Imports")
	p("")
	p("%s", mdText(importsLine(r.Imports)))
	if len(r.Imports.Skipped) > 0 {
		p("")
		p("| Left out, by reason | Records or parts |")
		p("|---|---:|")
		for _, code := range slices.Sorted(maps.Keys(r.Imports.Skipped)) {
			p("| %s | %d |", codeCell(code), r.Imports.Skipped[code])
		}
	}
	p("")

	p("## Verify")
	p("")
	if r.Verify == nil {
		p("Did not run: no trust root was given.")
	} else {
		p("%s", mdText(verifyLine(r.Verify)))
		if len(r.Verify.Findings) > 0 {
			p("")
			p("| | Result | Edge | Evidence | Reason |")
			p("|---|---|---|---|---|")
			for _, f := range r.Verify.Findings {
				mark := ""
				if f.Discrepancy {
					mark = "**DISCREPANCY**"
				}
				p("| %s | %s | %s | %s | %s |", mark, mdText(strings.ToUpper(string(f.Result))), mdText(f.Edge), mdText(string(f.Type)), mdText(f.Reason))
			}
		}
	}
	p("")

	p("## Limitations")
	p("")
	for _, l := range r.Limitations {
		p("- %s", mdProse(l))
	}
	return b.Flush()
}

// versionCell is the version of a finding and the dataset it belongs to.
// gapsIntro opens the section; it contains no data.
const gapsIntro = "Each gap is a record the graph does not have. Importing it settles some needs_review findings: they get a certain verdict. The gaps are ranked by how many findings they settle either way, then if confirmed. Import adds records and never replaces one, so a fill can only confirm, except for influence measurements; that is why \"if refuted\" is mostly n/a. Gaps that no import fills today, or whose fill cannot be named, are not ranked: they are counted with the reason."

// gapRows bounds the gaps listed in Markdown and HTML; JSON has them all.
const gapRows = 20

// HasGaps reports whether a policy has a gap ranking.
func (r *Report) HasGaps() bool {
	return slices.ContainsFunc(r.Policies, func(p PolicyResult) bool { return p.Gaps != nil })
}

func shownGaps(g *impact.GapReport) []impact.Gap {
	return g.Ranked[:min(len(g.Ranked), gapRows)]
}

func gapsLine(g *impact.GapReport) string {
	need := fmt.Sprintf("%d %s", g.NeedsReview, plural(g.NeedsReview, "finding needs", "findings need"))
	s := fmt.Sprintf("%s review; %d %s at least one of them.", need, len(g.Ranked), plural(len(g.Ranked), "gap settles", "gaps settle"))
	switch {
	case g.LeftOut:
		s = need + " review; their gaps are not ranked: the graph has edges left out " + g.LeftOutWhy + " (left_out_edges)."
	case len(g.Ranked) == 0 && g.Unpredicted:
		s = need + " review; no ranked gap settles any of them on its own."
	case len(g.Ranked) == 0:
		s = need + " review; no single gap settles any of them."
	}
	if g.NoLeverage > 0 {
		s += fmt.Sprintf(" %d other %s on their own.", g.NoLeverage, plural(g.NoLeverage, "gap on their paths settles none", "gaps on their paths settle none"))
	}
	return s
}

func gapNum(n *int) string {
	if n == nil {
		return "n/a"
	}
	return fmt.Sprint(*n)
}

func gapWhere(g impact.Gap) string {
	a := g.At
	var parts []string
	switch {
	case a.Artifact != "" && a.Version != "":
		parts = append(parts, fmt.Sprintf("%s, version %s", a.Artifact, a.Version))
	case a.Edge != "":
		parts = append(parts, a.Edge)
	}
	if a.Input != "" {
		parts = append(parts, "input "+a.Input)
	}
	if a.Run != "" {
		parts = append(parts, "run "+a.Run)
	}
	if a.WrittenBy != "" {
		parts = append(parts, "written by run "+a.WrittenBy)
	}
	if a.Step != "" {
		parts = append(parts, "step "+a.Step)
	}
	return strings.Join(parts, "; ")
}

// exactLine says how many gaps whose fill is analysed on copies of the
// graph the ranking analysed at most, and why that many.
func exactLine(g *impact.GapReport) string {
	why := "set by -gaps-exact"
	if g.ExactLimitSource == impact.ExactLimitGraphSize {
		why = "the default for this graph's size"
	}
	return fmt.Sprintf("Gaps whose fill must be predicted on a copy of the graph: at most %d analysed (%s).", g.ExactLimit, why)
}

// costlyRows lists the gaps not ranked as too costly to predict, with
// their action, up to gapRows; JSON has them all.
func costlyRows(g *impact.GapReport) []impact.NotRankedGap {
	var out []impact.NotRankedGap
	for _, x := range g.NotRanked {
		if x.Action != "" && len(out) < gapRows {
			out = append(out, x)
		}
	}
	return out
}

func costlyMore(g *impact.GapReport) int {
	n := 0
	for _, x := range g.NotRanked {
		if x.Action != "" {
			n++
		}
	}
	return n - len(costlyRows(g))
}

// notRankedLines counts the gaps not ranked, by kind and reason, in the
// order they were found; the JSON report lists each.
func notRankedLines(g *impact.GapReport) []string {
	type key struct {
		kind   impact.GapKind
		reason string
	}
	var order []key
	n := map[key]int{}
	for _, x := range g.NotRanked {
		k := key{x.Kind, x.Reason}
		if n[k] == 0 {
			order = append(order, k)
		}
		n[k]++
	}
	var out []string
	for _, k := range order {
		out = append(out, fmt.Sprintf("%d %s %s: %s.", n[k], k.kind, plural(n[k], "gap", "gaps"), k.reason))
	}
	return out
}

func gapFindings(g impact.Gap) string {
	fs := g.Findings
	if len(fs) == 0 {
		fs = g.FindingsIfRefuted
	}
	if len(fs) <= 3 {
		return strings.Join(fs, ", ")
	}
	return strings.Join(fs[:3], ", ") + ", …"
}

func suggestionLine(g *impact.GapReport) string {
	s := g.Suggestion
	if s == nil {
		return ""
	}
	nums := make([]string, len(s.Gaps))
	for i, x := range s.Gaps {
		nums[i] = fmt.Sprint(x + 1)
	}
	if s.Method == impact.SuggestAll {
		return fmt.Sprintf("Suggestion (settles as much as filling every gap that is ranked or counted here): fill gaps %s together; %d %s become affected.",
			strings.Join(nums, ", "), s.Settles, plural(s.Settles, "finding", "findings"))
	}
	return fmt.Sprintf("Suggestion (%s, up to %d gaps; not necessarily the best combination): fill gaps %s together; %d %s become affected.",
		s.Method, s.K, strings.Join(nums, ", "), s.Settles, plural(s.Settles, "finding", "findings"))
}

func versionCell(f Finding) string {
	if f.Version == "" {
		return ""
	}
	s := f.Version + " of " + f.Series
	if len(f.Aliases) > 0 {
		s += "; same content as " + strings.Join(f.Aliases, ", ")
	}
	return s
}

func sourcesLine(s []string) string {
	return fmt.Sprintf("%d %s of the dataset: %s", len(s), plural(len(s), "artifact", "artifacts"), strings.Join(s, ", "))
}

// joinLine describes one join by URI.
func joinLine(j lineage.NameJoin) string {
	if j.Source == lineage.SourceGraphV0 {
		return fmt.Sprintf("Named by URI alone (a name, not a digest): joined to dataset %s at %s in a graph in format v0", j.Dataset, j.URI)
	}
	return fmt.Sprintf("Named by URI alone (a name, not a digest): %s record names it %s at %s", j.Source, j.Dataset, j.URI)
}

func policyLine(p PolicyResult) string {
	parts := []string{"trigger " + string(p.Policy.Trigger)}
	if p.Policy.Source != "" {
		parts = append(parts, "source "+p.Policy.Source)
	}
	if p.Policy.Trigger == "influence" {
		parts = append(parts, fmt.Sprintf("threshold %g", p.Policy.Threshold))
		if p.Policy.ClearMargin > 0 {
			parts = append(parts, fmt.Sprintf("clear_margin %g", p.Policy.ClearMargin))
		}
		if len(p.Policy.InfluenceMethods) > 0 {
			parts = append(parts, "influence_methods "+strings.Join(p.Policy.InfluenceMethods, ","))
		}
	}
	if p.Policy.RequireVerified {
		parts = append(parts, "require_verified")
	}
	if p.Policy.AcceptSignedBeforeRevocation {
		parts = append(parts, "accept_signed_before_revocation")
	}
	if len(p.Policy.AcceptEvidence) > 0 {
		var t []string
		for _, e := range p.Policy.AcceptEvidence {
			t = append(t, string(e))
		}
		parts = append(parts, "accept_evidence "+strings.Join(t, ","))
	}
	return fmt.Sprintf("%s. Affected %d, needs review %d, cleared %d.", strings.Join(parts, ", "), p.Affected, p.NeedsReview, p.Cleared)
}

func evidenceLine(ev EvidenceRow) string {
	s := string(ev.Type)
	if ev.Score != nil {
		s += fmt.Sprintf(" score %g", *ev.Score)
		if ev.Method != "" {
			s += " (" + ev.Method + ")"
		}
	}
	rec := string(ev.Recorded)
	if rec == "" {
		rec = "none"
	}
	s += "; recorded verification: " + rec
	if c := ev.Checks; c != nil {
		switch c.Signature {
		case lineage.CheckNoTimestamp:
			s += " (signature unverifiable: keyless signature without a verified timestamp, so its short-lived certificate cannot be checked)"
		case lineage.CheckInvalid:
			s += " (signature check failed)"
		default:
			s += " (signature valid, identity " + c.Identity + ")"
		}
	}
	if ev.SignedAt != "" {
		s += "; signed at " + ev.SignedAt + " (verified timestamp)"
	}
	if ev.Reverified != "" {
		s += "; verify " + string(ev.Reverified)
		if ev.Actual != "" && ev.Actual != ev.Recorded {
			s += " (actual " + string(ev.Actual) + ")"
		}
		if ev.Discrepancy {
			s += ", DISCREPANCY"
		}
	}
	if ev.Signer != "" {
		s += "; signer " + ev.Signer
	}
	if ev.Source != "" {
		s += "; source " + ev.Source
	} else if ev.Ref != "" {
		s += "; ref " + ev.Ref
	}
	return s
}

func ratio(n, total int) string {
	if total == 0 {
		return fmt.Sprintf("%d/%d", n, total)
	}
	return fmt.Sprintf("%d/%d (%.1f%%)", n, total, 100*float64(n)/float64(total))
}

func graphLine(r *Report) string {
	c := r.Coverage.Graph
	s := fmt.Sprintf("%d artifacts (%d models, %d datasets", c.Artifacts, c.Models, c.Datasets)
	if len(c.OtherKinds) > 0 {
		var k []string
		for _, o := range c.OtherKinds {
			k = append(k, fmt.Sprintf("%s %d", o.Kind, o.N))
		}
		s += "; not evaluated as model or dataset: " + strings.Join(k, ", ")
	}
	s += fmt.Sprintf("), %d edges", c.Edges)
	if n := len(c.LeftOutEdges); n > 0 {
		s += fmt.Sprintf(" and %d left out %s", n, lineage.LeftOutWhy(n, c.SelfEdges))
	}
	return s + "."
}

// codeCell shows a reason code as code. Codes are lowercase letters,
// digits and underscores (importreport.Read checks it); anything else is
// escaped as data.
func codeCell(code string) string {
	if reasonCode.MatchString(code) {
		return "`" + code + "`"
	}
	return mdText(code)
}

var reasonCode = regexp.MustCompile(`^[a-z0-9_]+$`)

// importsLine is the Imports section's sentence.
func importsLine(im Imports) string {
	if im.Reports == 0 {
		return "No import report was given: whether an import left out records is not known."
	}
	s := fmt.Sprintf("%d import %s", im.Reports, plural(im.Reports, "report", "reports"))
	if im.Chain.Stray > 0 {
		s += fmt.Sprintf(", %d on this graph's chain", im.Chain.OnChain)
	}
	s += fmt.Sprintf(": %d %s read, %d left out", im.RecordsRead, plural(im.RecordsRead, "record", "records"), im.LeftOut)
	if im.Failed > 0 {
		s += fmt.Sprintf(", %d failed", im.Failed)
	}
	return s + ". " + chainLine[im.Chain.Status]
}

// chainLine is the short form of chainLimitation.
var chainLine = map[string]string{
	importreport.ChainUnknown:  "Chain of reports: not known (a report holds no graph digest).",
	importreport.ChainComplete: "Chain of reports: complete, from no graph to this one.",
	importreport.ChainStale:    "Chain of reports: stale, none ends at this graph.",
	importreport.ChainBroken:   "Chain of reports: broken, an earlier write has no report.",
}

func verifyLine(v *Verify) string {
	var c []string
	for _, n := range v.Counts {
		c = append(c, fmt.Sprintf("%s %d", n.Result, n.N))
	}
	return fmt.Sprintf("Re-read %d evidence: %s. Discrepancies: %d.", v.Evidence, strings.Join(c, ", "), v.Discrepancies)
}

//go:embed report.html.tmpl
var htmlSource string

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"vis":            Visible,
	"prose":          htmlProse,
	"upper":          statusLabel,
	"policy":         policyLine,
	"evidence":       evidenceLine,
	"ratio":          ratio,
	"graph":          graphLine,
	"verify":         verifyLine,
	"imports":        importsLine,
	"lower":          func(s impact.Status) string { return s.String() },
	"version":        versionCell,
	"join":           joinLine,
	"noMarginText":   func() string { return impact.NoMarginReason },
	"sources":        sourcesLine,
	"toUpper":        strings.ToUpper,
	"conflict":       func(c coverage.ProvenanceConflict) string { return c.Line() },
	"conflictIntro":  func() string { return conflictIntro },
	"uncheckedIntro": func() string { return uncheckedIntro },
	"parentName":     func(f Finding) string { p, _ := f.Parent(); return p },
	"sharedHops":     func(f Finding) string { _, n := f.Parent(); return sharedHops(n) },
	"startAt":        func(f Finding) int { _, n := f.Parent(); return n + 1 },
	"gapsIntro":      func() string { return gapsIntro },
	"gapsLine":       gapsLine,
	"gapRows":        shownGaps,
	"gapMore":        func(g *impact.GapReport) int { return len(g.Ranked) - len(shownGaps(g)) },
	"gapNum":         gapNum,
	"gapWhere":       gapWhere,
	"gapFindings":    gapFindings,
	"notRanked":      notRankedLines,
	"costlyRows":     costlyRows,
	"exactLine":      exactLine,
	"costlyMore":     costlyMore,
	"gapWhereAt":     func(at impact.GapAt) string { return gapWhere(impact.Gap{At: at}) },
	"suggestion":     suggestionLine,
	"gapLimits":      func() []string { return impact.GapLimits },
	"inc":            func(i int) int { return i + 1 },
}).Parse(htmlSource))

// conflictIntro explains the provenance conflicts section.
const conflictIntro = "An input that one source records and a signed record for the same output does not mention. Not mentioned is not denied; origin-trace does not decide which is right."

// uncheckedIntro explains the unchecked provenance section.
const uncheckedIntro = "An input that a signed record for the output does not mention, recorded only by sources that know the output by name (a URI join) or whose kind cannot be told. Whether those records describe the same content as the signed record is not known, so they are not compared and not counted as conflicts."

// htmlProse renders the report's own sentences, with `code` spans as <code>.
func htmlProse(s string) template.HTML {
	parts := strings.Split(s, "`")
	var b strings.Builder
	for i, part := range parts {
		esc := template.HTMLEscapeString(Visible(part))
		if i%2 == 1 && i < len(parts)-1 {
			b.WriteString("<code>" + esc + "</code>")
		} else {
			b.WriteString(esc)
		}
	}
	return template.HTML(b.String())
}

// HTML writes the report as one self-contained HTML page: inline CSS, no
// script, no external resource, and a Content-Security-Policy that forbids
// both.
func (r *Report) HTML(w io.Writer) error {
	b := bufio.NewWriter(w)
	if err := htmlTemplate.Execute(b, r); err != nil {
		return err
	}
	return b.Flush()
}

// sharedHops says which hops a finding shares with its parent.
func sharedHops(n int) string {
	if n == 1 {
		return "Hop 1 is"
	}
	return fmt.Sprintf("Hops 1–%d are", n)
}
