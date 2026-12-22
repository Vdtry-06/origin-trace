package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
)

// writeFindings writes the findings of one policy as impact's text output
// does: one line per finding (status, artifact, reason), one per hop and
// one for a caveat, the first two columns aligned.
//
// The output is what text/tabwriter (padding 2) gives, but tabwriter holds
// every line until the end to align the columns, and the lines of all
// paths together can be much larger than the graph (#35). Since every line
// has the same two cells, the column widths are the widest status and
// artifact: a first pass measures them, a second writes each line as it
// goes. A cell that holds a character tabwriter treats specially (tab,
// vertical tab, newline, form feed, its escape byte 0xff) changes how
// tabwriter splits the lines; then the findings go through tabwriter
// itself, which holds them in memory as before.
func writeFindings(w io.Writer, fs []impact.Finding) {
	const special = "\t\v\n\f\xff"
	plain := true
	var w0, w1 int
	for _, f := range fs {
		status := "  " + strings.ToUpper(f.Status.String())
		w0 = max(w0, utf8.RuneCountInString(status))
		w1 = max(w1, utf8.RuneCountInString(f.Artifact))
		if strings.ContainsAny(f.Artifact, special) || strings.ContainsAny(f.Reason(), special) || strings.ContainsAny(f.Caveat, special) {
			plain = false
		}
		for _, h := range f.Hops(0) {
			if strings.ContainsAny(h.Edge, special) {
				plain = false
			}
		}
	}
	if !plain {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range fs {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(f.Status.String()), f.Artifact, f.Reason())
			for _, h := range f.Hops(0) {
				fmt.Fprintf(tw, "\t\t  %s  [%s]\n", h.Edge, h.Verdict)
			}
			if f.Caveat != "" {
				fmt.Fprintf(tw, "\t\t  note: %s\n", f.Caveat)
			}
			if f.NoMargin {
				fmt.Fprintf(tw, "\t\t  note: %s\n", impact.NoMarginText)
			}
		}
		tw.Flush()
		return
	}
	w0, w1 = w0+2, w1+2 // tabwriter's padding
	blank := strings.Repeat(" ", w0+w1)
	for _, f := range fs {
		status := "  " + strings.ToUpper(f.Status.String())
		fmt.Fprintf(w, "%s%*s%s%*s%s\n", status, w0-utf8.RuneCountInString(status), "",
			f.Artifact, w1-utf8.RuneCountInString(f.Artifact), "", f.Reason())
		for _, h := range f.Hops(0) {
			fmt.Fprintf(w, "%s  %s  [%s]\n", blank, h.Edge, h.Verdict)
		}
		if f.Caveat != "" {
			fmt.Fprintf(w, "%s  note: %s\n", blank, f.Caveat)
		}
		if f.NoMargin {
			fmt.Fprintf(w, "%s  note: %s\n", blank, impact.NoMarginText)
		}
	}
}
