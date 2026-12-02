package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
)

// tabwriterFindings is writeFindings as it was before #35: everything
// through text/tabwriter.
func tabwriterFindings(w *bytes.Buffer, fs []impact.Finding) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, f := range fs {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(f.Status.String()), f.Artifact, f.Reason())
		for _, h := range f.Path() {
			fmt.Fprintf(tw, "\t\t  %s  [%s]\n", h.Edge, h.Verdict)
		}
		if f.Caveat != "" {
			fmt.Fprintf(tw, "\t\t  note: %s\n", f.Caveat)
		}
	}
	tw.Flush()
}

// TestWriteFindingsMatchesTabwriter: on random findings, with empty, long
// and non-ASCII IDs, and sometimes characters tabwriter treats specially,
// writeFindings writes exactly what text/tabwriter writes.
func TestWriteFindingsMatchesTabwriter(t *testing.T) {
	pieces := []string{"", "M", "sha256:2329964a2db7", "s3://models/churn/day-12-1", strings.Repeat("x", 300),
		"\u6a21\u578b-\u6570\u636e\u96c6", "caf\u00e9", "e\u0301", "\U0001F600\U0001F680", "\u202edir", "zero\u200bwidth", "a b", "x|y", "bad\xc3("}
	specials := []string{"\t", "\n", "\v", "\f", "\r", "\x07", "\xff"}
	pick := func(r *rand.Rand, special bool) string {
		var b strings.Builder
		for k := r.IntN(3); k >= 0; k-- {
			b.WriteString(pieces[r.IntN(len(pieces))])
			if special && r.IntN(6) == 0 {
				b.WriteString(specials[r.IntN(len(specials))])
			}
		}
		return b.String()
	}
	for seed := uint64(1); seed <= 3000; seed++ {
		r := rand.New(rand.NewPCG(seed, 7))
		special := r.IntN(4) == 0
		var fs []impact.Finding
		for i := r.IntN(6); i > 0; i-- {
			var path []impact.Hop
			for h := r.IntN(4); h > 0; h-- {
				path = append(path, impact.Hop{Edge: pick(r, special), Verdict: impact.Status(r.IntN(3)), Note: pick(r, special)})
			}
			caveat := ""
			if r.IntN(3) == 0 {
				caveat = pick(r, special)
			}
			fs = append(fs, impact.NewFinding(pick(r, special), impact.Status(r.IntN(3)), path, caveat))
		}
		var got, want bytes.Buffer
		writeFindings(&got, fs)
		tabwriterFindings(&want, fs)
		if !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("seed %d: output differs from tabwriter\n got: %q\nwant: %q", seed, got.String(), want.String())
		}
	}
}
