// Command origin-trace analyses AI artifact lineage with typed evidence and
// computes which derived artifacts are affected when a source is revoked.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

var version = "dev"

const usage = `origin-trace — evidence-typed lineage and revocation impact for AI artifacts

Usage:
  origin-trace validate <graph.json>
  origin-trace impact -g <graph.json> -e <event_type>:<target> [-mode evidence|ancestry] [-policy ID] [-o text|json]
  origin-trace dot <graph.json>
  origin-trace version

Event types:
  key_revoked            target = signing key ID
  artifact_revoked       target = artifact ID (withdrawn / compromised)
  dataset_right_revoked  target = dataset ID (usage right withdrawn)
  derived_right_revoked  target = derived artifact ID

Exit codes: 0 ok, 1 error, 2 usage, 3 impact found (affected or needs_review)
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "validate":
		return cmdValidate(args[1:], stdout, stderr)
	case "impact":
		return cmdImpact(args[1:], stdout, stderr)
	case "dot":
		return cmdDot(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
	return 2
}

func load(path string, stderr io.Writer) (*lineage.Index, []lineage.Issue, bool) {
	g, err := lineage.Load(path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return nil, nil, false
	}
	ix, issues := lineage.Build(g)
	return ix, issues, true
}

func cmdValidate(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ix, issues, ok := load(args[0], stderr)
	if !ok {
		return 1
	}
	for _, i := range issues {
		fmt.Fprintln(stdout, i)
	}
	if lineage.HasErrors(issues) {
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d artifacts, %d edges, %d policies\n",
		len(ix.Graph.Artifacts), len(ix.Graph.Edges), len(ix.Graph.Policies))
	return 0
}

func cmdImpact(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("impact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	event := fs.String("e", "", "event as <type>:<target>")
	mode := fs.String("mode", string(impact.ModeEvidence), "evidence | ancestry (baseline)")
	policy := fs.String("policy", "", "analyse only this policy")
	out := fs.String("o", "text", "text | json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	typ, target, found := strings.Cut(*event, ":")
	if *graph == "" || !found || target == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ix, issues, ok := load(*graph, stderr)
	if !ok {
		return 1
	}
	if lineage.HasErrors(issues) {
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return 1
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.EventType(typ), Target: target},
		impact.Options{Mode: impact.Mode(*mode), PolicyID: *policy})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	switch *out {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	case "text":
		printReport(stdout, rep)
	default:
		fmt.Fprintf(stderr, "unknown output %q\n", *out)
		return 2
	}
	for _, r := range rep.Results {
		if r.Count(impact.Affected)+r.Count(impact.NeedsReview) > 0 {
			return 3
		}
	}
	return 0
}

func printReport(w io.Writer, rep *impact.Report) {
	fmt.Fprintf(w, "event: %s %s   mode: %s\n", rep.Event.Type, rep.Event.Target, rep.Mode)
	for _, n := range rep.Notes {
		fmt.Fprintf(w, "note:  %s\n", n)
	}
	for _, r := range rep.Results {
		p := r.Policy
		fmt.Fprintf(w, "\npolicy %s (trigger=%s", p.ID, p.Trigger)
		if p.Trigger == lineage.TriggerInfluence {
			fmt.Fprintf(w, ", threshold=%g", p.Threshold)
		}
		fmt.Fprintf(w, ")  affected=%d needs_review=%d cleared=%d\n",
			r.Count(impact.Affected), r.Count(impact.NeedsReview), r.Count(impact.Cleared))
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range r.Findings {
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(f.Status.String()), f.Artifact, f.Reason())
			for _, h := range f.Path {
				fmt.Fprintf(tw, "\t\t  %s  [%s]\n", h.Edge, h.Verdict)
			}
		}
		tw.Flush()
	}
}

func cmdDot(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ix, issues, ok := load(args[0], stderr)
	if !ok {
		return 1
	}
	if lineage.HasErrors(issues) {
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return 1
	}
	fmt.Fprintln(stdout, "digraph lineage {\n  rankdir=LR;\n  node [shape=box, fontname=Helvetica];")
	for _, a := range ix.Graph.Artifacts {
		shape := "box"
		if a.Kind == "dataset" {
			shape = "cylinder"
		}
		fmt.Fprintf(stdout, "  %q [label=%q, shape=%s];\n", a.ID, a.ID+"\n"+a.Name, shape)
	}
	for _, e := range ix.Graph.Edges {
		var types []string
		for _, ev := range e.Evidence {
			t := string(ev.Type)
			if ev.Type == lineage.Influence && ev.Score != nil {
				t = fmt.Sprintf("influence=%.2g", *ev.Score)
			}
			types = append(types, t)
		}
		style := "solid"
		if len(types) == 1 && types[0] == string(lineage.Declared) {
			style = "dashed"
		}
		fmt.Fprintf(stdout, "  %q -> %q [label=%q, style=%s];\n", e.From, e.To, e.Relation+"\n"+strings.Join(types, ","), style)
	}
	fmt.Fprintln(stdout, "}")
	return 0
}
