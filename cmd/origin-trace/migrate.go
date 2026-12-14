package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// cmdMigrate converts a graph in an older format to the current one and
// writes it to a new file: the input is never changed, and an existing
// output is not overwritten. A graph already in the current format is
// left alone and nothing is written.
func cmdMigrate(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fl.SetOutput(stderr)
	out := fl.String("o", "", "write the converted graph here (a new file)")
	reportPath := fl.String("report", "", "also write a report here: the graph's digest before and after, and counts; no IDs or names")
	var inputs []string
	rest := args
	for {
		if err := fl.Parse(rest); err != nil {
			return 2
		}
		if fl.NArg() == 0 {
			break
		}
		inputs = append(inputs, fl.Arg(0))
		rest = fl.Args()[1:]
	}
	if len(inputs) != 1 || *out == "" {
		fmt.Fprint(stderr, "migrate: one graph and -o are required\n\n"+usage)
		return 2
	}
	in := inputs[0]
	if samePath(in, *out) {
		fmt.Fprintln(stderr, "migrate: -o must be a new file, not the graph itself")
		return 2
	}
	if *reportPath != "" && (sameFile(*reportPath, in) || sameFile(*reportPath, *out)) {
		fmt.Fprintln(stderr, "migrate: -report must not name the graph or -o")
		return 2
	}
	rep := importreport.New(importreport.FormatMigrate, version)
	code := migrate(in, *out, rep, stdout, stderr)
	if *reportPath != "" {
		var b strings.Builder
		if err := rep.Write(&b); err == nil {
			if err := writeFileAtomic(*reportPath, []byte(b.String())); err != nil {
				fmt.Fprintln(stderr, "error: report:", err)
				return 1
			}
		}
	}
	return code
}

// migrate converts the graph at in to the current format, written to out,
// and records in rep the digests of both files and what failed.
func migrate(in, out string, rep *importreport.Report, stdout, stderr io.Writer) int {
	g, digest, err := loadDigest(in)
	if err != nil {
		rep.Fail(importreport.ErrRead)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep.Graph.Before = digest
	rep.Compare(g, g)
	if g.ReadFrom == "" {
		fmt.Fprintf(stdout, "%s is already in format %s; nothing written\n", in, lineage.Version)
		return 0
	}
	ix, issues := lineage.Build(g)
	for _, i := range issues {
		fmt.Fprintln(stderr, i)
	}
	rep.AddIssues(issues)
	if lineage.HasErrors(issues) {
		rep.Fail(importreport.ErrInvalidGraph)
		fmt.Fprintln(stderr, "error: the graph has errors; nothing written")
		return 1
	}
	if _, err := os.Lstat(out); err == nil {
		rep.Fail(importreport.ErrWrite)
		fmt.Fprintf(stderr, "error: %s exists; migrate writes a new file and does not overwrite one\n", out)
		return 1
	} else if !errors.Is(err, fs.ErrNotExist) {
		rep.Fail(importreport.ErrWrite)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	from := g.ReadFrom
	g.Version = lineage.Version
	b, err := lineage.Marshal(g)
	if err == nil {
		err = writeFileAtomic(out, b)
	}
	if err != nil {
		rep.Fail(importreport.ErrWrite)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep.Graph.After = importreport.Digest(b)
	fmt.Fprintf(stdout, "ok: %s (%s) -> %s (%s): %d artifacts, %d edges, %d policies\n",
		in, from, out, lineage.Version, len(ix.Graph.Artifacts), len(ix.Graph.Edges), len(ix.Graph.Policies))
	if n := len(lineage.FromV0(ix.Graph)); n > 0 {
		fmt.Fprintf(stdout, "note: %d of %d artifacts keep names, versions or joins made by format %s's rules (coverage: artifacts_from_graph_v0); "+
			"importing the source records again into a new graph may join them otherwise and give other impact statuses: prefer that when the records are at hand\n",
			n, len(ix.Graph.Artifacts), from)
	}
	return 0
}

// samePath reports whether a and b name the same file: the same cleaned
// absolute path, or, when both exist, the same file.
func samePath(a, b string) bool {
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(aa) == filepath.Clean(bb) {
		return true
	}
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(sa, sb)
}
