package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/Vdtry-06/origin-trace/pkg/facet"
	"github.com/Vdtry-06/origin-trace/pkg/filedigest"
	"github.com/Vdtry-06/origin-trace/pkg/predicate"
)

// depFlag collects -dep and -dep-file in the order they are given.
type depFlag struct {
	deps *[]predicate.Dep
	file bool
}

func (f depFlag) String() string { return "" }
func (f depFlag) Set(s string) error {
	*f.deps = append(*f.deps, predicate.Dep{Arg: s, File: f.file})
	return nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func cmdPredicate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "slsa" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("predicate slsa", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var s predicate.Spec
	var versions, params listFlag
	fs.StringVar(&s.BuildType, "build-type", "", "buildDefinition.buildType: a URI naming how the build runs (required)")
	fs.StringVar(&s.Builder, "builder", "", "runDetails.builder.id: a URI naming the build platform (required)")
	fs.Var(depFlag{&s.Deps, false}, "dep", "dependency `<uri>[=<alg>:<hex>]` (repeatable)")
	fs.Var(depFlag{&s.Deps, true}, "dep-file", "dependency file: its sha256, named by the path as typed (repeatable)")
	fs.Var(&versions, "dataset-version", "`<table uri>=<version>` of a -dep table without a digest (repeatable)")
	fs.Var(&params, "param", "externalParameters `<name>=<value>` (repeatable)")
	fs.StringVar(&s.StartedOn, "started-on", "", "runDetails.metadata.startedOn (RFC 3339)")
	fs.StringVar(&s.FinishedOn, "finished-on", "", "runDetails.metadata.finishedOn (RFC 3339)")
	fs.BoolVar(&s.FollowSymlinks, "follow-symlinks", false, "-dep-file: hash the target of a symbolic link instead of refusing it")
	out := fs.String("o", "", "write the predicate to this file instead of stdout")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "predicate slsa: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	s.Versions, s.Params = versions, params
	p, warn, err := predicate.Build(s)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for _, w := range warn {
		fmt.Fprintln(stderr, "warning:", w)
	}
	return writeJSON(p, *out, stdout, stderr)
}

func cmdFacet(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "digest" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("facet digest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	follow := fs.Bool("follow-symlinks", false, "hash the target of a symbolic link instead of refusing it")
	out := fs.String("o", "", "write the facets to this file instead of stdout")
	// Accept flags before, between and after file arguments, as import does.
	var files []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(files) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	facets, err := facet.ForFiles(files, facet.Producer(version, buildRevision()), filedigest.Options{FollowSymlinks: *follow})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return writeJSON(facets, *out, stdout, stderr)
}

// buildRevision returns the vcs.revision recorded in the binary's build
// info, or "" when the build has none (go run, go test, a build outside a
// git checkout, or -buildvcs=false).
func buildRevision() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return ""
}

// writeJSON writes v, indented, to path (atomically) or to stdout.
func writeJSON(v any, path string, stdout, stderr io.Writer) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if path == "" {
		if _, err := stdout.Write(buf.Bytes()); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return 0
	}
	if err := writeFileAtomic(path, buf.Bytes()); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
