package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
)

// outputFlags are -format (the output format) and -o (the file to write
// it to; standard output when not given), shared by impact, coverage and
// audit.
//
// Before v0.21.0, -o was the format in these commands and audit took the
// file as -out. For one minor release the old form still works, with a
// warning: -o whose value is a format name, while -format is not given,
// is read as the format, and audit's -out as -o.
type outputFlags struct {
	cmd     string
	formats []string
	format  *string
	o       *string
	out     *string // audit only: the deprecated -out
}

func addOutputFlags(fs *flag.FlagSet, cmd string, formats []string, deprecatedOut bool) *outputFlags {
	f := &outputFlags{cmd: cmd, formats: formats}
	f.format = fs.String("format", formats[0], strings.Join(formats, " | "))
	f.o = fs.String("o", "", "write the output to this file (default: standard output)")
	if deprecatedOut {
		f.out = fs.String("out", "", "deprecated: use -o")
	}
	return f
}

// resolve returns the format and the output path ("" for standard output)
// once fs is parsed, and warns on stderr about a deprecated form. ok is
// false on a usage error, which it reports.
func (f *outputFlags) resolve(fs *flag.FlagSet, stderr io.Writer) (format, path string, ok bool) {
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	format, path = *f.format, *f.o
	if set["o"] && !set["format"] && slices.Contains(f.formats, path) {
		fmt.Fprintf(stderr, "warning: %s -o %s is deprecated; use -format %s (-o names the output file)\n", f.cmd, path, path)
		format, path = path, ""
	}
	if f.out != nil && set["out"] {
		if path != "" {
			fmt.Fprintf(stderr, "%s: -o and -out both name the output file; use -o\n", f.cmd)
			return "", "", false
		}
		fmt.Fprintf(stderr, "warning: %s -out is deprecated; use -o\n", f.cmd)
		path = *f.out
	}
	if !slices.Contains(f.formats, format) {
		fmt.Fprintf(stderr, "%s: unknown format %q (%s)\n", f.cmd, format, strings.Join(f.formats, " | "))
		return "", "", false
	}
	return format, path, true
}

// emit writes with write to path, atomically, or to stdout when path is "".
func emit(path string, stdout io.Writer, write func(io.Writer) error) error {
	if path == "" {
		return write(stdout)
	}
	return writeFileAtomicWith(path, write)
}
