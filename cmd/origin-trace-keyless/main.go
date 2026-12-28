// Command origin-trace-keyless verifies the Sigstore bundles a graph's
// evidence was imported from, including keyless ones (a short-lived Fulcio
// certificate, as GitHub artifact attestations use), and records the result.
//
// It is a separate binary, with its own Go module, because it depends on
// sigstore-go; origin-trace itself uses the Go standard library only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/Vdtry-06/origin-trace/pkg/filelock"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const usage = `origin-trace-keyless — verify Sigstore bundles behind a graph's evidence

usage:
  origin-trace-keyless verify -g <graph.json> -trust <trust.json>
      (-trusted-root <trusted_root.json> | -tuf [-tuf-cache <dir>])
      [-base <dir>] [-o <report.json>] [-write [-report <r.json>]]
  origin-trace-keyless version

verify re-reads the source of every evidence, as origin-trace verify does,
and checks each record from a Sigstore bundle with sigstore-go: the
signature, the certificate chain at the time a transparency log or timestamp
authority vouches for, and the log entry. Three answers are kept apart:
  checks.signature  valid | invalid | unverifiable_no_timestamp
  checks.identity   trusted | revoked | untrusted (the trust root's
                    identities for keyless bundles, its keys otherwise)
  signed_at         the verified signing time; claimed_at never counts
The verification is valid, identity_mismatch, revoked_key,
valid_at_signing_revoked_now (revoked after a verified signing time) or
invalid_signature. Other records are checked as origin-trace verify checks
them.

-trusted-root reads a Sigstore trusted root, or the JSON Lines that
gh attestation trusted-root prints (needed for GitHub's own instance, used
for private repositories). -tuf fetches the public-good trusted root over
TUF instead.

Without -write the graph is not modified, and the exit code is 4 when the
graph claims more than the records support. With -write the results are stored
next to the recorded ones (recheck), hold instead of them, and the exit code
is 0. -report, with -write only, also
writes a report of format keyless_write, as origin-trace import -report
does: the graph's digest before and after, and counts, no IDs or names.
Give it to origin-trace audit -import-report with the import reports, so
the chain of reports leads to the graph.

Exit codes: 0 ok, 1 error, 2 usage, 4 discrepancy.
`

var lockTimeout = 10 * time.Second

// version is set at release build time (-ldflags -X main.version=...).
var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "origin-trace-keyless", version)
		return 0
	}
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	trustPath := fs.String("trust", "", "trust root (trust.json) with identities and keys")
	trustedRoot := fs.String("trusted-root", "", "Sigstore trusted root (trusted_root.json, or gh attestation trusted-root output)")
	useTUF := fs.Bool("tuf", false, "fetch the public-good Sigstore trusted root over TUF")
	tufCache := fs.String("tuf-cache", "", "TUF cache directory (default: sigstore-go's)")
	base := fs.String("base", "", "directory source files may be read from (default: the graph's directory)")
	out := fs.String("o", "", "write the full report as JSON here")
	write := fs.Bool("write", false, "record the results in the graph")
	reportPath := fs.String("report", "", "with -write: also write a report here (the graph's digest before and after, counts; no IDs or names)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *graph == "" || *trustPath == "" || fs.NArg() != 0 || (*trustedRoot == "") == !*useTUF || (*tufCache != "" && !*useTUF) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *reportPath != "" && !*write {
		fmt.Fprintln(stderr, "verify: -report needs -write: without it the graph is not written")
		return 2
	}
	if *reportPath != "" && (samePath(*reportPath, *graph) || samePath(*reportPath, *trustPath) || *out != "" && samePath(*reportPath, *out)) {
		fmt.Fprintln(stderr, "verify: -report must not name the graph, the trust root or -o")
		return 2
	}
	ir := importreport.New(importreport.FormatKeyless, version)
	code := runVerify(verifyArgs{graph: *graph, trustPath: *trustPath, trustedRoot: *trustedRoot, useTUF: *useTUF, tufCache: *tufCache,
		base: *base, out: *out, write: *write}, ir, stdout, stderr)
	if *reportPath != "" {
		var b strings.Builder
		if err := ir.Write(&b); err == nil {
			if err := writeFileAtomic(*reportPath, []byte(b.String())); err != nil {
				fmt.Fprintln(stderr, "error: report:", err)
				return 1
			}
		}
	}
	return code
}

// verifyArgs are the flags of verify.
type verifyArgs struct {
	graph, trustPath, trustedRoot string
	useTUF                        bool
	tufCache, base, out           string
	write                         bool
}

// samePath reports whether a and b name the same path once cleaned.
func samePath(a, b string) bool {
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && strings.EqualFold(filepath.Clean(x), filepath.Clean(y))
}

// runVerify runs verify, recording in ir (written with -report) the graph's
// digests, what -write changed, and why it failed.
func runVerify(a verifyArgs, ir *importreport.Report, stdout, stderr io.Writer) int {
	tr, err := trust.Load(a.trustPath)
	if err != nil {
		ir.Fail(importreport.ErrTrust)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for _, w := range tr.Warnings() {
		fmt.Fprintln(stderr, "warning: trust root:", w)
	}
	var roots []root.TrustedMaterial
	if a.useTUF {
		r, err := fetchPublicGood(a.tufCache)
		if err != nil {
			ir.Fail(importreport.ErrTrust)
			fmt.Fprintln(stderr, "error: TUF:", err)
			return 1
		}
		roots = append(roots, r)
	} else {
		trs, err := loadTrustedRoots(a.trustedRoot)
		if err != nil {
			ir.Fail(importreport.ErrTrust)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		for _, r := range trs {
			roots = append(roots, r)
		}
	}
	sv, err := newSigstoreVerifier(roots, tr)
	if err != nil {
		ir.Fail(importreport.ErrTrust)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	if a.write {
		lock, err := filelock.Acquire(a.graph, lockTimeout)
		if err != nil {
			ir.Fail(importreport.ErrLock)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		defer lock.Release()
	}
	// The digest of the bytes read; under the lock with -write, so no
	// other write comes between.
	raw, err := os.ReadFile(a.graph)
	var g *lineage.Graph
	if err == nil {
		g, err = lineage.Load(a.graph)
	}
	if err != nil {
		ir.Fail(importreport.ErrRead)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	ir.Graph.Before = importreport.Digest(raw)
	if a.write {
		if err := lineage.InPlaceError(a.graph, g); err != nil {
			ir.Fail(importreport.ErrRead)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	if _, issues := lineage.Build(g); lineage.HasErrors(issues) {
		ir.AddIssues(issues)
		ir.Fail(importreport.ErrInvalidGraph)
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return 1
	}
	rep, err := reverify.Verify(g, reverify.Options{GraphDir: filepath.Dir(a.graph), Base: a.base, Trust: tr, Sigstore: sv})
	if err != nil {
		ir.Fail(importreport.ErrRead)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	reverify.WriteText(stdout, rep)
	if a.out != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err == nil {
			err = writeFileAtomic(a.out, append(b, '\n'))
		}
		if err != nil {
			ir.Fail(importreport.ErrWrite)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	if a.write {
		ng, err := reverify.Apply(g, rep)
		if err == nil {
			_, issues := lineage.Build(ng)
			for _, i := range issues {
				fmt.Fprintln(stderr, i)
			}
			ir.AddIssues(issues)
			if lineage.HasErrors(issues) {
				ir.Fail(importreport.ErrInvalidGraph)
				fmt.Fprintln(stderr, "error: nothing written")
				return 1
			}
			var b []byte
			if b, err = lineage.Marshal(ng); err == nil {
				err = writeFileAtomic(a.graph, b)
			}
			if err == nil {
				ir.Compare(g, ng)
				ir.Graph.After = importreport.Digest(b)
			}
		}
		if err != nil {
			ir.Fail(importreport.ErrWrite)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s\n", a.graph)
		return 0
	}
	if rep.Discrepancies > 0 {
		fmt.Fprintf(stdout, "%d discrepancies: the graph claims more than its records support\n", rep.Discrepancies)
		return 4
	}
	return 0
}

// writeFileAtomic writes data to a temporary file next to path and renames
// it over path, so a failed write never leaves a truncated file.
func writeFileAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
