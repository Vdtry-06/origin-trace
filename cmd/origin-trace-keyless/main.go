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
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/Vdtry-06/origin-trace/pkg/filelock"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const usage = `origin-trace-keyless — verify Sigstore bundles behind a graph's evidence

usage:
  origin-trace-keyless verify -g <graph.json> -trust <trust.json>
      (-trusted-root <trusted_root.json> | -tuf [-tuf-cache <dir>])
      [-base <dir>] [-o <report.json>] [-write]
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
graph claims more than the records support. With -write the results replace
the recorded ones and the exit code is 0.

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
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *graph == "" || *trustPath == "" || fs.NArg() != 0 || (*trustedRoot == "") == !*useTUF || (*tufCache != "" && !*useTUF) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	tr, err := trust.Load(*trustPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	for _, w := range tr.Warnings() {
		fmt.Fprintln(stderr, "warning: trust root:", w)
	}
	var roots []root.TrustedMaterial
	if *useTUF {
		r, err := fetchPublicGood(*tufCache)
		if err != nil {
			fmt.Fprintln(stderr, "error: TUF:", err)
			return 1
		}
		roots = append(roots, r)
	} else {
		trs, err := loadTrustedRoots(*trustedRoot)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		for _, r := range trs {
			roots = append(roots, r)
		}
	}
	sv, err := newSigstoreVerifier(roots, tr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	if *write {
		lock, err := filelock.Acquire(*graph, lockTimeout)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		defer lock.Release()
	}
	g, err := lineage.Load(*graph)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *write {
		if err := lineage.InPlaceError(*graph, g); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	if _, issues := lineage.Build(g); lineage.HasErrors(issues) {
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return 1
	}
	rep, err := reverify.Verify(g, reverify.Options{GraphDir: filepath.Dir(*graph), Base: *base, Trust: tr, Sigstore: sv})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	reverify.WriteText(stdout, rep)
	if *out != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err == nil {
			err = writeFileAtomic(*out, append(b, '\n'))
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	if *write {
		ng, err := reverify.Apply(g, rep)
		if err == nil {
			_, issues := lineage.Build(ng)
			for _, i := range issues {
				fmt.Fprintln(stderr, i)
			}
			if lineage.HasErrors(issues) {
				fmt.Fprintln(stderr, "error: nothing written")
				return 1
			}
			var b []byte
			if b, err = lineage.Marshal(ng); err == nil {
				err = writeFileAtomic(*graph, b)
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s\n", *graph)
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
