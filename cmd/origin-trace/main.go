// Command origin-trace analyses AI artifact lineage with typed evidence and
// computes which derived artifacts are affected when a source is revoked.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/filelock"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/importreport"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/stats"
	"github.com/Vdtry-06/origin-trace/pkg/textenc"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

var version = "dev"

const usage = `origin-trace — integrate, verify and audit lineage for AI/ML artifacts

Usage:
  origin-trace validate <graph.json>
  origin-trace audit -g <graph.json> -e <event_type>:<target> [-trust trust.json [-reverify] [-base dir]] [-mode evidence|ancestry] [-policy ID] [-import-report report.json]... [-gaps-k N] [-gaps-exact N] [-format md|html|json] [-o file]
  origin-trace impact -g <graph.json> -e <event_type>:<target> [-mode evidence|ancestry] [-policy ID] [-trust trust.json [-reverify [-base dir]]] [-format text|json] [-o file]
  origin-trace import intoto <attestation>... -into <graph.json> [-trust trust.json] [-subject-kind K] [-dependency-kind K] [-join-by-uri=false] [-o out.json] [-report r.json]
  origin-trace import openlineage <events.json|.jsonl>... -into <graph.json> [-join-by-uri=false] [-o out.json] [-report r.json]
  origin-trace import influence <report.json|.intoto.jsonl>... -into <graph.json> [-trust trust.json] [-o out.json] [-report r.json]
  origin-trace verify -g <graph.json> -trust <trust.json> [-base dir] [-o report.json]
  origin-trace coverage -g <graph.json> [-trust trust.json] [-reverify [-base dir]] [-format text|json] [-o file]
  origin-trace stats -g <graph.json> [-trust trust.json] [-import-report report.json]...
  origin-trace predicate slsa -build-type <uri> -builder <uri> [-dep <uri>[=<alg>:<hex>]]... [-dep-file <path>]... [-dataset-version <table uri>=<v>]... [-param <name>=<value>]... [-started-on t] [-finished-on t] [-follow-symlinks] [-o predicate.json]
  origin-trace facet digest <file>... [-follow-symlinks] [-o facets.json]
  origin-trace dot <graph.json>
  origin-trace migrate <graph.json> -o <new graph.json> [-report <report.json>]
  origin-trace version

import intoto reads in-toto Statements carrying SLSA Provenance v1, bare or in
DSSE envelopes, one per file or as JSON Lines (.intoto.jsonl). The merged graph
replaces -into (created if missing) unless -o is given. With -trust, DSSE
signatures are verified against the trust root and each evidence records
valid | invalid_signature | unknown_key | revoked_key, or unsigned for bare
statements; without it, evidence is recorded as unverified. Importing again
with another result adds a copy with it and keeps the earlier one. -subject-kind and -dependency-kind set the kind
of the artifacts a statement names as subject or dependency (default
"artifact"); an explicit kind also replaces an existing "artifact" or a
kind another import assumed (OpenLineage's "dataset"), and never overwrites
another explicit kind. Import files with different kinds separately.
Sigstore bundles (gh attestation download, or the GitHub API response) are
read directly; a bundle signed keyless, with a Fulcio certificate, is
recorded as unverified: origin-trace does not verify certificates. Check
such bundles with origin-trace-keyless verify -write, a separate binary.

-join-by-uri (default true, for import intoto and import openlineage) joins
an OpenLineage dataset in a file or object store (s3, gs, hdfs, file, wasbs)
to an attested artifact with the same normalized URI when no digest joins
them. It is a join by name, weaker than one by digest: the artifact records
it in its names (basis uri), coverage lists it, audit marks it. Versioned datasets and
URIs that match several artifacts are never joined.

Every import locks the graph it writes (-o, else -into) with <graph>.lock, so
that two imports into one graph run one after the other instead of one
overwriting the other. An import waits up to 10s for the lock, then fails
(exit 1) naming the lock file and the pid, host and start time of its
holder. A lock left by a process that no longer runs is not removed
automatically: delete the lock file.

impact -trust only DOWNGRADES recorded results: valid evidence whose signer is
now revoked counts as revoked_key. It never upgrades unverified or failed
evidence; -reverify does, for this analysis, by checking the files again. It also supplies revoked_at for
key_revoked events. The verification stored in graph.json is a recorded
result, not proof: whoever can edit the graph can edit it.

verify re-reads each evidence's source file (relative to the graph's
directory, only inside -base, which defaults to that directory), finds the
record by source_digest, checks its signature again and that it produces
this evidence on this edge. It reports where the graph claims more than the
records support (exit 4). impact -reverify analyses a copy of the graph with
the re-verified statuses; unlike -trust alone, it may upgrade unverified
evidence whose signature really verifies.

audit runs verify (with -trust), coverage and impact and writes one report
for an auditor: the event, a short conclusion, every reached artifact with
its path, evidence and verification, the coverage gaps on those paths, the
verify discrepancies, and the report's limits. When something needs review,
it ranks the missing records by how many findings each would settle, with
the action that fills it, and suggests -gaps-k of them together (default
3). A gap whose fill must be analysed on a copy of the graph is ranked
only for the first -gaps-exact of them (default: 8, fewer on graphs of more
than 156,250 artifacts and edges, down to 0); the others are listed as too
costly. -format md (default), html (one self-contained page, no script) or
json; -o writes a file. Paths are shown
as given, with the sha256 of the bytes read. The time comes from
SOURCE_DATE_EPOCH when set. Exit code: 4 if verify found a discrepancy,
else 3 if anything is affected or needs review, else 0; coverage gaps never
change it.

predicate slsa writes an SLSA Provenance v1 predicate (buildDefinition and
runDetails) from what a build says it used. It is only the predicate: no
subject, no signature. Sign it with actions/attest (predicate-type
https://slsa.dev/provenance/v1, predicate-path the file -o writes) or another
in-toto signer, then import the attestation. -dep takes a URI, with a digest
after a last "=<alg>:" when the algorithm is accepted; -dep-file hashes a
file and names it by the path as typed (an absolute path is warned about:
it may reveal host or user names). -dataset-version sets
originTrace_datasetVersion on a warehouse table without a digest.
externalParameters is always written ({} unless -param), as SLSA requires.

facet digest prints, for each file, the dataset facets {"originTrace_digest":
...} to add to its OpenLineage dataset, as a JSON object keyed by the path
as given. Both commands hash a file from one open descriptor, as a stream,
and refuse symbolic links (unless -follow-symlinks), directories and
special files. A file whose size or mtime changes while it is hashed is an
error ("file changed while hashing"); this check is best effort.

coverage lists what the graph does not back with evidence: declared-only
edges, edges without valid signed evidence, artifacts without a digest,
datasets without a version (the digest), models with no recorded inputs, and
models whose inputs carry no signed provenance. "cleared" only means "no
influence along the paths the graph records"; lineage that is missing from
the graph cannot be seen.

import openlineage reads OpenLineage RunEvents (one JSON object, JSON Lines or
a JSON array). Events are grouped by runId and their inputs and outputs
merged; only runs that reached COMPLETE create edges, one per input x output
pair, with relation job.namespace/job.name and unsigned execution evidence
(ref = runId). OpenLineage shows a job read its inputs, not that they
influenced its outputs, so no influence evidence is created. Import all
events of a run together.

import influence reads influence reports (origin-trace/influence-report/v0),
bare or as signed in-toto Statements, and adds each result as influence
evidence on the existing edge from -> to (by artifact ID or full digest). A
missing edge is an error: influence never creates a derivation. A score's
meaning depends on its method; restrict policies with influence_methods.

Event types:
  key_revoked            target = signing key ID
  artifact_revoked       target = artifact ID (withdrawn / compromised)
  dataset_right_revoked  target = dataset ID (usage right withdrawn)
  derived_right_revoked  target = derived artifact ID

migrate converts a graph in an older format (origin-trace/v0, or without a
version) to the current one, origin-trace/v1, and writes it to a new file;
the old file is left as it is. Every command reads an older graph by
converting it in memory, but import and origin-trace-keyless verify -write
refuse to rewrite one: migrate it first.

Exit codes: 0 ok, 1 error, 2 usage, 3 impact found (affected or needs_review),
            4 verify found a discrepancy between the graph and its records
            (audit: 4 outranks 3)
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
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "audit":
		return cmdAudit(args[1:], stdout, stderr)
	case "stats":
		return cmdStats(args[1:], stdout, stderr)
	case "coverage":
		return cmdCoverage(args[1:], stdout, stderr)
	case "predicate":
		return cmdPredicate(args[1:], stdout, stderr)
	case "facet":
		return cmdFacet(args[1:], stdout, stderr)
	case "dot":
		return cmdDot(args[1:], stdout, stderr)
	case "migrate":
		return cmdMigrate(args[1:], stdout, stderr)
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
	fmt.Fprintf(stdout, "ok: %d artifacts, %d edges%s, %d policies\n",
		len(ix.Graph.Artifacts), len(ix.Graph.Edges), leftOutCount(ix.Graph.LeftOutEdges), len(ix.Graph.Policies))
	return 0
}

func cmdImpact(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("impact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	event := fs.String("e", "", "event as <type>:<target>")
	mode := fs.String("mode", string(impact.ModeEvidence), "evidence | ancestry (baseline)")
	policy := fs.String("policy", "", "analyse only this policy")
	trustPath := fs.String("trust", "", "trust root (trust.json); downgrades valid evidence from revoked keys, never upgrades")
	reverifyFlag := fs.Bool("reverify", false, "re-verify evidence from its source files first (needs -trust)")
	base := fs.String("base", "", "with -reverify: directory source files may be read from (default: the graph's directory)")
	outFlags := addOutputFlags(fs, "impact", []string{"text", "json"}, false)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	typ, target, found := strings.Cut(*event, ":")
	if *graph == "" || !found || target == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	format, outPath, ok := outFlags.resolve(fs, stderr)
	if !ok {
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
	root, ok := loadTrust(*trustPath, stderr)
	if !ok {
		return 1
	}
	if *reverifyFlag {
		if root == nil {
			fmt.Fprintln(stderr, "impact: -reverify needs -trust")
			return 2
		}
		if ix, _, ok = reverifiedIndex(ix, *graph, *base, root, stderr); !ok {
			return 1
		}
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.EventType(typ), Target: target},
		impact.Options{Mode: impact.Mode(*mode), PolicyID: *policy, Trust: root, Reverified: *reverifyFlag})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	err = emit(outPath, stdout, func(w io.Writer) error {
		bw := bufio.NewWriter(w)
		if format == "json" {
			if err := rep.WriteJSON(bw); err != nil {
				return err
			}
		} else {
			printReport(bw, rep)
		}
		return bw.Flush()
	})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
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
		writeFindings(w, r.Findings)
	}
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "intoto" && args[0] != "openlineage" && args[0] != "influence") {
		fmt.Fprint(stderr, "import: supported formats: intoto, openlineage, influence\n\n"+usage)
		return 2
	}
	format := args[0]
	fs := flag.NewFlagSet("import "+format, flag.ContinueOnError)
	fs.SetOutput(stderr)
	into := fs.String("into", "", "graph to merge into; created if it does not exist")
	out := fs.String("o", "", "write the merged graph here instead of -into")
	reportPath := fs.String("report", "", "also write an import report here: counts only, no IDs, names or messages")
	var trustPath *string
	if format != "openlineage" {
		trustPath = fs.String("trust", "", "trust root (trust.json) to verify DSSE signatures against")
	}
	var kinds intoto.Options
	if format == "intoto" {
		fs.StringVar(&kinds.SubjectKind, "subject-kind", intoto.DefaultKind, "kind of subject artifacts (e.g. model, dataset)")
		fs.StringVar(&kinds.DependencyKind, "dependency-kind", intoto.DefaultKind, "kind of resolvedDependencies artifacts")
	}
	joinByURI := true
	if format != "influence" {
		fs.BoolVar(&joinByURI, "join-by-uri", true, "join datasets and attested artifacts by normalized URI when no digest does (a join by name)")
	}
	// Accept flags before, between and after file arguments.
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
	if *into == "" || len(files) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if format == "intoto" && (strings.TrimSpace(kinds.SubjectKind) == "" || strings.TrimSpace(kinds.DependencyKind) == "") {
		fmt.Fprintln(stderr, "import intoto: -subject-kind and -dependency-kind must not be empty")
		return 2
	}

	dest := *into
	if *out != "" {
		dest = *out
	}
	if *reportPath != "" && (sameFile(*reportPath, dest) || sameFile(*reportPath, *into) || containsFile(files, *reportPath)) {
		fmt.Fprintln(stderr, "import: -report must not name the graph or an input")
		return 2
	}
	rep := importreport.New(format, version)
	rep.Files = len(files)
	code := runImport(format, files, *into, dest, trustPath, kinds, joinByURI, rep, stdout, stderr)
	if *reportPath != "" {
		var b strings.Builder
		if err := rep.Write(&b); err == nil {
			err = writeFileAtomic(*reportPath, []byte(b.String()))
			if err != nil {
				fmt.Fprintln(stderr, "error: import report:", err)
				return 1
			}
		}
	}
	return code
}

// loadDigest is lineage.Load, and also returns the digest of the file's
// bytes as read (before any decoding), as an import report gives it.
func loadDigest(path string) (*lineage.Graph, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	digest := importreport.Digest(b)
	if b, err = textenc.Bytes(path, b); err != nil {
		return nil, "", err
	}
	g, err := lineage.Parse(b)
	return g, digest, err
}

// sameFile reports whether a and b name the same path once cleaned.
func sameFile(a, b string) bool {
	x, err1 := filepath.Abs(a)
	y, err2 := filepath.Abs(b)
	return err1 == nil && err2 == nil && strings.EqualFold(filepath.Clean(x), filepath.Clean(y))
}

func containsFile(files []string, f string) bool {
	for _, x := range files {
		if sameFile(x, f) {
			return true
		}
	}
	return false
}

// runImport locks dest, reads the graph at into and imports files into it,
// recording in rep what it read and changed, and why it failed.
func runImport(format string, files []string, into, dest string, trustPath *string, kinds intoto.Options, joinByURI bool,
	rep *importreport.Report, stdout, stderr io.Writer) int {
	// Lock dest before reading -into, so that a concurrent import into the
	// same file waits instead of being overwritten (lost update).
	lock, err := filelock.Acquire(dest, lockTimeout)
	if err != nil {
		rep.Fail(importreport.ErrLock)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer lock.Release()
	defer releaseOnInterrupt(lock, stderr)()
	if afterLock != nil {
		afterLock()
	}

	var existing *lineage.Graph
	g, digest, err := loadDigest(into)
	if errors.Is(err, os.ErrNotExist) {
		rep.Graph.Before = importreport.NoGraph
	}
	if err == nil {
		rep.Graph.Before = digest
		if err := lineage.InPlaceError(into, g); err != nil {
			rep.Fail(importreport.ErrRead)
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		existing = g
	} else if !errors.Is(err, os.ErrNotExist) {
		rep.Fail(importreport.ErrRead)
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	switch format {
	case "openlineage":
		return importOpenLineage(files, existing, dest, joinByURI, rep, stdout, stderr)
	case "influence":
		return importInfluence(files, existing, dest, *trustPath, rep, stdout, stderr)
	}
	kinds.JoinByURI = joinByURI
	return importIntoto(files, existing, dest, *trustPath, kinds, rep, stdout, stderr)
}

// lockTimeout is how long import waits for another import into the same
// graph to finish. A variable so tests can shorten it.
var lockTimeout = 10 * time.Second

// afterLock, when set (tests only), runs once import holds the lock.
var afterLock func()

// beforeRename and afterSave, when set (tests only), run just before a graph
// written to its temporary file replaces the old one, and just after it has
// (import still holds its lock).
var beforeRename, afterSave func()

// releaseOnInterrupt removes the lock if the process is interrupted (Ctrl-C,
// SIGTERM) while it holds it, then exits with status 1. A graph being
// written is replaced atomically, so it is either the old or the new one.
// The returned function stops watching for signals.
func releaseOnInterrupt(lock *filelock.Lock, stderr io.Writer) func() {
	ch := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-ch:
			lock.Release()
			fmt.Fprintln(stderr, "error: interrupted; lock released")
			os.Exit(1)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// refOf cleans a file path so "./x" and "x" give the same evidence ref.
func refOf(path string) string { return filepath.ToSlash(filepath.Clean(path)) }

// sourceOf is path relative to the directory of the graph file dest, with
// "/" separators: evidence.source, which verify resolves from the graph.
func sourceOf(dest, path string) string {
	file, err1 := filepath.Abs(path)
	dir, err2 := filepath.Abs(filepath.Dir(dest))
	if err1 != nil || err2 != nil {
		return refOf(path)
	}
	rel, err := filepath.Rel(dir, file)
	if err != nil {
		return refOf(path)
	}
	return filepath.ToSlash(rel)
}

func importIntoto(files []string, existing *lineage.Graph, dest, trustPath string, kinds intoto.Options, rep *importreport.Report, stdout, stderr io.Writer) int {
	root, ok := loadTrust(trustPath, stderr)
	if !ok {
		rep.Fail(importreport.ErrTrust)
		return 1
	}
	var stmts []intoto.Statement
	for _, path := range files {
		f, r, ok := openInput(path, rep, stderr)
		if !ok {
			return 1
		}
		got, err := intoto.Parse(r)
		f.Close()
		if err != nil {
			rep.Fail(importreport.ErrParse)
			fmt.Fprintf(stderr, "error: %s: %v\n", path, err)
			return 1
		}
		for i := range got {
			got[i].Source = refOf(path)
			got[i].SourceFile = sourceOf(dest, path)
		}
		stmts = append(stmts, got...)
	}

	intoto.Verify(stmts, root)
	rep.RecordsRead = len(stmts)
	for _, st := range stmts {
		rep.AddVerification(st.Verification)
	}
	g, issues := intoto.ToGraphWith(stmts, existing, kinds)
	if !saveGraph(g, issues, existing, dest, rep, stderr) {
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d statements -> %s (%d artifacts, %d edges%s)\n",
		len(stmts), dest, len(g.Artifacts), len(g.Edges), leftOutCount(g.LeftOutEdges))
	counts := map[lineage.Verification]int{}
	for _, st := range stmts {
		counts[st.Verification]++
	}
	fmt.Fprintf(stdout, "verification: %s\n", verificationSummary(counts))
	keyless := 0
	for _, st := range stmts {
		if st.Keyless {
			keyless++
		}
	}
	if keyless > 0 {
		fmt.Fprintf(stdout, "note: %d statement(s) from Sigstore bundles signed keyless, recorded as unverified; check them with origin-trace-keyless verify -g %s -trust <trust.json> -write\n",
			keyless, dest)
	}
	return 0
}

// keylessNote says how many evidence -reverify counts as unverified because
// only origin-trace-keyless can check them.
func keylessNote(vr *reverify.Report, w io.Writer) {
	if n := vr.N(reverify.NeedsKeyless); n > 0 {
		fmt.Fprintf(w, "note: re-verify: %d evidence from Sigstore records count as unverified; %s\n", n, reverify.KeylessHint)
	}
}

func importInfluence(files []string, existing *lineage.Graph, dest, trustPath string, rep *importreport.Report, stdout, stderr io.Writer) int {
	root, ok := loadTrust(trustPath, stderr)
	if !ok {
		rep.Fail(importreport.ErrTrust)
		return 1
	}
	var reports []influence.Report
	for _, path := range files {
		f, r, ok := openInput(path, rep, stderr)
		if !ok {
			return 1
		}
		got, warns, err := influence.Parse(r)
		f.Close()
		for _, w := range warns {
			fmt.Fprintf(stderr, "warning: %s: %s\n", path, w)
		}
		rep.Warnings[string(lineage.CodeParseWarning)] += len(warns)
		if err != nil {
			rep.Fail(importreport.ErrParse)
			fmt.Fprintf(stderr, "error: %s: %v\n", path, err)
			return 1
		}
		for i := range got {
			got[i].Source = refOf(path)
			got[i].SourceFile = sourceOf(dest, path)
		}
		reports = append(reports, got...)
	}

	influence.Verify(reports, root)
	results := 0
	for _, r := range reports {
		results += len(r.Results)
		rep.AddVerification(r.Verification)
	}
	rep.RecordsRead = len(reports)
	rep.Results = &results
	g, issues := influence.ToGraph(reports, existing)
	if !saveGraph(g, issues, existing, dest, rep, stderr) {
		return 1
	}
	counts := map[lineage.Verification]int{}
	for _, r := range reports {
		counts[r.Verification]++
	}
	fmt.Fprintf(stdout, "ok: %d results from %d reports -> %s (%d artifacts, %d edges%s)\n",
		results, len(reports), dest, len(g.Artifacts), len(g.Edges), leftOutCount(g.LeftOutEdges))
	fmt.Fprintf(stdout, "verification: %s\n", verificationSummary(counts))
	return 0
}

// verificationSummary renders counts per status, strongest first.
func verificationSummary(counts map[lineage.Verification]int) string {
	var parts []string
	for _, v := range []lineage.Verification{lineage.SignatureValid, lineage.OutOfScope, lineage.RevokedKey, lineage.InvalidSignature,
		lineage.UnknownKey, lineage.Unsigned, lineage.Unverified} {
		if counts[v] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", v, counts[v]))
		}
	}
	return strings.Join(parts, " ")
}

func importOpenLineage(files []string, existing *lineage.Graph, dest string, joinByURI bool, rep *importreport.Report, stdout, stderr io.Writer) int {
	var events []openlineage.Event
	for _, path := range files {
		f, r, ok := openInput(path, rep, stderr)
		if !ok {
			return 1
		}
		got, err := openlineage.Parse(r)
		f.Close()
		if err != nil {
			rep.Fail(importreport.ErrParse)
			fmt.Fprintf(stderr, "error: %s: %v\n", path, err)
			return 1
		}
		for i := range got {
			got[i].Source = refOf(path)
		}
		events = append(events, got...)
	}

	rep.RecordsRead = len(events)
	g, issues, st := openlineage.ToGraphWith(events, existing, openlineage.Options{JoinByURI: joinByURI})
	rep.Runs = &importreport.Runs{Total: st.Runs, Complete: st.Complete, Failed: st.Failed, Skipped: st.Skipped, Static: st.Static}
	if !saveGraph(g, issues, existing, dest, rep, stderr) {
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d events, %d runs -> %s (%d artifacts, %d edges%s)\n",
		len(events), st.Runs, dest, len(g.Artifacts), len(g.Edges), leftOutCount(g.LeftOutEdges))
	fmt.Fprintf(stdout, "runs: complete=%d failed=%d skipped=%d; static events skipped=%d\n",
		st.Complete, st.Failed, st.Skipped, st.Static)
	return 0
}

// saveGraph prints issues, validates g and writes it atomically to dest.
// Nothing is written if there is any error.
// It records the issues in rep, and once written, how the graph changed
// from existing.
func saveGraph(g *lineage.Graph, issues []lineage.Issue, existing *lineage.Graph, dest string, rep *importreport.Report, stderr io.Writer) bool {
	if !lineage.HasErrors(issues) {
		_, more := lineage.Build(g)
		issues = append(issues, more...)
	}
	rep.AddIssues(issues)
	for _, i := range issues {
		fmt.Fprintln(stderr, i)
	}
	if lineage.HasErrors(issues) {
		rep.Fail(importreport.ErrInvalidGraph)
		fmt.Fprintln(stderr, "error: nothing written")
		return false
	}
	b, err := lineage.Marshal(g)
	if err == nil {
		err = writeFileAtomic(dest, b)
	}
	if err != nil {
		rep.Fail(importreport.ErrWrite)
		fmt.Fprintln(stderr, "error:", err)
		return false
	}
	rep.Compare(existing, g)
	rep.Graph.After = importreport.Digest(b)
	if afterSave != nil {
		afterSave()
	}
	return true
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	trustPath := fs.String("trust", "", "trust root (trust.json)")
	base := fs.String("base", "", "directory source files may be read from (default: the graph's directory)")
	out := fs.String("o", "", "write the full report as JSON here (the graph is never modified)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *graph == "" || *trustPath == "" || fs.NArg() != 0 {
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
	root, ok := loadTrust(*trustPath, stderr)
	if !ok {
		return 1
	}
	rep, err := reverify.Verify(ix.Graph, reverify.Options{GraphDir: filepath.Dir(*graph), Base: *base, Trust: root})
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
	if rep.Discrepancies > 0 {
		fmt.Fprintf(stdout, "%d discrepancies: the graph claims more than its records support\n", rep.Discrepancies)
		return 4
	}
	return 0
}

func cmdCoverage(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("coverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	trustPath := fs.String("trust", "", "trust root (trust.json); downgrades valid evidence from revoked keys")
	reverifyFlag := fs.Bool("reverify", false, "re-verify evidence from its source files first (needs -trust)")
	base := fs.String("base", "", "with -reverify: directory source files may be read from (default: the graph's directory)")
	outFlags := addOutputFlags(fs, "coverage", []string{"text", "json"}, false)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *graph == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	format, outPath, ok := outFlags.resolve(fs, stderr)
	if !ok {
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
	root, ok := loadTrust(*trustPath, stderr)
	if !ok {
		return 1
	}
	if *reverifyFlag {
		if root == nil {
			fmt.Fprintln(stderr, "coverage: -reverify needs -trust")
			return 2
		}
		if ix, _, ok = reverifiedIndex(ix, *graph, *base, root, stderr); !ok {
			return 1
		}
	}
	rep := coverage.Compute(ix, coverage.Options{Trust: root, Reverified: *reverifyFlag})
	err := emit(outPath, stdout, func(w io.Writer) error {
		if format == "json" {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		bw := bufio.NewWriter(w)
		printCoverage(bw, rep)
		return bw.Flush()
	})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// leftOutCount follows a count of edges: how many more are left out, and
// why, or nothing.
func leftOutCount(out []lineage.Edge) string {
	self := 0
	for _, e := range out {
		if lineage.SelfEdge(e) {
			self++
		}
	}
	return leftOutText(len(out), self)
}

// leftOutText is leftOutCount for n edges, self of them self-edges.
func leftOutText(n, self int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" and %d left out %s", n, lineage.LeftOutWhy(n, self))
}

// printCoverage writes the coverage report as text.
func printCoverage(stdout io.Writer, rep coverage.Report) {
	var kinds []string
	for _, k := range rep.OtherKinds {
		kinds = append(kinds, fmt.Sprintf("%s %d", k.Kind, k.N))
	}
	other := ""
	if len(kinds) > 0 {
		other = "; not evaluated as model or dataset: " + strings.Join(kinds, ", ")
	}
	fmt.Fprintf(stdout, "coverage: %d artifacts (%d models, %d datasets%s), %d edges%s\n",
		rep.Artifacts, rep.Models, rep.Datasets, other, rep.Edges, leftOutText(len(rep.LeftOutEdges), rep.SelfEdges))
	fmt.Fprintf(stdout, "valid means: %s\n\n", rep.Verification)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, m := range rep.Shown() {
		pct := "-"
		if m.Total > 0 {
			pct = fmt.Sprintf("%.1f%%", 100*float64(m.N)/float64(m.Total))
		}
		fmt.Fprintf(tw, "%s\t%d/%d\t%s\t%s\n", m.Name, m.N, m.Total, pct, m.Description)
	}
	tw.Flush()
	if len(rep.LeftOutEdges) > 0 {
		why := "recorded by name only or by runs that did not complete, on a cycle"
		switch rep.SelfEdges {
		case 0:
		case len(rep.LeftOutEdges):
			why = "their two ends are one artifact now"
		default:
			why += ", or their two ends are one artifact now"
		}
		fmt.Fprintf(stdout, "\nleft_out_edges (%s):\n", why)
		for _, e := range rep.LeftOutEdges {
			fmt.Fprintf(stdout, "  %s\n", e)
		}
	}
	for _, m := range rep.Metrics {
		if m.N == 0 {
			continue
		}
		fmt.Fprintf(stdout, "\n%s:\n", m.Name)
		if m.Name == coverage.ProvenanceConflicts {
			for _, c := range rep.ProvenanceConflicts {
				fmt.Fprintf(stdout, "  %s\n", c.Line())
			}
			fmt.Fprintln(stdout, "  (not mentioned is not denied: origin-trace does not decide which record is right)")
			continue
		}
		if m.Name == coverage.ProvenanceUnchecked {
			for _, c := range rep.ProvenanceUnchecked {
				fmt.Fprintf(stdout, "  %s\n", c.Line())
			}
			fmt.Fprintln(stdout, "  (not compared: every source of these inputs knows the artifact by name only, or cannot be told)")
			continue
		}
		if m.Name == coverage.RunsWithTwoVersions {
			for _, c := range rep.RunsWithTwoVersions {
				fmt.Fprintf(stdout, "  %s\n", c.Line())
			}
			continue
		}
		for _, it := range m.Items {
			fmt.Fprintf(stdout, "  %s\n", it)
		}
	}
}

// multiFlag collects a flag given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// readImportReports reads the reports import -report wrote. An error names
// a report by its position, never by its path or content.
func readImportReports(paths []string, stderr io.Writer) ([]*importreport.Report, bool) {
	var reports []*importreport.Report
	for i, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "error: import report %d: cannot be read\n", i+1)
			return nil, false
		}
		in, err := textenc.Reader(fmt.Sprintf("import report %d", i+1), f)
		if err != nil {
			f.Close()
			fmt.Fprintln(stderr, "error:", err)
			return nil, false
		}
		r, err := importreport.Read(in)
		f.Close()
		if err != nil {
			fmt.Fprintf(stderr, "error: import report %d: %v\n", i+1, err)
			return nil, false
		}
		reports = append(reports, r)
	}
	return reports, true
}

func cmdStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	trustPath := fs.String("trust", "", "trust root (trust.json); downgrades valid evidence from revoked keys in the coverage counts")
	var reportPaths multiFlag
	fs.Var(&reportPaths, "import-report", "an import report written by import -report; repeat for several")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *graph == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ix, issues, ok := load(*graph, stderr)
	if !ok {
		return 1
	}
	if lineage.HasErrors(issues) {
		fmt.Fprintln(stderr, "error: the graph has errors; run origin-trace validate")
		return 1
	}
	root, ok := loadTrust(*trustPath, stderr)
	if !ok {
		return 1
	}
	reports, ok := readImportReports(reportPaths, stderr)
	if !ok {
		return 1
	}
	if err := stats.Compute(ix, root, reports, version).Write(stdout); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// reverifiedIndex re-verifies the evidence of ix from its source records and
// returns an index of a copy of the graph with the re-verified statuses, plus
// the verify report. Discrepancies are printed to stderr as warnings.
func reverifiedIndex(ix *lineage.Index, graphPath, base string, root *trust.Root, stderr io.Writer) (*lineage.Index, *reverify.Report, bool) {
	vr, err := reverify.Verify(ix.Graph, reverify.Options{GraphDir: filepath.Dir(graphPath), Base: base, Trust: root})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return nil, nil, false
	}
	for _, f := range vr.Findings {
		if f.Discrepancy {
			fmt.Fprintf(stderr, "warning: re-verify: %s [%s]: %s: %s\n", f.Edge, f.Type, strings.ToUpper(string(f.Result)), f.Reason)
		}
	}
	keylessNote(vr, stderr)
	g, err := reverify.Apply(ix.Graph, vr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return nil, nil, false
	}
	out, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return nil, nil, false
	}
	return out, vr, true
}

// openInput opens an input file of import and skips a UTF-8 byte order
// mark at its start (textenc). On failure it records why in rep, prints the
// error and returns false; otherwise the caller closes f and reads r.
func openInput(path string, rep *importreport.Report, stderr io.Writer) (*os.File, io.Reader, bool) {
	f, err := os.Open(path)
	if err != nil {
		rep.Fail(importreport.ErrRead)
		fmt.Fprintln(stderr, "error:", err)
		return nil, nil, false
	}
	r, err := textenc.Reader(path, f)
	if err != nil {
		f.Close()
		rep.Fail(importreport.ErrParse)
		fmt.Fprintln(stderr, "error:", err)
		return nil, nil, false
	}
	return f, r, true
}

// loadTrust loads the trust root at path; an empty path means no trust root.
func loadTrust(path string, stderr io.Writer) (*trust.Root, bool) {
	if path == "" {
		return nil, true
	}
	root, err := trust.Load(path)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return nil, false
	}
	for _, w := range append(root.KeyWarnings(), root.ScopeWarnings()...) {
		fmt.Fprintln(stderr, "warning: trust root:", w)
	}
	return root, true
}

// writeFileAtomic writes data to a temporary file next to path and renames it
// over path, so a failed or interrupted write never leaves a truncated graph.
func writeFileAtomic(path string, data []byte) error {
	return writeFileAtomicWith(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeFileAtomicWith is writeFileAtomic for content that write produces as
// it goes, so it never has to be held in memory whole.
func writeFileAtomicWith(path string, write func(io.Writer) error) (err error) {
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
	if err = write(tmp); err != nil {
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
	if beforeRename != nil {
		beforeRename()
	}
	return os.Rename(tmp.Name(), path)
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
	for j, e := range ix.Graph.RecordedEdges() {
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
		if j >= len(ix.Graph.Edges) {
			style = "dotted" // left out of edges
		}
		fmt.Fprintf(stdout, "  %q -> %q [label=%q, style=%s];\n", e.From, e.To, e.Relation+"\n"+strings.Join(types, ","), style)
	}
	fmt.Fprintln(stdout, "}")
	return 0
}
