package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Vdtry-06/origin-trace/pkg/audit"
	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
	"github.com/Vdtry-06/origin-trace/pkg/textenc"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// readHashed reads path and returns its bytes with the sha256 of exactly
// the file's bytes, so the report's hash is of what was analysed. The bytes
// returned are without a UTF-8 byte order mark (textenc); the hash is over
// the file as it is.
func readHashed(path string) ([]byte, audit.File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, audit.File{}, err
	}
	sum := sha256.Sum256(b)
	if b, err = textenc.Bytes(path, b); err != nil {
		return nil, audit.File{}, err
	}
	return b, audit.File{Path: path, SHA256: hex.EncodeToString(sum[:])}, nil
}

// reportTime is SOURCE_DATE_EPOCH (reproducible-builds.org) when set, else now.
func reportTime() (string, error) {
	if v, ok := os.LookupEnv("SOURCE_DATE_EPOCH"); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			return "", fmt.Errorf("SOURCE_DATE_EPOCH %q is not a non-negative integer", v)
		}
		return time.Unix(n, 0).UTC().Format(time.RFC3339), nil
	}
	return time.Now().UTC().Format(time.RFC3339), nil
}

func cmdAudit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graph := fs.String("g", "", "lineage graph (JSON)")
	event := fs.String("e", "", "event as <type>:<target>")
	trustPath := fs.String("trust", "", "trust root (trust.json): runs verify, and downgrades evidence from revoked keys")
	reverifyFlag := fs.Bool("reverify", false, "analyse with the re-verified statuses (needs -trust)")
	base := fs.String("base", "", "with -trust: directory source files may be read from (default: the graph's directory)")
	mode := fs.String("mode", string(impact.ModeEvidence), "evidence | ancestry (baseline)")
	policy := fs.String("policy", "", "analyse only this policy")
	gapsK := fs.Int("gaps-k", 3, "size of the suggested combination of gaps to fill (greedy, or all gaps when they fit); 0 for none")
	gapsExact := fs.Int("gaps-exact", -1, "how many gaps whose fill must be analysed on a copy of the graph to rank at most; 0: none (default: by the graph's size)")
	var reportPaths multiFlag
	fs.Var(&reportPaths, "import-report", "an import report written by import -report, to list records left out at import; repeat for several")
	outFlags := addOutputFlags(fs, "audit", []string{"md", "html", "json"}, true)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	typ, target, found := strings.Cut(*event, ":")
	if *graph == "" || !found || target == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	format, outPath, ok := outFlags.resolve(fs, stderr)
	if !ok {
		return 2
	}
	if *gapsK < 0 {
		fmt.Fprintln(stderr, "audit: -gaps-k must be 0 or more")
		return 2
	}
	exactSet := false
	fs.Visit(func(f *flag.Flag) { exactSet = exactSet || f.Name == "gaps-exact" })
	if exactSet && *gapsExact < 0 {
		fmt.Fprintln(stderr, "audit: -gaps-exact must be 0 or more")
		return 2
	}
	if !exactSet {
		*gapsExact = -1 // the default for the graph's size
	}
	if *trustPath == "" && (*reverifyFlag || *base != "") {
		fmt.Fprintln(stderr, "audit: -reverify and -base need -trust")
		return 2
	}

	now, err := reportTime()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	gb, gfile, err := readHashed(*graph)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	recorded, err := lineage.Parse(gb)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	ix, issues := lineage.Build(recorded)
	if lineage.HasErrors(issues) {
		for _, i := range issues {
			fmt.Fprintln(stderr, i)
		}
		return 1
	}

	reports, ok := readImportReports(reportPaths, stderr)
	if !ok {
		return 1
	}

	var root *trust.Root
	var tfile *audit.File
	var vr *reverify.Report
	if *trustPath != "" {
		tb, f, err := readHashed(*trustPath)
		if err == nil {
			if root, err = trust.Parse(tb); err != nil {
				err = fmt.Errorf("%s: %w", *trustPath, err) // as trust.Load says it
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		for _, w := range append(root.KeyWarnings(), root.ScopeWarnings()...) {
			fmt.Fprintln(stderr, "warning: trust root:", w)
		}
		tfile = &f
		vr, err = reverify.Verify(ix.Graph, reverify.Options{GraphDir: filepath.Dir(*graph), Base: *base, Trust: root})
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		if *reverifyFlag {
			keylessNote(vr, stderr)
			g, err := reverify.Apply(ix.Graph, vr)
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return 1
			}
			if ix, issues = lineage.Build(g); lineage.HasErrors(issues) {
				for _, i := range issues {
					fmt.Fprintln(stderr, i)
				}
				return 1
			}
		}
	}

	ev := lineage.Event{Type: lineage.EventType(typ), Target: target}
	opts := impact.Options{Mode: impact.Mode(*mode), PolicyID: *policy, Trust: root, Reverified: *reverifyFlag}
	imp, err := impact.Analyze(ix, ev, opts)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep := audit.Build(audit.Input{
		ToolVersion: version, GeneratedAt: now, Graph: gfile, Trust: tfile,
		Settings: audit.Settings{Mode: imp.Mode, Policy: *policy, Reverify: *reverifyFlag, Base: *base},
		Event:    ev, Recorded: recorded, Impact: imp,
		Coverage: coverage.Compute(ix, coverage.Options{Trust: root, Reverified: *reverifyFlag}),
		Verify:   vr, ImportReports: reports,
		Gaps: impact.RankGapsN(ix, imp, opts, *gapsK, *gapsExact),
	})

	// The report is written as it is rendered, never held whole in memory:
	// with long paths it can be much larger than the graph (#35).
	write := func(w io.Writer) error {
		bw := bufio.NewWriter(w)
		var err error
		switch format {
		case "md":
			err = rep.Markdown(bw)
		case "html":
			err = rep.HTML(bw)
		default:
			err = rep.JSON(bw)
		}
		if err != nil {
			return err
		}
		return bw.Flush()
	}
	err = emit(outPath, stdout, write)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return rep.ExitCode()
}
