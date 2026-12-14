// Command doctest runs the marked command blocks of the user docs as a
// newcomer would, and checks what they print against what the docs say.
//
// A block is marked by an HTML comment on the line before its fence:
//
//	<!-- doc-test: linux macos -->
//	```sh
//
// linux and macos blocks are sh, run with bash; windows blocks are
// powershell, run with pwsh or Windows PowerShell 5.1. Other comments may
// sit between the marker and the fence. The blocks of a page run in order,
// in one shell, in a new directory per page, so variables set in one block
// are used by the next, as a reader typing them would.
//
//	doctest script -os linux -shell bash -work DIR > script
//	doctest check  -os linux -shell bash -work DIR -transcript FILE [-latest TAG]
//
// script prints the script to run. check reads its output (the transcript)
// and the files it left, and lists every deviation from the docs; it exits
// 1 if there is any. The workflow .github/workflows/docs-test.yml runs both.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Docs are the pages whose marked blocks run, in this order: the pilot's
// example uses the binary that getting-started installs.
var Docs = []string{"docs/getting-started.md", "docs/pilot.md"}

// Block is one marked command block.
type Block struct {
	Doc  string   // the page, as in Docs
	Line int      // line of the opening fence, from 1
	OSes []string // linux, macos, windows
	Lang string   // sh or powershell
	Body string   // the commands, ending in a newline
}

var (
	markerRE  = regexp.MustCompile(`^<!--\s*doc-test:\s*([a-z ]+?)\s*-->$`)
	commentRE = regexp.MustCompile(`^<!--.*-->$`)
	langOf    = map[string]string{"linux": "sh", "macos": "sh", "windows": "powershell"}
	shellsOf  = map[string][]string{"linux": {"bash"}, "macos": {"bash"}, "windows": {"pwsh", "powershell"}}
)

// Parse returns the marked blocks of one page.
func Parse(doc, text string) ([]Block, error) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []Block
	for i := 0; i < len(lines); i++ {
		m := markerRE.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if m == nil {
			if strings.Contains(lines[i], "doc-test") && strings.HasPrefix(strings.TrimSpace(lines[i]), "<!--") {
				return nil, fmt.Errorf("%s:%d: malformed doc-test marker", doc, i+1)
			}
			continue
		}
		b := Block{Doc: doc, OSes: strings.Fields(m[1])}
		for _, o := range b.OSes {
			lang, ok := langOf[o]
			if !ok {
				return nil, fmt.Errorf("%s:%d: unknown system %q (want linux, macos or windows)", doc, i+1, o)
			}
			if b.Lang != "" && b.Lang != lang {
				return nil, fmt.Errorf("%s:%d: a block is either for linux and macos (sh) or for windows (powershell)", doc, i+1)
			}
			b.Lang = lang
		}
		j := i + 1
		for j < len(lines) && commentRE.MatchString(strings.TrimSpace(lines[j])) && !markerRE.MatchString(strings.TrimSpace(lines[j])) {
			j++
		}
		if j >= len(lines) || strings.TrimSpace(lines[j]) != "```"+b.Lang {
			return nil, fmt.Errorf("%s:%d: the marker is not followed by a ```%s block", doc, i+1, b.Lang)
		}
		b.Line = j + 1
		var body strings.Builder
		k := j + 1
		for ; k < len(lines) && strings.TrimSpace(lines[k]) != "```"; k++ {
			body.WriteString(lines[k] + "\n")
		}
		if k >= len(lines) {
			return nil, fmt.Errorf("%s:%d: the block is not closed", doc, b.Line)
		}
		b.Body = body.String()
		out = append(out, b)
		i = k
	}
	return out, nil
}

// For returns the blocks that run on system.
func For(blocks []Block, system string) []Block {
	var out []Block
	for _, b := range blocks {
		for _, o := range b.OSes {
			if o == system {
				out = append(out, b)
				break
			}
		}
	}
	return out
}

// Section is the directory a page's blocks run in, under the work directory.
func Section(doc string) string {
	return strings.TrimSuffix(filepath.Base(doc), ".md")
}

// Script returns the script that runs the blocks of system in shell, each page
// in work/<Section>. It adds only lines that print markers: where each page
// and block starts, and each command that fails, without changing what the
// commands do.
func Script(blocks []Block, system, shell, work string) (string, error) {
	if !contains(shellsOf[system], shell) {
		return "", fmt.Errorf("shell %q does not run %s blocks", shell, system)
	}
	var b strings.Builder
	doc := ""
	if shell == "bash" {
		// bash restores $? after a trap, so "echo $?" still sees the command's
		// status.
		b.WriteString("trap 'echo \"doc-test: exit $? from: $BASH_COMMAND\"' ERR\n")
		for _, bl := range For(blocks, system) {
			if bl.Doc != doc {
				doc = bl.Doc
				dir := shQuote(filepath.ToSlash(filepath.Join(work, Section(doc))))
				fmt.Fprintf(&b, "echo 'doc-test: page %s'\nmkdir -p %s && cd %s\n", doc, dir, dir)
			}
			fmt.Fprintf(&b, "echo 'doc-test: block %s:%d'\n%s", bl.Doc, bl.Line, bl.Body)
		}
		b.WriteString("echo 'doc-test: end'\n")
		return b.String(), nil
	}
	// Windows PowerShell 5.1 reads a script without a byte order mark in the
	// ANSI code page.
	b.WriteString("\xEF\xBB\xBF")
	for _, bl := range For(blocks, system) {
		if bl.Doc != doc {
			doc = bl.Doc
			dir := psQuote(filepath.Join(work, Section(doc)))
			fmt.Fprintf(&b, "'doc-test: page %s'\nNew-Item -ItemType Directory -Force %s | Out-Null\nSet-Location %s\n", doc, dir, dir)
		}
		fmt.Fprintf(&b, "'doc-test: block %s:%d'\n", bl.Doc, bl.Line)
		for _, line := range strings.Split(strings.TrimSuffix(bl.Body, "\n"), "\n") {
			b.WriteString(line + "\n")
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") && !continues(t) {
				// $? is false after a native command that exits non-zero; this
				// leaves $LASTEXITCODE as it is.
				fmt.Fprintf(&b, "if (-not $?) { %s }\n", psQuote("doc-test: failed: "+t))
			}
		}
	}
	b.WriteString("'doc-test: end'\n")
	return b.String(), nil
}

// continues reports whether a PowerShell line goes on to the next one.
func continues(line string) bool {
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	for _, s := range []string{"`", "|", "{", "(", ","} {
		if strings.HasSuffix(line, s) {
			return true
		}
	}
	return false
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var tagRE = regexp.MustCompile(`(?m)^\$?TAG\s*=\s*"?(v[0-9][^"\s]*)"?`)

// Tag returns the release the blocks download, which every block that sets
// TAG must agree on.
func Tag(blocks []Block) (string, error) {
	tag := ""
	for _, b := range blocks {
		for _, m := range tagRE.FindAllStringSubmatch(b.Body, -1) {
			if tag != "" && m[1] != tag {
				return "", fmt.Errorf("%s:%d sets TAG=%s, another block %s", b.Doc, b.Line, m[1], tag)
			}
			tag = m[1]
		}
	}
	if tag == "" {
		return "", errors.New("no block sets TAG")
	}
	return tag, nil
}

// Expectation is a line the transcript must hold, as the docs say.
type Expectation struct {
	What string
	RE   *regexp.Regexp
}

// Expectations are what the docs promise the commands print.
func Expectations(tag string) []Expectation {
	e := func(what, re string) Expectation { return Expectation{what, regexp.MustCompile(re)} }
	return []Expectation{
		e("getting-started step 1: the checksum matches", `^origin-trace_v\S+: OK$`),
		e("getting-started step 2: SBOM in SPDX-2.3", `^SPDX-2\.3$`),
		e("getting-started step 2: SBOM names the module", `^github\.com/Vdtry-06/origin-trace v\S+$`),
		e("getting-started step 2: SBOM names stdlib", `^stdlib go\S+$`),
		e("getting-started step 3: origin-trace version prints "+tag, `^`+regexp.QuoteMeta(tag)+`$`),
		e("getting-started step 4: verify ok=10 skipped=2", `^verified 12 evidence: ok=10 skipped=2$`),
		e("getting-started step 4: audit exits 3", `^3$`),
		e("pilot: the OpenLineage import", `^ok: 4 events, 2 runs -> graph\.json \(4 artifacts, 2 edges\)$`),
		e("pilot: the in-toto import", `^ok: 1 statements -> graph\.json \(7 artifacts, 4 edges\)$`),
	}
}

// failureRE matches the lines Script prints for a failed command.
var failureRE = regexp.MustCompile(`^doc-test: (?:exit (\d+) from|failed): (.*)$`)

// Check returns every deviation from the docs in a transcript of Script's
// output on system, and in the files it left in work and home. latest, when
// set, is the newest release, which the docs must download.
func Check(blocks []Block, system, transcript, work, home, latest string) []string {
	var dev []string
	add := func(format string, a ...any) { dev = append(dev, fmt.Sprintf(format, a...)) }

	tag, err := Tag(blocks)
	if err != nil {
		add("%v", err)
	} else if latest != "" && tag != latest {
		add("the docs download %s, but the latest release is %s", tag, latest)
	}

	var lines []string
	sc := bufio.NewScanner(strings.NewReader(transcript))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		lines = append(lines, strings.TrimRight(sc.Text(), "\r"))
	}
	has := func(s string) bool { return contains(lines, s) }
	for _, b := range For(blocks, system) {
		if marker := fmt.Sprintf("doc-test: block %s:%d", b.Doc, b.Line); !has(marker) {
			add("%s:%d did not run", b.Doc, b.Line)
		}
	}
	if !has("doc-test: end") {
		add("the script stopped before its end")
	}
	for _, l := range lines {
		m := failureRE.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if strings.HasPrefix(m[2], "origin-trace audit ") && (m[1] == "" || m[1] == "3") {
			continue // the docs say audit exits 3
		}
		if m[1] != "" {
			add("exit %s from: %s", m[1], m[2])
		} else {
			add("failed: %s", m[2])
		}
	}
	for _, e := range Expectations(tag) {
		found := false
		for _, l := range lines {
			if e.RE.MatchString(strings.TrimSpace(l)) {
				found = true
				break
			}
		}
		if !found {
			add("%s: no line matches %s", e.What, e.RE)
		}
	}

	if b, err := os.ReadFile(filepath.Join(home, "audit.html")); err != nil {
		add("getting-started step 4: %v", err)
	} else if !bytes.Contains(b, []byte("3 affected")) {
		add("getting-started step 4: audit.html does not say 3 affected")
	}
	clone := filepath.Join(work, Section(Docs[0]), "origin-trace")
	if out, err := exec.Command("git", "-C", clone, "status", "--porcelain").Output(); err != nil {
		add("getting-started step 4: git status of the clone: %v", err)
	} else if len(bytes.TrimSpace(out)) != 0 {
		add("getting-started step 4: the clone has changed files:\n%s", out)
	}
	pilot := filepath.Join(work, Section(Docs[1]), "pilot-try")
	if b, err := os.ReadFile(filepath.Join(pilot, "audit.md")); err != nil {
		add("pilot: %v", err)
	} else {
		if !bytes.Contains(b, []byte("0 affected, 1 needs review")) {
			add("pilot: audit.md does not say 0 affected, 1 needs review")
		}
		if !bytes.Contains(b, []byte("2 import reports given: no record was left out.")) {
			add("pilot: audit.md does not say that the 2 import reports left out no record")
		}
		if !bytes.Contains(b, []byte("The import reports lead from no graph to this one")) {
			add("pilot: audit.md does not say that the import reports lead from no graph to this one")
		}
	}
	var st struct {
		Import *struct {
			RecordsRead int            `json:"records_read"`
			Warnings    map[string]int `json:"warnings"`
		} `json:"import"`
	}
	if b, err := os.ReadFile(filepath.Join(pilot, "stats.json")); err != nil {
		add("pilot: %v", err)
	} else if err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF")), &st); err != nil {
		add("pilot: stats.json: %v", err)
	} else if st.Import == nil || st.Import.RecordsRead != 5 || st.Import.Warnings["intoto_dependency_recorded_as_table"] != 1 ||
		st.Import.Warnings["table_with_and_without_version"] != 1 {
		add("pilot: stats.json does not sum the two reports to 5 records read and 2 warnings")
	}
	return dev
}

func load() ([]Block, error) {
	var all []Block
	for _, d := range Docs {
		b, err := os.ReadFile(d)
		if err != nil {
			return nil, err
		}
		blocks, err := Parse(d, string(b))
		if err != nil {
			return nil, err
		}
		all = append(all, blocks...)
	}
	return all, nil
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "script" && args[0] != "check") {
		fmt.Fprintln(stderr, "usage: doctest script|check -os linux|macos|windows -shell bash|pwsh|powershell -work DIR [-transcript FILE] [-latest TAG]")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	osName := fs.String("os", "", "linux, macos or windows")
	shell := fs.String("shell", "", "bash, pwsh or powershell")
	work := fs.String("work", "", "directory the pages run in")
	transcript := fs.String("transcript", "", "check: the script's output")
	latest := fs.String("latest", "", "check: the latest release tag")
	if err := fs.Parse(args[1:]); err != nil || *osName == "" || *shell == "" || *work == "" {
		return 2
	}
	blocks, err := load()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if args[0] == "script" {
		s, err := Script(blocks, *osName, *shell, *work)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		fmt.Fprint(stdout, s)
		return 0
	}
	t, err := os.ReadFile(*transcript)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	dev := Check(blocks, *osName, string(t), *work, home, *latest)
	title := fmt.Sprintf("Docs on %s (%s)", *osName, *shell)
	report := title + ": as the docs say\n"
	if len(dev) > 0 {
		report = fmt.Sprintf("%s: %d deviation(s) from the docs\n", title, len(dev))
		for _, d := range dev {
			report += "- " + d + "\n"
		}
	}
	fmt.Fprint(stdout, report)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprint(f, "### "+report)
			f.Close()
		}
	}
	if len(dev) > 0 {
		return 1
	}
	return 0
}
