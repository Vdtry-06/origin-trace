package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const page = "# Page\n\n" +
	"<!-- doc-test: linux macos -->\n```sh\nTAG=v1.2.3\necho one\n```\n\n" +
	"<!-- doc-test: windows -->\n<!-- other comment -->\n```powershell\n$TAG = \"v1.2.3\"\nGet-Thing |\n  Out-Null\norigin-trace version # prints it\n```\n\n" +
	"```sh\necho unmarked\n```\n"

func TestParse(t *testing.T) {
	blocks, err := Parse("p.md", page)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 {
		t.Fatalf("%d blocks", len(blocks))
	}
	if b := blocks[0]; b.Line != 4 || b.Lang != "sh" || strings.Join(b.OSes, ",") != "linux,macos" || b.Body != "TAG=v1.2.3\necho one\n" {
		t.Errorf("%+v", b)
	}
	if b := blocks[1]; b.Line != 11 || b.Lang != "powershell" || len(For(blocks, "windows")) != 1 || len(For(blocks, "macos")) != 1 {
		t.Errorf("%+v", b)
	}
	if tag, err := Tag(blocks); err != nil || tag != "v1.2.3" {
		t.Errorf("tag %q %v", tag, err)
	}
}

func TestParseErrors(t *testing.T) {
	for want, text := range map[string]string{
		"unknown system":           "<!-- doc-test: bsd -->\n```sh\nx\n```\n",
		"either for linux":         "<!-- doc-test: linux windows -->\n```sh\nx\n```\n",
		"not followed by a ```sh":  "<!-- doc-test: linux -->\n\n```sh\nx\n```\n",
		"not followed by a ```pow": "<!-- doc-test: windows -->\n```sh\nx\n```\n",
		"not closed":               "<!-- doc-test: macos -->\n```sh\nx\n",
		"malformed":                "<!-- doc-test linux -->\n```sh\nx\n```\n",
	} {
		if _, err := Parse("p.md", text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
	blocks, _ := Parse("p.md", page)
	blocks[1].Body = "$TAG = \"v9.9.9\"\n"
	if _, err := Tag(blocks); err == nil {
		t.Error("two different tags accepted")
	}
}

func TestScript(t *testing.T) {
	blocks, _ := Parse("docs/p.md", page)
	sh, err := Script(blocks, "linux", "bash", "/w")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"trap '", "echo 'doc-test: page docs/p.md'", "mkdir -p '/w/p' && cd '/w/p'",
		"echo 'doc-test: block docs/p.md:4'\nTAG=v1.2.3\necho one\n", "echo 'doc-test: end'"} {
		if !strings.Contains(sh, want) {
			t.Errorf("bash script lacks %q:\n%s", want, sh)
		}
	}
	if strings.Contains(sh, "Get-Thing") || strings.Contains(sh, "unmarked") {
		t.Errorf("bash script runs other blocks:\n%s", sh)
	}
	ps, err := Script(blocks, "windows", "powershell", `C:\w`)
	if err != nil {
		t.Fatal(err)
	}
	// A check after each complete line, none inside a pipeline that goes on
	// or after a comment line; quotes in the line are doubled.
	for _, want := range []string{"\xEF\xBB\xBF'doc-test: page docs/p.md'",
		"$TAG = \"v1.2.3\"\nif (-not $?) { 'doc-test: failed: $TAG = \"v1.2.3\"' }\n",
		"Get-Thing |\n  Out-Null\nif (-not $?) { 'doc-test: failed: Out-Null' }\n",
		"origin-trace version # prints it\nif (-not $?)", "'doc-test: end'"} {
		if !strings.Contains(ps, want) {
			t.Errorf("PowerShell script lacks %q:\n%s", want, ps)
		}
	}
	if _, err := Script(blocks, "windows", "bash", "/w"); err == nil {
		t.Error("bash accepted for windows blocks")
	}
	if _, err := Script(blocks, "macos", "pwsh", "/w"); err == nil {
		t.Error("pwsh accepted for macos blocks")
	}
}

// TestBashTrapKeepsStatus: the ERR trap reports a failed command, and the
// command after it still sees its status, as "echo $?" in the docs needs.
func TestBashTrapKeepsStatus(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	blocks := []Block{{Doc: "docs/p.md", Line: 1, OSes: []string{"linux"}, Lang: "sh", Body: "sh -c 'exit 3'\necho $?\n"}}
	s, _ := Script(blocks, "linux", "bash", filepath.ToSlash(t.TempDir()))
	out, _ := exec.Command(bash, "-c", s).CombinedOutput()
	if !strings.Contains(string(out), "doc-test: exit 3 from: sh -c 'exit 3'\n3\n") {
		t.Errorf("%s", out)
	}
}

func TestCheckDeviations(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	blocks := []Block{
		{Doc: "docs/getting-started.md", Line: 3, OSes: []string{"linux"}, Lang: "sh", Body: "TAG=v1.2.3\n"},
		{Doc: "docs/pilot.md", Line: 7, OSes: []string{"linux"}, Lang: "sh", Body: "x\n"},
	}
	work, home := t.TempDir(), t.TempDir()
	clone := filepath.Join(work, "getting-started", "origin-trace")
	pilot := filepath.Join(work, "pilot", "pilot-try")
	for _, d := range []string{clone, pilot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command(git, "init", "-q", clone).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, "audit.html"), "<p>3 affected, 0 needs review</p>")
	write(filepath.Join(pilot, "audit.md"), "0 affected, 1 needs review\n- 2 import reports given: no record was left out.\n- The import reports lead from no graph to this one: every write.")
	write(filepath.Join(pilot, "stats.json"), "\xEF\xBB\xBF"+`{"import":{"records_read":5,"warnings":{"intoto_dependency_recorded_as_table":1,"table_with_and_without_version":1}}}`)
	good := strings.Join([]string{
		"doc-test: page docs/getting-started.md", "doc-test: block docs/getting-started.md:3",
		"origin-trace_v1.2.3_linux_amd64: OK", "SPDX-2.3", "github.com/Vdtry-06/origin-trace v1.2.3", "stdlib go1.27.4",
		"v1.2.3", "verified 12 evidence: ok=10 skipped=2",
		"doc-test: exit 3 from: origin-trace audit -g graph.json", "3\r",
		"doc-test: block docs/pilot.md:7",
		"ok: 4 events, 2 runs -> graph.json (4 artifacts, 2 edges)", "ok: 1 statements -> graph.json (7 artifacts, 4 edges)",
		"doc-test: end", ""}, "\n")
	if dev := Check(blocks, "linux", good, work, home, "v1.2.3"); len(dev) != 0 {
		t.Fatalf("deviations: %q", dev)
	}

	bad := strings.Replace(good, "doc-test: block docs/pilot.md:7\n", "doc-test: exit 127 from: jq -r .x f\n", 1)
	bad = strings.Replace(bad, "doc-test: end\n", "", 1)
	bad = strings.Replace(bad, "\nv1.2.3\n", "\nv1.2.2\n", 1)
	write(filepath.Join(clone, "audit.html"), "changed")
	write(filepath.Join(pilot, "stats.json"), `{"import":null}`)
	dev := strings.Join(Check(blocks, "linux", bad, work, home, "v1.3.0"), "\n")
	for _, want := range []string{
		"the docs download v1.2.3, but the latest release is v1.3.0",
		"docs/pilot.md:7 did not run",
		"the script stopped before its end",
		"exit 127 from: jq -r .x f",
		"origin-trace version prints v1.2.3",
		"the clone has changed files",
		"stats.json does not sum",
	} {
		if !strings.Contains(dev, want) {
			t.Errorf("deviations lack %q:\n%s", want, dev)
		}
	}
	// An audit.md without a complete chain of import reports is a deviation.
	write(filepath.Join(pilot, "audit.md"), "0 affected, 1 needs review\n- 2 import reports given: no record was left out.")
	if dev := Check(blocks, "linux", good, work, home, ""); !strings.Contains(strings.Join(dev, "\n"), "lead from no graph to this one") {
		t.Errorf("no complete chain not reported: %q", dev)
	}
	// audit exiting with anything but 3 is a deviation.
	other := strings.Replace(good, "exit 3 from: origin-trace audit", "exit 1 from: origin-trace audit", 1)
	if dev := Check(blocks, "linux", other, work, home, ""); !strings.Contains(strings.Join(dev, "\n"), "exit 1 from: origin-trace audit") {
		t.Errorf("audit exit 1 not reported: %q", dev)
	}
}

// TestDocsMarked: in the parts of the docs the workflow runs, every sh and
// powershell block is marked, except the one macOS command for a file
// downloaded with a browser, and every system has blocks to run.
func TestDocsMarked(t *testing.T) {
	sections := map[string][2]string{
		"docs/getting-started.md": {"## Part A", "## Part B"},
		"docs/pilot.md":           {"### Try it on the example first", "## The feedback form"},
	}
	fence := regexp.MustCompile("(?m)^```(sh|powershell)\n")
	var all []Block
	for _, doc := range Docs {
		b, err := os.ReadFile(filepath.Join("..", "..", doc))
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		blocks, err := Parse(doc, text)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, blocks...)
		from, to := strings.Index(text, sections[doc][0]), strings.Index(text, sections[doc][1])
		if from < 0 || to < from {
			t.Fatalf("%s: sections not found", doc)
		}
		part := text[from:to]
		unmarked := len(fence.FindAllStringIndex(part, -1)) - len(blocks)
		if strings.Contains(part, "xattr -d com.apple.quarantine") {
			unmarked--
		}
		if unmarked != 0 {
			t.Errorf("%s: %d sh or powershell blocks in %q are not marked", doc, unmarked, sections[doc][0])
		}
	}
	for _, system := range []string{"linux", "macos", "windows"} {
		if n := len(For(all, system)); n < 6 {
			t.Errorf("%s: %d blocks", system, n)
		}
	}
	if _, err := Tag(all); err != nil {
		t.Error(err)
	}
}
