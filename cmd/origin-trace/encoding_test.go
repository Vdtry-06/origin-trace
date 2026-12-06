package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/textenctest"
)

// encodingFixtures are copied into each test directory: the warehouse-join
// example, and the influence example under inf/.
var encodingFixtures = map[string]string{
	"events.jsonl":              "../../examples/warehouse-join/events.jsonl",
	"train.intoto.jsonl":        "../../examples/warehouse-join/train.intoto.jsonl",
	"trust.json":                "../../examples/warehouse-join/trust.json",
	"graph.json":                "../../examples/warehouse-join/graph.json",
	"inf/graph.json":            "../../examples/influence/graph.json",
	"inf/influence-report.json": "../../examples/influence/influence-report.json",
}

// encodingCase is one command, with the input file whose encoding varies.
type encodingCase struct {
	name  string
	file  string   // the file re-encoded, relative to the test directory
	label string   // how the error names it
	args  []string // run in the test directory
	out   string   // a file the command writes, compared byte for byte
}

// utf16Exit is the exit code with UTF-16 input, where it is not 1: verify
// reports a source record it cannot read as record_not_found (exit 4), as
// for any unreadable source record.
var utf16Exit = map[string]int{"source record of verify": 4}

var encodingCases = []encodingCase{
	{"openlineage events", "events.jsonl", "events.jsonl",
		[]string{"import", "openlineage", "events.jsonl", "-into", "new.json", "-report", "r.json"}, "new.json"},
	{"in-toto attestation", "train.intoto.jsonl", "train.intoto.jsonl",
		[]string{"import", "intoto", "train.intoto.jsonl", "-into", "new.json", "-trust", "trust.json", "-subject-kind", "model"}, "new.json"},
	{"trust root of import", "trust.json", "trust.json",
		[]string{"import", "intoto", "train.intoto.jsonl", "-into", "new.json", "-trust", "trust.json", "-subject-kind", "model"}, "new.json"},
	{"graph imported into", "graph.json", "graph.json",
		[]string{"import", "openlineage", "events.jsonl", "-into", "graph.json", "-o", "new.json"}, "new.json"},
	{"influence report", "inf/influence-report.json", filepath.Join("inf", "influence-report.json"),
		[]string{"import", "influence", filepath.Join("inf", "influence-report.json"), "-into", filepath.Join("inf", "graph.json"), "-o", "new.json"}, "new.json"},
	{"graph of validate", "graph.json", "graph.json", []string{"validate", "graph.json"}, ""},
	{"graph of coverage", "graph.json", "graph.json", []string{"coverage", "-g", "graph.json", "-o", "json"}, ""},
	{"graph of stats", "graph.json", "graph.json", []string{"stats", "-g", "graph.json"}, ""},
	{"trust root of impact", "trust.json", "trust.json",
		[]string{"impact", "-g", "graph.json", "-e", "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders", "-trust", "trust.json", "-o", "json"}, ""},
	{"source record of verify", "train.intoto.jsonl", "train.intoto.jsonl",
		[]string{"verify", "-g", "graph.json", "-trust", "trust.json", "-o", "v.json"}, "v.json"},
	{"import report of stats", "r.json", "import report 1",
		[]string{"stats", "-g", "graph.json", "-import-report", "r.json"}, ""},
}

// encodingDir makes a test directory with the fixtures and an import
// report r.json, re-encodes file with enc, and changes into it.
func encodingDir(t *testing.T, file string, enc func([]byte) []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "inf"), 0o755); err != nil {
		t.Fatal(err)
	}
	for to, from := range encodingFixtures {
		b, err := os.ReadFile(filepath.Join(startDir, from))
		if err != nil {
			t.Fatal(err)
		}
		writeLeak(t, filepath.Join(dir, to), b)
	}
	t.Chdir(dir)
	var o, e bytes.Buffer
	if code := run([]string{"import", "openlineage", "events.jsonl", "-into", "scratch.json", "-report", "r.json"}, &o, &e); code != 0 {
		t.Fatalf("making r.json: %d %s", code, e.String())
	}
	if enc != nil {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		writeLeak(t, file, enc(b))
	}
	return dir
}

type encodingResult struct {
	code           int
	stdout, stderr string
	out            []byte
}

func runEncoding(t *testing.T, c encodingCase, enc func([]byte) []byte) encodingResult {
	t.Helper()
	encodingDir(t, c.file, enc)
	var o, e bytes.Buffer
	r := encodingResult{code: run(c.args, &o, &e), stdout: o.String(), stderr: e.String()}
	if c.out != "" {
		r.out, _ = os.ReadFile(c.out)
	}
	return r
}

// TestUTF8BOMInputs: every JSON or JSON Lines input with a UTF-8 byte order
// mark gives the same exit code, output and written files as without it.
func TestUTF8BOMInputs(t *testing.T) {
	for _, c := range encodingCases {
		t.Run(c.name, func(t *testing.T) {
			plain := runEncoding(t, c, nil)
			if plain.code != 0 && plain.code != 3 || plain.stderr != "" && !strings.HasPrefix(plain.stderr, "warning:") {
				t.Fatalf("plain: exit %d\n%s", plain.code, plain.stderr)
			}
			bom := runEncoding(t, c, textenctest.BOM)
			if bom.code != plain.code || bom.stdout != plain.stdout || bom.stderr != plain.stderr {
				t.Errorf("with a BOM: exit %d, want %d\nstdout %q\nwant   %q\nstderr %q\nwant   %q",
					bom.code, plain.code, bom.stdout, plain.stdout, bom.stderr, plain.stderr)
			}
			if c.out != "" && (len(plain.out) == 0 || !bytes.Equal(bom.out, plain.out)) {
				t.Errorf("with a BOM, %s differs:\n%s\nwant\n%s", c.out, bom.out, plain.out)
			}
		})
	}
}

// TestUTF16Inputs: UTF-16 input, either byte order, is refused with exit 1
// and a message naming the file, and nothing is written.
func TestUTF16Inputs(t *testing.T) {
	for _, c := range encodingCases {
		for order, enc := range map[string]func([]byte) []byte{"le": textenctest.UTF16LE, "be": textenctest.UTF16BE} {
			t.Run(c.name+"/"+order, func(t *testing.T) {
				r := runEncoding(t, c, enc)
				want, code := c.label+" is UTF-16; save it as UTF-8", 1
				if n, ok := utf16Exit[c.name]; ok {
					code = n
				}
				if r.code != code || !strings.Contains(r.stdout+r.stderr, want) {
					t.Errorf("exit %d, want %d and %q\nstdout %s\nstderr %s", r.code, code, want, r.stdout, r.stderr)
				}
				if c.out != "" && c.args[0] == "import" && r.out != nil {
					t.Errorf("%s written", c.out)
				}
			})
		}
	}
}

// TestAuditBOM: audit reads a graph and a trust root with a UTF-8 byte order
// mark, reports the same result, and records the sha256 of each file as it
// is, mark included.
func TestAuditBOM(t *testing.T) {
	audit := func(enc func([]byte) []byte) (int, map[string]any, []byte) {
		dir := encodingDir(t, "graph.json", enc)
		if enc != nil {
			b, _ := os.ReadFile("trust.json")
			writeLeak(t, "trust.json", enc(b))
		}
		var o, e bytes.Buffer
		code := run([]string{"audit", "-g", "graph.json", "-e", "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders",
			"-trust", "trust.json", "-reverify", "-o", "json", "-out", "a.json"}, &o, &e)
		b, err := os.ReadFile(filepath.Join(dir, "a.json"))
		if err != nil {
			t.Fatalf("exit %d: %s", code, e.String())
		}
		var rep map[string]any
		if err := json.Unmarshal(b, &rep); err != nil {
			t.Fatal(err)
		}
		g, _ := os.ReadFile("graph.json")
		return code, rep, g
	}
	pcode, plain, _ := audit(nil)
	bcode, bom, graph := audit(textenctest.BOM)
	if pcode != 3 || bcode != 3 {
		t.Fatalf("exit %d and %d, want 3", pcode, bcode)
	}
	sum := sha256.Sum256(graph)
	if b, _ := json.Marshal(bom); !strings.Contains(string(b), hex.EncodeToString(sum[:])) {
		t.Error("the report does not record the sha256 of the graph file as it is")
	}
	for _, k := range []string{"conclusion", "findings", "coverage", "verify"} {
		p, _ := json.Marshal(plain[k])
		b, _ := json.Marshal(bom[k])
		if !bytes.Equal(p, b) {
			t.Errorf("%s differs with a BOM:\n%s\nwant\n%s", k, b, p)
		}
	}
	for order, enc := range map[string]func([]byte) []byte{"le": textenctest.UTF16LE, "be": textenctest.UTF16BE} {
		encodingDir(t, "graph.json", enc)
		var o, e bytes.Buffer
		code := run([]string{"audit", "-g", "graph.json", "-e", "dataset_right_revoked:x", "-o", "json", "-out", "a.json"}, &o, &e)
		if code != 1 || !strings.Contains(e.String(), "graph.json is UTF-16; save it as UTF-8") {
			t.Errorf("%s: exit %d %s", order, code, e.String())
		}
	}
}
