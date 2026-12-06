package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/textenctest"
)

// TestUTF8BOMInputs: the trusted root, the trust root, the graph and the
// bundle, each with a UTF-8 byte order mark (as PowerShell's Out-File
// -Encoding utf8 writes them), verify as they do without it, and -write
// writes the same graph.
func TestUTF8BOMInputs(t *testing.T) {
	verifyWrite := func(bom string) (int, string, []byte) {
		dir := setup(t, identity(nil), nil)
		if bom != "" {
			p := filepath.Join(dir, bom)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			write(t, p, textenctest.BOM(b))
		}
		code, out, _ := verifyIn(t, dir, "-write")
		g, err := os.ReadFile(filepath.Join(dir, "graph.json"))
		if err != nil {
			t.Fatal(err)
		}
		return code, strings.ReplaceAll(out, dir, "DIR"), g
	}
	pcode, pout, pgraph := verifyWrite("")
	if pcode != 0 {
		t.Fatalf("plain: exit %d\n%s", pcode, pout)
	}
	for _, f := range []string{"trusted_root.json", "trust.json", "graph.json", releaseBundle} {
		code, out, g := verifyWrite(f)
		if code != pcode || out != pout || !bytes.Equal(g, pgraph) {
			t.Errorf("%s with a BOM: exit %d, want %d\n%s\nwant\n%s", f, code, pcode, out, pout)
		}
	}
}

// TestUTF16Inputs: UTF-16 input files are refused with exit 1 and a
// message naming the file. The bundle is a source record: like any record
// that cannot be read, it is reported as record_not_found with the same
// message, and since this graph claims only unverified, that is no
// discrepancy (exit 0).
func TestUTF16Inputs(t *testing.T) {
	for order, enc := range map[string]func([]byte) []byte{"le": textenctest.UTF16LE, "be": textenctest.UTF16BE} {
		for f, want := range map[string]int{"trusted_root.json": 1, "trust.json": 1, "graph.json": 1, releaseBundle: 0} {
			dir := setup(t, identity(nil), nil)
			p := filepath.Join(dir, f)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			write(t, p, enc(b))
			args := []string{"verify", "-g", filepath.Join(dir, "graph.json"), "-trust", filepath.Join(dir, "trust.json"),
				"-trusted-root", filepath.Join(dir, "trusted_root.json")}
			var o, e bytes.Buffer
			code := run(args, &o, &e)
			name := p
			if f == releaseBundle {
				name = f // the source as the graph records it
			}
			if msg := name + " is UTF-16; save it as UTF-8"; code != want || !strings.Contains(o.String()+e.String(), msg) {
				t.Errorf("%s %s: exit %d, want %d and %q\n%s%s", f, order, code, want, msg, o.String(), e.String())
			}
		}
	}
}

// TestTrustedRootLinesBOM: in the JSON Lines of gh attestation
// trusted-root, a mark can only be at the start of the file, before the
// first line, and every line is still read.
func TestTrustedRootLinesBOM(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "roots.jsonl")
	write(t, p, textenctest.BOM(append(append(append([]byte{}, b...), '\n'), b...)))
	if trs, err := loadTrustedRoots(p); err != nil || len(trs) != 2 {
		t.Fatalf("%d roots, %v", len(trs), err)
	}
}
