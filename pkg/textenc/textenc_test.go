package textenc

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Vdtry-06/origin-trace/internal/textenctest"
)

const doc = `{"version":"origin-trace/v0","artifacts":[{"id":"é"}]}` + "\n"

func TestBytes(t *testing.T) {
	for name, in := range map[string][]byte{
		"plain": []byte(doc), "bom": textenctest.BOM([]byte(doc)),
	} {
		got, err := Bytes("f.json", in)
		if err != nil || string(got) != doc {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// Plain input is returned as it is, not copied.
	in := []byte(doc)
	if got, _ := Bytes("f.json", in); &got[0] != &in[0] {
		t.Error("plain input was copied")
	}
	// Short and empty inputs are unchanged.
	for _, in := range []string{"", "{", "{}", "\xEF", "\xEF\xBB"} {
		if got, err := Bytes("f.json", []byte(in)); err != nil || string(got) != in {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	// Only one mark, and only at the start, is dropped.
	two := textenctest.BOM(textenctest.BOM([]byte(doc)))
	if got, _ := Bytes("f.json", two); !bytes.Equal(got, textenctest.BOM([]byte(doc))) {
		t.Errorf("two marks: %q", got)
	}
	mid := append([]byte(doc), textenctest.BOM([]byte(doc))...)
	if got, _ := Bytes("f.json", mid); !bytes.Equal(got, mid) {
		t.Error("a mark after the start was dropped")
	}
}

func TestUTF16(t *testing.T) {
	for name, in := range map[string][]byte{
		"le": textenctest.UTF16LE([]byte(doc)), "be": textenctest.UTF16BE([]byte(doc)),
		"le-mark-only": {0xFF, 0xFE}, "be-mark-only": {0xFE, 0xFF},
	} {
		_, err := Bytes(`C:\data\events.jsonl`, in)
		var u *UTF16Error
		if !errors.As(err, &u) || err.Error() != `C:\data\events.jsonl is UTF-16; save it as UTF-8` {
			t.Errorf("%s: %v", name, err)
		}
		_, err = Reader("import report 2", bytes.NewReader(in))
		if !errors.As(err, &u) || err.Error() != "import report 2 is UTF-16; save it as UTF-8" {
			t.Errorf("%s reader: %v", name, err)
		}
	}
}

func TestReader(t *testing.T) {
	for name, in := range map[string][]byte{
		"plain": []byte(doc), "bom": textenctest.BOM([]byte(doc)),
	} {
		// One byte per read, to check the look-ahead copes with short reads.
		r, err := Reader("f.json", iotest.OneByteReader(bytes.NewReader(in)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || string(got) != doc {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, in := range []string{"", "{", "\xEF\xBB"} {
		r, err := Reader("f.json", strings.NewReader(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got, _ := io.ReadAll(r); string(got) != in {
			t.Errorf("%q: %q", in, got)
		}
	}
	// A read error is returned, not taken for the end of the input.
	if _, err := Reader("f.json", iotest.ErrReader(errors.New("boom"))); err == nil || err.Error() != "boom" {
		t.Errorf("read error: %v", err)
	}
	// A large stream is passed through whole.
	big := strings.Repeat(doc, 100000)
	r, _ := Reader("f.json", strings.NewReader("\xEF\xBB\xBF"+big))
	if got, _ := io.ReadAll(r); len(got) != len(big) {
		t.Errorf("large stream: %d bytes, want %d", len(got), len(big))
	}
}
