// Package textenc checks the encoding at the start of a JSON or JSON Lines
// file before it is parsed. Windows tools often write one of two things
// there: Notepad and PowerShell's Out-File -Encoding utf8 put a UTF-8 byte
// order mark (EF BB BF), and Windows PowerShell 5.1's ">" writes UTF-16.
//
// JSON text exchanged between systems must be UTF-8, and parsers may
// ignore a byte order mark (RFC 8259, section 8.1). This package does
// that, and only at the start of the input: in JSON Lines the mark can
// only be at the start of the first line. UTF-16 input, recognised by its
// byte order mark (FF FE or FE FF), is refused rather than converted.
//
// Only what is parsed changes. A digest over a file, such as the one an
// audit report records for its inputs, is still taken over the file's
// bytes as they are.
package textenc

import (
	"bufio"
	"bytes"
	"io"
)

var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
)

// UTF16Error reports input that starts with a UTF-16 byte order mark.
type UTF16Error struct {
	// Name is how the input is named in the message: a file path, or a
	// label such as "import report 2" where the path must not be quoted.
	Name string
}

func (e *UTF16Error) Error() string {
	return e.Name + " is UTF-16; save it as UTF-8"
}

// skip returns how many bytes to drop from the start of input that begins
// with head (at least its first 3 bytes, when the input has them).
func skip(name string, head []byte) (int, error) {
	switch {
	case bytes.HasPrefix(head, utf8BOM):
		return len(utf8BOM), nil
	case bytes.HasPrefix(head, utf16LEBOM), bytes.HasPrefix(head, utf16BEBOM):
		return 0, &UTF16Error{Name: name}
	}
	return 0, nil
}

// Bytes returns b without a leading UTF-8 byte order mark. Input that
// starts with a UTF-16 byte order mark gives a *UTF16Error naming name.
// Any other input is returned unchanged.
func Bytes(name string, b []byte) ([]byte, error) {
	n, err := skip(name, b)
	if err != nil {
		return nil, err
	}
	return b[n:], nil
}

// Reader is Bytes for a stream: it returns a reader of r without a leading
// UTF-8 byte order mark, or a *UTF16Error. It reads ahead at most 3 bytes
// before returning, so large inputs are still streamed.
func Reader(name string, r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	head, err := br.Peek(len(utf8BOM))
	if err != nil && err != io.EOF {
		return nil, err
	}
	n, err := skip(name, head)
	if err != nil {
		return nil, err
	}
	if _, err := br.Discard(n); err != nil {
		return nil, err
	}
	return br, nil
}
