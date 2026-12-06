// Package textenctest writes test inputs in the encodings Windows tools
// produce, for the tests of the packages that read JSON files.
package textenctest

import "unicode/utf16"

// BOM returns b after a UTF-8 byte order mark, as Notepad or PowerShell's
// Out-File -Encoding utf8 write it.
func BOM(b []byte) []byte {
	return append([]byte{0xEF, 0xBB, 0xBF}, b...)
}

// UTF16LE returns b, read as UTF-8, encoded as UTF-16 little-endian with a
// byte order mark, as Windows PowerShell 5.1's ">" writes it.
func UTF16LE(b []byte) []byte {
	out := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(string(b))) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// UTF16BE returns b encoded as UTF-16 big-endian with a byte order mark.
func UTF16BE(b []byte) []byte {
	out := []byte{0xFE, 0xFF}
	for _, u := range utf16.Encode([]rune(string(b))) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}
