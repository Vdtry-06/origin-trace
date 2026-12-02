// Package jsonstream writes a large indented JSON document without holding
// all of it in memory, byte for byte as json.Encoder with SetIndent("", "  ")
// would write it.
//
// The caller marshals a skeleton of the document in which each large value
// is replaced by a placeholder string from Token; Write copies the skeleton
// and, at each placeholder, lets the caller write the real value, indented
// for the place it takes. Only the skeleton and one value at a time are in
// memory.
package jsonstream

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
)

// Splicer makes placeholders and replaces them. Its placeholders carry a
// random nonce, so text of the document cannot pass for one.
type Splicer struct {
	prefix []byte // `"jsonstream-<nonce>-`
}

// New returns a Splicer with a fresh nonce.
func New() (*Splicer, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &Splicer{prefix: []byte(`"jsonstream-` + hex.EncodeToString(b[:]) + "-")}, nil
}

// Token returns the placeholder for value i: a string to marshal in its
// place (its MarshalJSON returns json.Marshal(Token(i))).
func (s *Splicer) Token(i int) string {
	return string(s.prefix[1:]) + strconv.Itoa(i)
}

// Write writes skeleton to w, with each placeholder replaced by what fill
// writes for its index. fill gets the indentation of the line the value
// starts on and writes the value as json.MarshalIndent(v, indent, "  ")
// would. want is the number of placeholders the skeleton must hold; any
// other count is an error, as is a placeholder not at the start of a line's
// value.
func (s *Splicer) Write(w io.Writer, skeleton []byte, want int, fill func(w io.Writer, i int, indent string) error) error {
	found := 0
	for {
		k := bytes.Index(skeleton, s.prefix)
		if k < 0 {
			break
		}
		end := bytes.IndexByte(skeleton[k+len(s.prefix):], '"')
		if end < 0 {
			return fmt.Errorf("jsonstream: unterminated placeholder")
		}
		i, err := strconv.Atoi(string(skeleton[k+len(s.prefix) : k+len(s.prefix)+end]))
		if err != nil {
			return fmt.Errorf("jsonstream: bad placeholder: %w", err)
		}
		line := bytes.LastIndexByte(skeleton[:k], '\n') + 1
		indent := skeleton[line:k]
		if len(bytes.Trim(indent, " ")) != 0 {
			return fmt.Errorf("jsonstream: placeholder %d does not start its line", i)
		}
		if _, err := w.Write(skeleton[:k]); err != nil {
			return err
		}
		if err := fill(w, i, string(indent)); err != nil {
			return err
		}
		skeleton = skeleton[k+len(s.prefix)+end+1:]
		found++
	}
	if found != want {
		return fmt.Errorf("jsonstream: %d placeholders, want %d", found, want)
	}
	_, err := w.Write(skeleton)
	return err
}
