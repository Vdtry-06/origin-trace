// Package filedigest computes the sha256 of a regular file so that the digest
// is of the bytes actually read: the file is opened once, hashed as a stream
// from that descriptor, and the result comes from that one read, never from
// reading the file again.
//
// It refuses what would make the digest ambiguous: symbolic links (unless
// FollowSymlinks), directories and special files (devices, FIFOs, sockets).
// It checks that the file it opened is the one it looked at, and compares
// the size and modification time of the open file before and after hashing.
// That comparison is best effort: a change that keeps the size and falls
// within the file system's mtime resolution is not detected.
package filedigest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// ErrChanged reports a file whose size or modification time changed while it
// was hashed, or whose size differs from the number of bytes read.
var ErrChanged = errors.New("file changed while hashing")

// Options control what Sum accepts.
type Options struct {
	// FollowSymlinks hashes the target of a symbolic link instead of
	// refusing the link.
	FollowSymlinks bool
}

// Digest is the result of one read.
type Digest struct {
	SHA256 string // lowercase hex
	Size   int64  // bytes read
}

// Test hooks: beforeOpen runs between the check of path and its open;
// afterRead runs after the last byte is read, before the second check.
var (
	beforeOpen func()
	afterRead  func(f *os.File)
)

// Sum hashes the regular file at path. Errors name path as given.
func Sum(path string, opt Options) (Digest, error) {
	want, err := os.Lstat(path)
	if err != nil {
		return Digest{}, err
	}
	if want.Mode()&fs.ModeSymlink != 0 {
		if !opt.FollowSymlinks {
			return Digest{}, fmt.Errorf("%s is a symbolic link: refused (hash its target with -follow-symlinks, or name the target)", path)
		}
		if want, err = os.Stat(path); err != nil {
			return Digest{}, err
		}
	}
	if err := regular(path, want); err != nil {
		return Digest{}, err
	}
	// On Windows a FileInfo from Lstat or Stat reads the file's ID only when
	// os.SameFile first needs it, by opening the path again. Read it now, so
	// that the comparison below is with the file checked here.
	os.SameFile(want, want)
	if beforeOpen != nil {
		beforeOpen()
	}
	f, err := os.Open(path)
	if err != nil {
		return Digest{}, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return Digest{}, err
	}
	if !os.SameFile(want, before) {
		return Digest{}, fmt.Errorf("%s: %w (it was replaced between checking and opening it)", path, ErrChanged)
	}
	if err := regular(path, before); err != nil {
		return Digest{}, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return Digest{}, fmt.Errorf("%s: %w", path, err)
	}
	if afterRead != nil {
		afterRead(f)
	}
	after, err := f.Stat()
	if err != nil {
		return Digest{}, err
	}
	if n != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return Digest{}, fmt.Errorf("%s: %w", path, ErrChanged)
	}
	return Digest{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}

func regular(path string, fi fs.FileInfo) error {
	switch {
	case fi.IsDir():
		return fmt.Errorf("%s is a directory: hash one file (to record a directory, pack it first, for example with tar)", path)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file (%s): refused", path, fi.Mode().Type())
	}
	return nil
}
