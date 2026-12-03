package filedigest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestSum(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []string{"", "a", strings.Repeat("0123456789", 300000)} {
		p := write(t, dir, "f", c)
		d, err := Sum(p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if d.SHA256 != sum(c) || d.Size != int64(len(c)) {
			t.Errorf("len %d: got %+v", len(c), d)
		}
	}
}

func TestSumEmptyFile(t *testing.T) {
	p := write(t, t.TempDir(), "empty", "")
	d, err := Sum(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if d.SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" || d.Size != 0 {
		t.Errorf("got %+v", d)
	}
}

func TestSumRefusesDirectory(t *testing.T) {
	_, err := Sum(t.TempDir(), Options{})
	if err == nil || !strings.Contains(err.Error(), "is a directory") || !strings.Contains(err.Error(), "tar") {
		t.Fatalf("err = %v", err)
	}
}

func TestSumMissing(t *testing.T) {
	if _, err := Sum(filepath.Join(t.TempDir(), "nope"), Options{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
}

func TestSumSymlink(t *testing.T) {
	dir := t.TempDir()
	target := write(t, dir, "target", "content")
	link := filepath.Join(dir, "link")
	symlink(t, target, link)
	_, err := Sum(link, Options{})
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "-follow-symlinks") {
		t.Fatalf("err = %v", err)
	}
	d, err := Sum(link, Options{FollowSymlinks: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.SHA256 != sum("content") {
		t.Errorf("got %+v", d)
	}
	// A link to a directory is still a directory once followed.
	dl := filepath.Join(dir, "dirlink")
	symlink(t, dir, dl)
	if _, err := Sum(dl, Options{FollowSymlinks: true}); err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Fatalf("err = %v", err)
	}
}

// TestSumChangedWhileHashing appends to and rewrites the file between the
// read and the second check, through the test hook.
func TestSumChangedWhileHashing(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, p string){
		"appended": func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("more"); err != nil {
				t.Fatal(err)
			}
		},
		"same size, new mtime": func(t *testing.T, p string) {
			if err := os.WriteFile(p, []byte("CONTENT"), 0o644); err != nil {
				t.Fatal(err)
			}
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(p, later, later); err != nil {
				t.Fatal(err)
			}
		},
		"truncated": func(t *testing.T, p string) {
			if err := os.Truncate(p, 2); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := write(t, t.TempDir(), "f", "content")
			afterRead = func(*os.File) { change(t, p) }
			defer func() { afterRead = nil }()
			if _, err := Sum(p, Options{}); !errors.Is(err, ErrChanged) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// TestSumUnchangedWithHook: the hook alone does not make the check fail.
func TestSumUnchangedWithHook(t *testing.T) {
	p := write(t, t.TempDir(), "f", "content")
	called := false
	afterRead = func(*os.File) { called = true }
	defer func() { afterRead = nil }()
	if _, err := Sum(p, Options{}); err != nil || !called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
}

// TestSumReplacedBeforeOpen: a path swapped for another file between the
// check and the open is refused, even with the same content.
func TestSumReplacedBeforeOpen(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "f", "content")
	other := write(t, dir, "other", "content")
	beforeOpen = func() {
		if err := os.Rename(other, p); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { beforeOpen = nil }()
	_, err := Sum(p, Options{})
	if !errors.Is(err, ErrChanged) || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("err = %v", err)
	}
}
