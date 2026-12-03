//go:build unix

package filedigest

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSumRefusesFIFO: a FIFO is refused before it is opened, so Sum does not
// block waiting for a writer.
func TestSumRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Sum(p, Options{}); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Sum blocked on a FIFO")
	}
}
