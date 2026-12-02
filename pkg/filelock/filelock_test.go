package filelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAcquireRelease(t *testing.T) {
	file := filepath.Join(t.TempDir(), "graph.json")
	l, err := Acquire(file, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if l.Path() != file+".lock" {
		t.Errorf("lock path %q", l.Path())
	}
	if _, err := os.Stat(file + ".lock"); err != nil {
		t.Fatalf("lock file not created: %v", err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Errorf("second release: %v", err)
	}
	if _, err := os.Stat(file + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("lock file left behind: %v", err)
	}
	l2, err := Acquire(file, time.Second)
	if err != nil {
		t.Fatalf("lock not reusable after release: %v", err)
	}
	l2.Release()
}

func TestHeldLockTimesOutWithHolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "graph.json")
	l, err := Acquire(file, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	start := time.Now()
	_, err = Acquire(file, 300*time.Millisecond)
	if d := time.Since(start); d < 300*time.Millisecond || d > 3*time.Second {
		t.Errorf("gave up after %s, want about 300ms", d)
	}
	var held *HeldError
	if !errors.As(err, &held) {
		t.Fatalf("error %v (%T), want *HeldError", err, err)
	}
	host, _ := os.Hostname()
	msg := err.Error()
	for _, want := range []string{file + ".lock", "pid " + strconv.Itoa(os.Getpid()), fmt.Sprintf("host %q", host), "since 20", "delete the lock file"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestUnreadableLockFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "graph.json")
	if err := os.WriteFile(file+".lock", []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Acquire(file, 50*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "lock file unreadable") {
		t.Fatalf("err %v", err)
	}
}

func TestMissingDirectory(t *testing.T) {
	_, err := Acquire(filepath.Join(t.TempDir(), "no", "such", "graph.json"), time.Second)
	var held *HeldError
	if err == nil || errors.As(err, &held) {
		t.Fatalf("err %v, want a plain error", err)
	}
}

// TestMutualExclusion: goroutines that read, increment and write a counter
// under the lock never lose an update.
func TestMutualExclusion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "counter")
	if err := os.WriteFile(file, []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				l, err := Acquire(file, 10*time.Second)
				if err != nil {
					errs <- err
					return
				}
				b, _ := os.ReadFile(file)
				n, _ := strconv.Atoi(string(b))
				time.Sleep(time.Millisecond)
				os.WriteFile(file, []byte(strconv.Itoa(n+1)), 0o644)
				if err := l.Release(); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	b, _ := os.ReadFile(file)
	if string(b) != strconv.Itoa(workers*rounds) {
		t.Errorf("counter %s, want %d", b, workers*rounds)
	}
}
