// Package filelock serializes writers of one file across processes with a
// lock file next to it.
//
// The lock is "<file>.lock", created with O_CREATE|O_EXCL, which is atomic on
// local file systems on Linux, macOS and Windows: of two processes, exactly
// one creates it. It holds the holder's pid, host name and start time, for
// the message another process prints. A lock whose holder died stays until
// someone deletes it: whether a pid is still running cannot be checked the
// same way on every system, and breaking a live process's lock would bring
// back the lost update the lock prevents.
package filelock

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"
)

// Holder is what a lock file records about the process holding it.
type Holder struct {
	PID   int    `json:"pid"`
	Host  string `json:"host"`
	Since string `json:"since"` // RFC 3339, UTC
}

// HeldError is returned by Acquire when another process still holds the lock
// after the timeout.
type HeldError struct {
	File    string // the file the lock protects
	Lock    string // the lock file
	Holder  Holder // zero when the lock file could not be read
	Timeout time.Duration
}

func (e *HeldError) Error() string {
	who := "another process (lock file unreadable)"
	if e.Holder.PID != 0 {
		who = fmt.Sprintf("pid %d on host %q since %s", e.Holder.PID, e.Holder.Host, e.Holder.Since)
	}
	return fmt.Sprintf("%s is locked by %s; gave up after %s. Lock file: %s. "+
		"If no origin-trace process is writing this file any more (check that pid on that host), "+
		"delete the lock file and run again", e.File, who, e.Timeout, e.Lock)
}

// Lock is a held lock.
type Lock struct {
	mu   sync.Mutex
	path string
}

// Path returns the lock file's path ("" once released).
func (l *Lock) Path() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.path
}

// Acquire takes the lock on file, retrying until timeout. On timeout it
// returns a *HeldError.
func Acquire(file string, timeout time.Duration) (*Lock, error) {
	lockPath := file + ".lock"
	host, _ := os.Hostname()
	me := Holder{PID: os.Getpid(), Host: host, Since: time.Now().UTC().Format(time.RFC3339)}
	body, err := json.Marshal(me)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	wait := 20 * time.Millisecond
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			_, werr := f.Write(append(body, '\n'))
			cerr := f.Close()
			if werr != nil || cerr != nil {
				os.Remove(lockPath)
				return nil, fmt.Errorf("write lock file %s: %w", lockPath, errors.Join(werr, cerr))
			}
			return &Lock{path: lockPath}, nil
		}
		if !errors.Is(err, fs.ErrExist) && !isBusy(err) {
			return nil, fmt.Errorf("create lock file: %w", err)
		}
		if !time.Now().Before(deadline) {
			if _, serr := os.Stat(lockPath); errors.Is(serr, fs.ErrNotExist) {
				// Not held: the create failed for another reason (for
				// example access denied on Windows).
				return nil, fmt.Errorf("create lock file: %w", err)
			}
			return nil, &HeldError{File: file, Lock: lockPath, Holder: readHolder(lockPath), Timeout: timeout}
		}
		time.Sleep(min(wait, time.Until(deadline)))
		wait = min(2*wait, 500*time.Millisecond)
	}
}

// Release removes the lock file. It is safe to call more than once, and from
// several goroutines (for example a signal handler).
func (l *Lock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return nil
	}
	p := l.path
	l.path = ""
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func readHolder(path string) Holder {
	var h Holder
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &h)
	}
	return h
}
