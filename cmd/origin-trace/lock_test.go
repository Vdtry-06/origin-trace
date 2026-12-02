package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHelperImport is not a test: TestConcurrentImportLock runs the test
// binary again with ORIGIN_TRACE_HELPER_ARGS set, and this function then acts
// as origin-trace, holding the lock a while so that two imports overlap.
func TestHelperImport(t *testing.T) {
	raw := os.Getenv("ORIGIN_TRACE_HELPER_ARGS")
	if raw == "" {
		t.Skip("helper process only")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		os.Exit(99)
	}
	afterLock = func() { time.Sleep(400 * time.Millisecond) }
	// ORIGIN_TRACE_HELPER_PAUSE stops the import at one point, holding the
	// lock, until the parent kills it: it writes ORIGIN_TRACE_HELPER_READY
	// and waits.
	pause := func() {
		if err := os.WriteFile(os.Getenv("ORIGIN_TRACE_HELPER_READY"), []byte("ready"), 0o644); err != nil {
			os.Exit(98)
		}
		select {}
	}
	switch os.Getenv("ORIGIN_TRACE_HELPER_PAUSE") {
	case "before-rename":
		beforeRename = pause
	case "after-save":
		afterSave = pause
	}
	os.Exit(run(args, os.Stdout, os.Stderr))
}

// TestImportKilledHoldingLock kills an import while it holds the lock (the
// process gets no chance to clean up, as with kill -9 or a power cut): just
// before its new graph replaces the old one, and just after. The graph is
// always the old one or the complete new one, never partial; the lock
// stays, and the next import fails with exit 1 and a message naming the
// lock file, the dead holder's pid, host and start time, and how to remove
// the lock safely. Removing it lets the import run.
func TestImportKilledHoldingLock(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	trust := "../../examples/slsa-build/trust.json"
	first := []string{"import", "intoto", slsa, "-trust", trust, "-subject-kind", "dataset"}
	second := []string{"import", "intoto", slsaTrn, "-trust", trust, "-subject-kind", "model"}

	// The old and the new graph, from imports that are not killed.
	ref := filepath.Join(t.TempDir(), "graph.json")
	runOK(t, 0, append(first, "-into", ref)...)
	oldGraph, _ := os.ReadFile(ref)
	runOK(t, 0, append(second, "-into", ref)...)
	newGraph, _ := os.ReadFile(ref)
	if bytes.Equal(oldGraph, newGraph) {
		t.Fatal("the second import changes nothing; the test would not tell old from new")
	}

	host, _ := os.Hostname()
	defer func(d time.Duration) { lockTimeout = d }(lockTimeout)
	lockTimeout = 300 * time.Millisecond

	for _, c := range []struct{ pause, want string }{{"before-rename", "old"}, {"after-save", "new"}} {
		t.Run(c.pause, func(t *testing.T) {
			dir := t.TempDir()
			g := filepath.Join(dir, "graph.json")
			if err := os.WriteFile(g, oldGraph, 0o644); err != nil {
				t.Fatal(err)
			}
			ready := filepath.Join(dir, "ready")
			args, _ := json.Marshal(append(second, "-into", g))
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperImport$")
			cmd.Env = append(os.Environ(), "ORIGIN_TRACE_HELPER_ARGS="+string(args),
				"ORIGIN_TRACE_HELPER_PAUSE="+c.pause, "ORIGIN_TRACE_HELPER_READY="+ready)
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					cmd.Process.Kill()
					t.Fatalf("helper never reached %s:\n%s", c.pause, out.String())
				}
			}
			pid := cmd.Process.Pid
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			cmd.Wait()

			got, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string][]byte{"old": oldGraph, "new": newGraph}[c.want]
			if !bytes.Equal(got, want) {
				t.Errorf("graph after the kill is not the %s graph:\n%s", c.want, got)
			}
			if _, err := os.Stat(g + ".lock"); err != nil {
				t.Fatalf("the lock of the killed import is gone: %v", err)
			}

			var stderr bytes.Buffer
			code := run(append(second, "-into", g), &bytes.Buffer{}, &stderr)
			msg := stderr.String()
			if code != 1 {
				t.Errorf("import with a stale lock: exit %d, want 1\n%s", code, msg)
			}
			for _, s := range []string{g + ".lock", "pid " + strconv.Itoa(pid), strconv.Quote(host), "since ", "delete the lock file"} {
				if !strings.Contains(msg, s) {
					t.Errorf("message lacks %q:\n%s", s, msg)
				}
			}
			if after, _ := os.ReadFile(g); !bytes.Equal(after, got) {
				t.Error("the refused import changed the graph")
			}

			if err := os.Remove(g + ".lock"); err != nil {
				t.Fatal(err)
			}
			runOK(t, 0, append(second, "-into", g)...)
			if after, _ := os.ReadFile(g); !bytes.Equal(after, newGraph) {
				t.Errorf("after removing the lock, the import gives:\n%s", after)
			}
		})
	}
}

// TestConcurrentImportLock: two processes importing into the same graph at
// the same time both get their records in. Without the lock, both would read
// the empty graph and the second rename would drop the first import.
func TestConcurrentImportLock(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	trust := "../../examples/slsa-build/trust.json"
	imports := [][]string{
		{"import", "intoto", slsa, "-trust", trust, "-subject-kind", "dataset"},
		{"import", "intoto", slsaTrn, "-trust", trust, "-subject-kind", "model"},
	}

	// Sequential imports give the expected content.
	seqDir := t.TempDir()
	seq := filepath.Join(seqDir, "graph.json")
	for _, a := range imports {
		runOK(t, 0, append(a, "-into", seq)...)
	}
	want, _ := os.ReadFile(seq)

	dir := t.TempDir()
	g := filepath.Join(dir, "graph.json")
	var wg sync.WaitGroup
	outs := make([]bytes.Buffer, len(imports))
	errs := make([]error, len(imports))
	for i, a := range imports {
		args, _ := json.Marshal(append(a, "-into", g))
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperImport$")
		cmd.Env = append(os.Environ(), "ORIGIN_TRACE_HELPER_ARGS="+string(args))
		cmd.Stdout, cmd.Stderr = &outs[i], &outs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = cmd.Run()
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("import %d: %v\n%s", i, err, outs[i].String())
		}
	}
	got, _ := os.ReadFile(g)
	if canonical(t, got) != canonical(t, want) {
		t.Errorf("concurrent imports lost an update:\n%s\n--- want ---\n%s", got, want)
	}
	if _, err := os.Stat(g + ".lock"); !os.IsNotExist(err) {
		t.Errorf("lock file left behind: %v", err)
	}
}

// TestImportWaitsForHeldLock: a lock held by another process makes import
// give up after the timeout with a message naming the lock file, the holder
// and how to remove a stale lock; nothing is written and the lock is left.
func TestImportWaitsForHeldLock(t *testing.T) {
	defer func(d time.Duration) { lockTimeout = d }(lockTimeout)
	lockTimeout = 200 * time.Millisecond
	dir := t.TempDir()
	g := filepath.Join(dir, "graph.json")
	holder := `{"pid":4242,"host":"build-7","since":"2026-12-02T10:00:00Z"}` + "\n"
	write(t, g+".lock", []byte(holder))

	var out, errb bytes.Buffer
	if code := run([]string{"import", "intoto", slsa, "-into", g}, &out, &errb); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	msg := errb.String()
	for _, want := range []string{g + ".lock", "pid 4242", `host "build-7"`, "since 2026-12-02T10:00:00Z", "gave up after 200ms", "delete the lock file"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if _, err := os.Stat(g); !os.IsNotExist(err) {
		t.Error("graph written although the lock was held")
	}
	if b, _ := os.ReadFile(g + ".lock"); string(b) != holder {
		t.Error("another process's lock was changed or removed")
	}
}

// TestImportReleasesLock: the lock is removed after a successful import and
// after a failed one, and -o locks the output file, not -into.
func TestImportReleasesLock(t *testing.T) {
	dir := t.TempDir()
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "intoto", slsa, "-into", g)
	runOK(t, 1, "import", "intoto", "../../pkg/ingest/intoto/testdata/bad-base64.json", "-into", g)
	if _, err := os.Stat(g + ".lock"); !os.IsNotExist(err) {
		t.Errorf("lock left behind: %v", err)
	}

	// -into is only read when -o is given: a lock on it does not block.
	defer func(d time.Duration) { lockTimeout = d }(lockTimeout)
	lockTimeout = 100 * time.Millisecond
	write(t, g+".lock", []byte(`{"pid":`+strconv.Itoa(os.Getpid())+`}`))
	runOK(t, 0, "import", "intoto", slsaTrn, "-into", g, "-o", filepath.Join(dir, "out.json"))
}
