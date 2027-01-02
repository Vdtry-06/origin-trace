package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// modules.sh fails when go list fails on any platform, the last one
// included (#190): CI would otherwise pass with the list of the others.
func TestModulesScriptFailure(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	fake := "#!/bin/sh\n[ \"$GOOS/$GOARCH\" = \"$FAIL_ON\" ] && exit 1\necho \"example.com/$GOOS v1.0.0\"\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(failOn string) (string, error) {
		cmd := exec.Command(sh, "modules.sh")
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAIL_ON="+failOn)
		out, err := cmd.Output()
		return string(out), err
	}
	out, err := run("")
	if err != nil {
		t.Fatal(err)
	}
	if want := "example.com/darwin v1.0.0\nexample.com/linux v1.0.0\nexample.com/windows v1.0.0\n"; out != want {
		t.Errorf("list %q, want %q", out, want)
	}
	for _, p := range []string{"linux/amd64", "darwin/arm64", "windows/arm64"} {
		if out, err := run(p); err == nil || strings.TrimSpace(out) != "" {
			t.Errorf("go list fails on %s: error %v, output %q; want a failure and no list", p, err, out)
		}
	}
}
