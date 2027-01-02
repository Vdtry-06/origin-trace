package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

var goLine = regexp.MustCompile(`(?m)^go (\S+)\r?$`)

// The release workflow installs the Go version of the root go.mod and builds
// both modules with it, and setup-go sets GOTOOLCHAIN=local, so Go does not
// fetch a newer version by itself. A newer version in the keyless module would
// stop the release, and only after the tag was pushed.
func TestBothModulesNameTheSameGoVersion(t *testing.T) {
	version := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		m := goLine.FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s has no go line", path)
		}
		return string(m[1])
	}
	root := version(filepath.Join("..", "..", "go.mod"))
	keyless := version(filepath.Join("..", "origin-trace-keyless", "go.mod"))
	if root != keyless {
		t.Errorf("go.mod names Go %s, cmd/origin-trace-keyless/go.mod names Go %s; the release builds both with the first", root, keyless)
	}
}
