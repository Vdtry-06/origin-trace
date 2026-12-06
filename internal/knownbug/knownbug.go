// Package knownbug gates tests that reproduce a known, unfixed bug. Such a
// test is named TestKnownBug... and fails while the bug is there. It runs
// only when ORIGIN_TRACE_KNOWN_BUGS is set, so that the default test run
// stays green until the fix lands; the fix removes the gate.
//
//	ORIGIN_TRACE_KNOWN_BUGS=1 go test -run KnownBug ./...
package knownbug

import (
	"os"
	"testing"
)

// Env is the variable that turns the known-bug tests on.
const Env = "ORIGIN_TRACE_KNOWN_BUGS"

// Check skips t unless Env is set. bug names the bug, as in the test's
// documentation.
func Check(t testing.TB, bug string) {
	t.Helper()
	if os.Getenv(Env) == "" {
		t.Skipf("known bug %s, not fixed yet: set %s=1 to run", bug, Env)
	}
}
