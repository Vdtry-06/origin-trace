// Package tracebug holds tests that reproduce trace-correctness bugs found
// by an independent review at v0.19.1. Each test imports records the way
// the CLI does (openlineage.ToGraph, intoto.ToGraphWith), then reads the
// result through lineage.Build, impact.Analyze, coverage.Compute and
// audit.Build.
//
// A test named TestKnownBug... fails while its bug is there. It runs only
// with ORIGIN_TRACE_KNOWN_BUGS=1 (internal/knownbug), so the default run
// stays green until the fix, which removes the gate. Tests without that
// prefix pin current behavior that is known and accepted, such as the
// input x output over-report of a run with several inputs and outputs.
package tracebug
