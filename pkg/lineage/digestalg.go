package lineage

import (
	"fmt"
	"slices"
	"strings"
)

// DigestAlgorithmUnmatched returns, in graph order, the artifacts known by
// a content digest in another algorithm than the graph's main one, when the
// graph holds content digests in more than one algorithm. The main
// algorithm is the one most artifacts use; a tie goes to the first in
// AcceptedDigestAlgorithms. Git object IDs (gitCommit, gitTree, gitBlob,
// gitTag) are left out: they name a commit or a tree of a source
// repository, which a build lists as a dependency next to its files, and
// never the content a file digest names.
//
// An artifact keeps one digest, the first accepted one its record gives.
// A record that names the same content by another algorithm only (sha512
// where the graph has sha256) gets another artifact, and lineage stops
// between the two. Nothing in the graph tells whether two digests in two
// algorithms are the same content, so this only lists the candidates.
func DigestAlgorithmUnmatched(g *Graph) []string {
	if g == nil {
		return nil
	}
	count := map[string]int{}
	for _, a := range g.Artifacts {
		if alg, ok := contentAlgorithm(a.Digest()); ok {
			count[alg]++
		}
	}
	if len(count) < 2 {
		return nil
	}
	main := MainDigestAlgorithm(count)
	var out []string
	for _, a := range g.Artifacts {
		if alg, ok := contentAlgorithm(a.Digest()); ok && alg != main {
			out = append(out, a.ID)
		}
	}
	return out
}

// MainDigestAlgorithm returns the algorithm with the highest count; a tie
// goes to the first in AcceptedDigestAlgorithms, then to the first in
// sorted order (a graph may hold an algorithm no longer accepted).
func MainDigestAlgorithm(count map[string]int) string {
	algs := make([]string, 0, len(count))
	for alg := range count {
		algs = append(algs, alg)
	}
	rank := func(alg string) int {
		if i := slices.Index(AcceptedDigestAlgorithms, alg); i >= 0 {
			return i
		}
		return len(AcceptedDigestAlgorithms)
	}
	slices.SortFunc(algs, func(x, y string) int {
		if count[x] != count[y] {
			return count[y] - count[x]
		}
		if rank(x) != rank(y) {
			return rank(x) - rank(y)
		}
		return strings.Compare(x, y)
	})
	return algs[0]
}

// DigestAlgorithmIssues returns a warning for each artifact that
// DigestAlgorithmUnmatched lists after an import and did not list before.
func DigestAlgorithmIssues(before, after *Graph) []Issue {
	old := map[string]bool{}
	for _, id := range DigestAlgorithmUnmatched(before) {
		old[id] = true
	}
	count := map[string]int{}
	for _, a := range after.Artifacts {
		if alg, ok := contentAlgorithm(a.Digest()); ok {
			count[alg]++
		}
	}
	var out []Issue
	for _, id := range DigestAlgorithmUnmatched(after) {
		if old[id] {
			continue
		}
		main := MainDigestAlgorithm(count)
		out = append(out, Issue{Severity: "warning", Where: "graph", Code: CodeDigestAlgorithmUnmatched,
			Message: fmt.Sprintf("%s is known by a digest in another algorithm than the %d artifacts known by %s; content named by one algorithm in one record and by another in the next is not joined, so if it is one content, lineage stops here",
				id, count[main], main)})
	}
	return out
}

// contentAlgorithm returns the algorithm of digest, unless it is empty or
// a git object ID.
func contentAlgorithm(digest string) (string, bool) {
	alg, _, ok := strings.Cut(digest, ":")
	if !ok || strings.HasPrefix(alg, "git") {
		return "", false
	}
	return alg, true
}
