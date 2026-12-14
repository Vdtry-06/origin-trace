package importreport

// The chain of reports: whether the reports given lead to the graph that is
// read, by the digests they record (Graph).
//
// Each write to a graph by import, migrate or origin-trace-keyless verify
// -write, with -report, records the digest of the file before and after.
// The reports of every write to a graph, in order, form a chain: the first
// starts from NoGraph, each next starts where the one before ended, and
// the last ends at the graph as it is. Chain walks that chain back from the
// graph's digest, and forward from NoGraph, and sorts each report given into
// on the chain or stray.

// The chain statuses.
const (
	// ChainUnknown: no report was given, or one has no digests (schema
	// v1): whether the reports are of this graph is not known.
	ChainUnknown = "unknown"
	// ChainComplete: the reports lead from NoGraph to the graph.
	ChainComplete = "complete"
	// ChainStale: no report ends at the graph: it was written after the
	// last report given (by a write without -report, or by hand), or the
	// reports are of another graph.
	ChainStale = "stale"
	// ChainBroken: reports end at the graph, but do not lead back to
	// NoGraph: an earlier write has no report.
	ChainBroken = "broken"
)

// ChainResult sorts the reports given against a graph.
type ChainResult struct {
	Status string
	// OnChain[i] is whether report i is on the chain. With ChainUnknown
	// every report counts as on it: nothing tells them apart.
	OnChain []bool
	// Gaps counts the breaks between the reports on the chain, and between
	// them and NoGraph or the graph: 0 when complete, else 1. Reports
	// between two breaks cannot be placed, and are stray.
	Gaps int
}

// Stray counts the reports not on the chain.
func (c ChainResult) Stray() int {
	n := 0
	for _, on := range c.OnChain {
		if !on {
			n++
		}
	}
	return n
}

// Chain sorts reports against the graph whose bytes have the digest graph
// (as Digest gives it).
//
// Back from graph: a report that ended there, then one that ended where
// that one started, and so on (the main part). Forward from NoGraph, with
// the reports left: one that started there, then one that started where
// that one ended (the root part). When the main part reaches NoGraph, the
// chain is complete; otherwise a write between the two parts has no report.
// A report that changed nothing (before = after) is on the chain where its
// state is. A failed report (no after) is on the chain when it started from
// a state on it. Where several reports fit, the one given last is taken
// walking back, and the one given first walking forward: the order of the
// imports. Every report is used at most once, so a graph that went back to
// an earlier state does not loop, and a report given twice is stray the
// second time.
func Chain(reports []*Report, graph string) ChainResult {
	res := ChainResult{OnChain: make([]bool, len(reports))}
	if len(reports) == 0 {
		res.Status = ChainUnknown
		return res
	}
	for _, r := range reports {
		if r.Graph == nil {
			res.Status = ChainUnknown
			for i := range res.OnChain {
				res.OnChain[i] = true
			}
			return res
		}
	}
	used := res.OnChain
	isWrite := func(r *Report) bool { return r.Graph.After != "" && r.Graph.Before != "" }
	states := map[string]bool{graph: true}

	// noops takes the unused reports that changed nothing at state s.
	noops := func(s string) {
		for i, r := range reports {
			if !used[i] && isWrite(r) && r.Graph.Before == s && r.Graph.After == s {
				used[i] = true
			}
		}
	}

	// The main part, back from graph.
	cur, main := graph, 0
	for cur != NoGraph {
		noops(cur)
		next := -1
		for i := len(reports) - 1; i >= 0; i-- {
			if r := reports[i]; !used[i] && isWrite(r) && r.Graph.After == cur {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		used[next] = true
		main++
		cur = reports[next].Graph.Before
		states[cur] = true
	}

	switch {
	case cur == NoGraph:
		res.Status = ChainComplete
	default:
		res.Status = ChainBroken
		if main == 0 {
			res.Status = ChainStale
		}
		res.Gaps = 1
		// The root part, forward from NoGraph.
		cur = NoGraph
		for {
			next := -1
			for i, r := range reports {
				if !used[i] && isWrite(r) && r.Graph.Before == cur && r.Graph.After != cur {
					next = i
					break
				}
			}
			if next < 0 {
				break
			}
			used[next] = true
			states[cur] = true
			cur = reports[next].Graph.After
			states[cur] = true
			noops(cur)
		}
	}

	// Failed reports that started from a state on the chain.
	for i, r := range reports {
		if !used[i] && r.Graph.After == "" && r.Graph.Before != "" && states[r.Graph.Before] {
			used[i] = true
		}
	}
	return res
}
