package impact

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// tableGraph: a table T with versions T@v1 and T@v2; a model M trained on
// T without a version (as an in-toto dependency without
// originTrace_datasetVersion is joined); R derived from T@v1 explicitly;
// X derived from M.
func tableGraph() *lineage.Graph {
	exec := []lineage.Evidence{{Type: lineage.Execution, Verification: lineage.SignatureValid, Signer: "k"}}
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "T", Kind: lineage.KindDataset},
			{ID: "T@v1", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "v1", Basis: "name", Source: "graph_v0"}}},
			{ID: "T@v2", Kind: lineage.KindDataset, Series: []lineage.Membership{{Series: "T", Version: "v2", Basis: "name", Source: "graph_v0"}}},
			{ID: "M", Kind: lineage.KindModel, Digests: lineage.DigestSet("sha256:" + strings.Repeat("1", 64))},
			{ID: "R", Kind: lineage.KindDataset},
			{ID: "X", Kind: lineage.KindModel},
		},
		Edges: []lineage.Edge{
			{From: "T", To: "M", Relation: "built_from", Evidence: exec},
			{From: "T@v1", To: "R", Relation: "job", Evidence: exec},
			{From: "M", To: "X", Relation: "serves", Evidence: exec},
		},
	}
}

func tableStatuses(t *testing.T, g *lineage.Graph, target string) (*Report, map[string]Finding) {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("invalid graph: %v", issues)
	}
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Finding{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f
	}
	return rep, out
}

func TestEventOnVersionReachesTableDescendants(t *testing.T) {
	// On the table: the event covers T and both versions; M is affected
	// (its evidence is not by_name, see byname_test.go for the cap).
	_, fs := tableStatuses(t, tableGraph(), "T")
	if fs["M"].Status != Affected || fs["X"].Status != Affected || fs["R"].Status != Affected {
		t.Errorf("event on T: %+v", fs)
	}

	// On one version: R through the explicit edge, M and X need review.
	rep, fs := tableStatuses(t, tableGraph(), "T@v1")
	if fs["R"].Status != Affected {
		t.Errorf("R: %v", fs["R"].Status)
	}
	for _, id := range []string{"M", "X"} {
		if fs[id].Status != NeedsReview {
			t.Errorf("%s: %v, want needs_review", id, fs[id].Status)
		}
	}
	if _, ok := fs["T"]; ok {
		t.Error("the table itself is a finding")
	}
	want := "T has no version: which version was used is not known (the event is on T@v1)"
	if r := fs["M"].Reason(); r != want {
		t.Errorf("M's reason %q, want %q", r, want)
	}
	if r := fs["X"].Reason(); r != want {
		t.Errorf("X's reason %q, want %q (the first hop that needs review)", r, want)
	}
	if p, n := fs["X"].Parent(); p != "M" || n != 1 {
		t.Errorf("X continues %q after %d hops, want M after 1", p, n)
	}
	note := false
	for _, n := range rep.Notes {
		note = note || strings.HasPrefix(n, "T is in the graph without a version;")
	}
	if !note {
		t.Errorf("no note about the table: %q", rep.Notes)
	}

	// Without the table-level artifact nothing changes: T@v2 reaches nothing.
	g := tableGraph()
	g.Artifacts = g.Artifacts[1:]
	g.Edges = g.Edges[1:]
	if _, fs := tableStatuses(t, g, "T@v2"); len(fs) != 0 {
		t.Errorf("event on T@v2 without a table artifact: %+v", fs)
	}
}

// TestTableScopeNeverClears: evidence that would clear M on the path from
// T@v1 does not clear it while M also derives from the table.
func TestTableScopeNeverClears(t *testing.T) {
	g := tableGraph()
	zero := 0.0
	g.Edges = append(g.Edges, lineage.Edge{From: "T@v1", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{
		{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k", Method: "ablation", Score: &zero}}})
	g.Policies = []lineage.Policy{{ID: "p", Source: "T", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}
	_, fs := tableStatuses(t, g, "T@v1")
	if fs["M"].Status != NeedsReview {
		t.Fatalf("M: %v, want needs_review", fs["M"].Status)
	}
	// Without the table edge, the measurement clears M.
	g.Edges = g.Edges[1:]
	if _, fs := tableStatuses(t, g, "T@v1"); fs["M"].Status != Cleared {
		t.Errorf("without the table edge M is %v, want cleared", fs["M"].Status)
	}
}

// TestPropertyTableScope: on random graphs where the source N00 is version
// v1 of a table whose table-level artifact is another node, compared with
// the same graph without the series:
//   - every descendant of the table (not a source) needs review at least;
//   - statuses only rise, and only on the table's descendants, and only to
//     needs_review;
//   - every finding that continues another's path shares exactly that
//     finding's hops (what audit prints once).
func TestPropertyTableScope(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		n := len(c.g.Artifacts)
		k := 1 + r.IntN(n-1)
		table := c.g.Artifacts[k].ID
		// The source gets no digest: with one next to the version it is of,
		// it has two keys, and then no measurement clears an edge out of it
		// (severalKeys), which is not what this property is about.
		c.g.Artifacts[0].Digests = nil
		for j := range c.g.Edges {
			e := &c.g.Edges[j]
			if e.From != "N00" {
				continue
			}
			for i := range e.Evidence {
				ev := &e.Evidence[i]
				if ev.FromDigest = ""; ev.Type == lineage.Integrity && ev.ToDigest == "" {
					ev.Type = lineage.Execution
				}
			}
		}
		plain := clone(t, c.g)
		c.g.Artifacts[0].Series = []lineage.Membership{{Series: table, Version: "v1", Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		c.g.Policies[0].Source = table // a table's policy applies to its versions
		plain.Policies[0].Source = "N00"
		ev := lineage.Event{Type: c.event.Type, Target: "N00"}

		ix, issues := lineage.Build(c.g)
		if lineage.HasErrors(issues) {
			return fmt.Sprintf("invalid graph: %v", issues)
		}
		rep, err := Analyze(ix, ev, Options{})
		if err != nil {
			return err.Error()
		}
		before := propStatuses(t, plain, ev, ModeEvidence)
		after := map[string]Status{}
		found := map[string]Finding{}
		for _, f := range rep.Results[0].Findings {
			after[f.Artifact], found[f.Artifact] = f.Status, f
		}
		desc := map[string]bool{}
		for _, id := range ix.Order() {
			if id == table {
				desc[id] = true
			}
			if desc[id] {
				for e := range ix.OutEdges(id) {
					desc[e.To] = true
				}
			}
		}
		for _, id := range ix.Order() {
			if id == "N00" || id == table {
				continue
			}
			b, okB := before[id]
			a, okA := after[id]
			switch {
			case desc[id] && (!okA || a < NeedsReview):
				return fmt.Sprintf("%s derives from table %s but is %v (found %v)", id, table, a, okA)
			case !desc[id] && (okA != okB || a != b):
				return fmt.Sprintf("%s does not derive from %s but changed: %v/%v -> %v/%v", id, table, b, okB, a, okA)
			case okB && a < b:
				return fmt.Sprintf("%s fell from %v to %v", id, b, a)
			case (okA != okB || a != b) && a != NeedsReview:
				return fmt.Sprintf("%s changed from %v/%v to %v, not to needs_review", id, b, okB, a)
			}
		}
		for _, f := range rep.Results[0].Findings {
			p, shared := f.Parent()
			if p == "" {
				continue
			}
			pf, ok := found[p]
			if !ok {
				return fmt.Sprintf("%s continues the path of %s, which is not a finding", f.Artifact, p)
			}
			if pf.Len() != shared {
				return fmt.Sprintf("%s shares %d hops with %s, whose path has %d", f.Artifact, shared, p, pf.Len())
			}
			mine, theirs := f.Path(), pf.Path()
			for i := 0; i < shared; i++ {
				if mine[i] != theirs[i] {
					return fmt.Sprintf("%s hop %d %+v differs from %s's %+v", f.Artifact, i, mine[i], p, theirs[i])
				}
			}
		}
		return ""
	})
}

// joinTables gives every table of c that has versions, but not the event's
// source, another ID, with its own as an earlier one: what an import leaves
// when a record joins the table to another artifact. It returns the new IDs.
func joinTables(c *propCase) map[string]string {
	ids := map[string]string{}
	for i, a := range c.g.Artifacts {
		if a.ID == c.event.Target || len(a.Series) > 0 || !slices.ContainsFunc(c.g.Artifacts, func(v lineage.Artifact) bool { return v.InSeries(a.ID) }) {
			continue
		}
		ids[a.ID] = "joined-" + a.ID
		c.g.Artifacts[i].ID = ids[a.ID]
		c.g.Artifacts[i].Names = append(slices.Clone(a.Names), lineage.Name{Name: a.ID, Basis: lineage.BasisName, Source: lineage.SourceID})
	}
	for _, es := range [][]lineage.Edge{c.g.Edges, c.g.LeftOutEdges} {
		for i := range es {
			es[i].From, es[i].To = cmp.Or(ids[es[i].From], es[i].From), cmp.Or(ids[es[i].To], es[i].To)
		}
	}
	return ids
}

// TestPropertyJoinedTableScope: a table whose ID changed when a record
// joined it keeps its versions, and they their table: every status is what
// it was, with or without edges left out. (Use trigger: a measurement does
// not clear an edge of an artifact with several keys.)
func TestPropertyJoinedTableScope(t *testing.T) {
	tables, scoped := 0, 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		addUncertain(r, c)
		p := lineage.Policy{ID: "p", Source: c.event.Target, Trigger: lineage.TriggerUse}
		c.g.Policies = []lineage.Policy{p}
		statuses := func() map[string]Status {
			ix, issues := lineage.Build(c.g)
			if lineage.HasErrors(issues) {
				t.Fatalf("invalid graph: %v", issues)
			}
			return propagateStatuses(ix, []string{c.event.Target}, p, Options{Mode: ModeEvidence, target: c.event.Target})
		}
		before := statuses()
		ids := joinTables(c)
		after := statuses()
		for id, s := range before {
			if got, ok := after[cmp.Or(ids[id], id)]; !ok || got != s {
				return fmt.Sprintf("%s is %v (listed %v) after its table was joined, was %v", id, got, ok, s)
			}
		}
		if len(after) != len(before) {
			return fmt.Sprintf("%d artifacts reached, were %d", len(after), len(before))
		}
		tables += len(ids)
		for id := range ids {
			if _, ok := before[id]; ok {
				scoped++
			}
		}
		return ""
	})
	if tables == 0 || scoped == 0 {
		t.Errorf("%d tables joined, %d of them reached", tables, scoped)
	}
}

// TestPropertyGapLeverageJoinedTables is TestPropertyGapLeverageExhaustive
// with the tables joined: no ranked gap counts more than its fill gives.
func TestPropertyGapLeverageJoinedTables(t *testing.T) {
	var stats [3]int
	tables := 0
	forEachCase(t, leverageCheck(&stats, func(_ *testing.T, _ *rand.Rand, c *propCase) { tables += len(joinTables(c)) }))
	t.Logf("checked: %d confirmations, %d refutations, %d either-way counts", stats[0], stats[1], stats[2])
	if stats[0] == 0 || tables == 0 {
		t.Errorf("%d confirmations checked, %d tables joined", stats[0], tables)
	}
}
