package tracebug

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// genCyclicSteps returns 2 to 4 steps over few names, so that cycles are
// common: builds that name a table or a file without a digest, and runs that
// completed, failed, were aborted or never ended.
func genCyclicSteps(t *testing.T, r *rand.Rand) []step {
	var steps []step
	digest := func(c string) map[string]string { return map[string]string{"sha256": hex(c, 64)} }
	for i, n := 0, 2+r.IntN(3); i < n; i++ {
		if r.IntN(2) == 0 {
			c := string("ab"[r.IntN(2)])
			u := propURIs[r.IntN(2)]
			subject, dep, sum := rd("out-"+c, "", digest(c)), rd("in", "s3://b/"+u, nil), "file:"+u
			if r.IntN(2) == 0 {
				subject = rd("out-"+c, "s3://b/"+propURIs[r.IntN(2)], digest(c))
			}
			if r.IntN(2) == 0 {
				dep, sum = rd(propTables[0], propWarehouse+"/"+propTables[0], nil), "table"
			}
			b := stmt(t, fmt.Sprintf("s%d.jsonl", i), subject, dep)
			b.Verification = []lineage.Verification{lineage.SignatureValid, lineage.Unverified, lineage.InvalidSignature}[r.IntN(3)]
			steps = append(steps, step{build: &b, plain: &b, summary: fmt.Sprintf("build %s <- %s (%s)", subject.Name, sum, b.Verification)})
			continue
		}
		var sets [2]openlineage.Dataset
		sum := "run"
		for k := range sets {
			ns, name, facet, version := "s3://b", propURIs[r.IntN(2)], map[string]string(nil), ""
			if r.IntN(3) == 0 {
				ns, name = propWarehouse, propTables[0]
			}
			switch r.IntN(6) {
			case 0, 1, 2:
				facet = digest(string("ab"[r.IntN(2)]))
			case 3:
				version = "1"
			}
			sets[k] = ds(ns, name, version, facet)
			sum += fmt.Sprintf(" %s@%s#%.1s", name, version, facet["sha256"])
		}
		end := []string{openlineage.Complete, openlineage.Fail, openlineage.Fail, openlineage.Abort, openlineage.Running}[r.IntN(5)]
		steps = append(steps, step{summary: sum + " " + end,
			events: run(fmt.Sprintf("r%d", i), end, []openlineage.Dataset{sets[0]}, []openlineage.Dataset{sets[1]})})
	}
	return steps
}

// together returns steps with neighbouring runs imported in one command.
func together(steps []step) []step {
	var out []step
	for _, s := range steps {
		if n := len(out); n > 0 && s.build == nil && out[n-1].build == nil {
			out[n-1].events = slices.Concat(out[n-1].events, s.events)
			out[n-1].summary += " + " + s.summary
			continue
		}
		out = append(out, s)
	}
	return out
}

// measure adds an influence measurement to the recorded edge number k of g.
func measure(g *lineage.Graph, k int) (*lineage.Graph, []lineage.Issue) {
	e, _ := g.RecordedEdge(k)
	s := 0.2
	return influence.ToGraph([]influence.Report{{Method: "tracin", Source: "m.json",
		Results: []influence.Result{{From: e.From, To: e.To, Relation: e.Relation, Score: &s}}}}, g)
}

// TestPropertyLeftOutOrderFree: with uncertain edges on cycles, every order
// and grouping of the steps gives the same bytes; importing the steps again changes
// nothing; and a measurement moves no edge.
//
// An order may be refused where another imports only as
// TestOrderRefusedBeforeJoin shows, which this generator does not reach: here
// a mix of refused and accepted orders fails.
func TestPropertyLeftOutOrderFree(t *testing.T) {
	const cases = 3000
	failing := map[uint64]string{}
	leftOut := 0
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 71))
		steps := genCyclicSteps(t, r)
		var want []byte
		some := false
		permute(len(steps), func(order []int) bool {
			p := make([]step, len(steps))
			for i, k := range order {
				p[i] = steps[k]
			}
			if r.IntN(2) == 0 {
				p = together(p)
			}
			got, err := written(p)
			switch {
			case err != "":
				some = true
			case want == nil:
				want = got
			case !bytes.Equal(want, got):
				failing[seed] = fmt.Sprintf("graphs differ by import order\n%s\n%s\nvs\n%s", describe(p), want, got)
				return false
			}
			return true
		})
		if want == nil {
			continue
		}
		if some {
			failing[seed] = "one order imports, another does not\n" + describe(steps)
		}
		g, err := lineage.Parse(want)
		if err != nil {
			t.Fatal(err)
		}
		if len(g.LeftOutEdges) == 0 {
			continue
		}
		leftOut++
		if again, e := written(append(slices.Clone(steps), steps...)); e == "" && !bytes.Equal(again, want) {
			failing[seed] = fmt.Sprintf("importing again changes the graph\n%s\n%s\nvs\n%s", describe(steps), want, again)
		}
		m, issues := measure(g, r.IntN(g.NumRecorded()))
		if lineage.HasErrors(issues) || len(m.Edges) != len(g.Edges) || len(m.LeftOutEdges) != len(g.LeftOutEdges) {
			failing[seed] = fmt.Sprintf("a measurement moves an edge: %v\n%s", issues, describe(steps))
		}
		if _, issues := lineage.Build(m); lineage.HasErrors(issues) {
			failing[seed] = fmt.Sprintf("measured graph: %v\n%s", issues, describe(steps))
		}
	}
	t.Logf("%d of %d cases leave edges out", leftOut, cases)
	if leftOut < cases/20 {
		t.Errorf("only %d of %d cases leave edges out", leftOut, cases)
	}
	report(t, "left out", cases, failing)
}

// TestOrderRefusedBeforeJoin: the condition of property 3 in
// docs/properties.md. A cycle of sure edges is refused (nothing is written),
// unless a record imported earlier says that two artifacts on it are one.
func TestOrderRefusedBeforeJoin(t *testing.T) {
	c := map[string]string{"sha256": hex("c", 64)}
	table, content := ds(propWarehouse, propTables[0], "1", nil), ds("s3://b", "u0", "", c)
	mk := func(id string, in, out openlineage.Dataset) step {
		return step{summary: id, events: run(id, openlineage.Complete, []openlineage.Dataset{in}, []openlineage.Dataset{out})}
	}
	there, back := mk("r1", table, content), mk("r2", content, table)
	join := mk("r3", ds("s3://b", "u1", "", nil), ds(propWarehouse, propTables[0], "1", c))
	var want []byte
	for _, x := range []struct {
		steps   []step
		refused bool
	}{{[]step{join, there, back}, false}, {[]step{there, join, back}, false}, {[]step{there, back, join}, true}, {[]step{together([]step{there, back, join})[0]}, false}} {
		got, err := written(x.steps)
		if (err != "") != x.refused {
			t.Errorf("%s: refused %q, want %v", describe(x.steps), err, x.refused)
		}
		if err == "" {
			if want != nil && !bytes.Equal(got, want) {
				t.Errorf("%s: graph\n%s\nwant\n%s", describe(x.steps), got, want)
			}
			want = got
		}
	}
}

// TestPropertyLeftOutVersionFill: on graphs from uncertain records dense in
// cycles, a version_unknown gap that is ranked keeps its promise when the
// runs' events are imported again with the version's digest, whatever edges
// that import leaves out.
func TestPropertyLeftOutVersionFill(t *testing.T) {
	const cases = 6000
	failing := map[uint64]string{}
	filled, notRanked, wouldLeaveOut := 0, 0, 0
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 72))
		// Runs over four files; f0 also has a version with a digest (node 9).
		node := func(k int) openlineage.Dataset {
			if k == 9 {
				return ds("s3://b", "f0", "", map[string]string{"sha256": hex("c", 64)})
			}
			return ds("s3://b", fmt.Sprintf("f%d", k), "", nil)
		}
		var steps []step
		for i, n := 0, 3+r.IntN(4); i < n; i++ {
			nodes := []int{0, 1, 2, 3, 9}
			in, out, end := nodes[r.IntN(5)], nodes[r.IntN(5)], openlineage.Complete
			if r.IntN(3) == 0 {
				end = openlineage.Fail
			}
			if in%9 == 0 && out%9 == 0 || in == out {
				continue
			}
			steps = append(steps, step{summary: fmt.Sprintf("r%d f%d -> f%d %s", i, in, out, end),
				events: run(fmt.Sprintf("r%d", i), end, []openlineage.Dataset{node(in)}, []openlineage.Dataset{node(out)})})
		}
		g, err := importSteps(steps, false)
		if err != "" {
			continue
		}
		ix, _ := lineage.Build(g)
		target := fmt.Sprintf("s3://b/f%d", r.IntN(4))
		if len(ix.Resolve(target)) == 0 {
			continue
		}
		ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}
		rep, aerr := impact.Analyze(ix, ev, impact.Options{})
		if aerr != nil {
			t.Fatal(aerr)
		}
		gaps := impact.RankGaps(ix, rep, impact.Options{ListNoLeverage: true}, 0)[0]
		if gaps == nil {
			continue
		}
		notRanked += len(gaps.NotRanked)
		if gaps.Unpredicted {
			wouldLeaveOut++
		}
		for _, x := range slices.Concat(gaps.Ranked, gaps.NoLeverageGaps) {
			if x.Kind != impact.GapVersionUnknown {
				continue
			}
			// The fill: every run that read or wrote f0 by name, again,
			// with the digest. A run whose record import refuses is one the
			// gap does not ask for.
			after := g
			for _, s := range steps {
				if !namesF0(s) {
					continue
				}
				var again []openlineage.Event
				for _, e := range s.events {
					e.Inputs, e.Outputs = withDigest(e.Inputs), withDigest(e.Outputs)
					again = append(again, e)
				}
				out, issues, _ := openlineage.ToGraph(again, after)
				if _, bi := lineage.Build(out); lineage.HasErrors(issues) || lineage.HasErrors(bi) {
					continue
				}
				after = out
			}
			ax, _ := lineage.Build(after)
			arep, aerr := impact.Analyze(ax, ev, impact.Options{})
			if aerr != nil {
				t.Fatal(aerr)
			}
			now := map[string]impact.Status{}
			for _, f := range arep.Results[0].Findings {
				now[f.Artifact] = f.Status
			}
			filled++
			for _, f := range x.Findings {
				if now[f] != impact.Affected {
					failing[seed] = fmt.Sprintf("%s: gap %+v promises %s affected, it is %s after the import\n%s", target, x.At, f, now[f], describe(steps))
				}
			}
		}
	}
	t.Logf("%d fills imported, %d gaps not ranked, %d reports with a fill that would leave edges out", filled, notRanked, wouldLeaveOut)
	if filled < cases/50 || wouldLeaveOut == 0 {
		t.Errorf("too few cases: %d fills, %d that would leave edges out", filled, wouldLeaveOut)
	}
	report(t, "version fill", cases, failing)
}

// namesF0 reports whether s names file f0 without a digest.
func namesF0(s step) bool {
	return slices.ContainsFunc(s.events, func(e openlineage.Event) bool {
		return slices.ContainsFunc(slices.Concat(e.Inputs, e.Outputs), func(d openlineage.Dataset) bool {
			return d.Name == "f0" && d.Facets[openlineage.DigestFacet] == nil
		})
	})
}

// withDigest returns ds with the version's digest on file f0.
func withDigest(sets []openlineage.Dataset) []openlineage.Dataset {
	out := slices.Clone(sets)
	for i, d := range out {
		if d.Name == "f0" {
			out[i] = ds(d.Namespace, d.Name, "", map[string]string{"sha256": hex("c", 64)})
		}
	}
	return out
}
