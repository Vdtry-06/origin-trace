package tracebug

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPropertyByNameNeverLosesLineage (final review of #78): recording
// inputs named without a digest must not cost what v0.19.1, which skipped
// them, had. For a random sequence of imports (in-toto builds whose
// dependencies have a digest, or only a uri: a file, which is skipped, or
// a warehouse table, which is recorded by name; OpenLineage runs with or
// without a digest facet, on the same files and tables, with no facet on
// a table), let the stripped
// sequence be the same with every dependency without a digest removed. If
// every import of the stripped sequence succeeds, every import of the
// sequence succeeds; and whatever an artifact reaches over edges that are
// not uncertain (lineage.Uncertain) in the stripped graph, it reaches in
// the graph of the sequence. Artifacts are matched by digest, or by ID
// when they have none.
func TestPropertyByNameNeverLosesLineage(t *testing.T) {
	const cases = 2000
	checked := 0
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 0))
		steps := genSteps(t, r)
		full, fullErr := importSteps(steps, false)
		stripped, strippedErr := importSteps(steps, true)
		if strippedErr != "" {
			continue
		}
		checked++
		if fullErr != "" {
			t.Errorf("seed %d: the stripped sequence imports, the sequence does not: %s\n%s", seed, fullErr, describe(steps))
			continue
		}
		if miss := lostReach(stripped, full); miss != "" {
			t.Errorf("seed %d: %s\n%s", seed, miss, describe(steps))
		}
	}
	if checked < cases/2 {
		t.Errorf("only %d of %d stripped sequences imported", checked, cases)
	}
	if testing.Verbose() {
		t.Logf("%d of %d sequences checked", checked, cases)
	}
}

// step is one import: a build (stmt set) or an OpenLineage run.
type step struct {
	build   *intoto.Statement // with every dependency
	plain   *intoto.Statement // without the dependencies that have no digest
	events  []openlineage.Event
	summary string
}

var propURIs = []string{"u0", "u1", "u2"}

// propTables are warehouse tables, named as OpenLineage names them.
var propTables = []string{"shop.public.t0", "shop.public.t1"}

const propWarehouse = "postgres://db.example.com:5432"

func genSteps(t *testing.T, r *rand.Rand) []step {
	digest := func() (map[string]string, string) {
		c := "abcd"[r.IntN(4)]
		return map[string]string{"sha256": hex(string(c), 64)}, string(c)
	}
	var steps []step
	for i, n := 0, 2+r.IntN(4); i < n; i++ {
		src := fmt.Sprintf("s%d.jsonl", i)
		if r.IntN(2) == 0 {
			d, c := digest()
			uri, u := "", ""
			if r.IntN(2) == 0 {
				u = propURIs[r.IntN(len(propURIs))]
				uri = "s3://b/" + u
			}
			subject := rd("out-"+c, uri, d)
			sum := fmt.Sprintf("build %s@%s <-", c, u)
			var all, plain []intoto.ResourceDescriptor
			for k := 0; k < 1+r.IntN(2); k++ {
				u := propURIs[r.IntN(len(propURIs))]
				switch r.IntN(4) {
				case 0: // a file without a digest
					all = append(all, rd("in-"+u, "s3://b/"+u, nil))
					sum += " " + u
					continue
				case 1: // a warehouse table, by name
					tb := propTables[r.IntN(len(propTables))]
					all = append(all, rd(tb, propWarehouse+"/"+tb, nil))
					sum += " table:" + tb
					continue
				}
				d, c := digest()
				uri, uu := "", ""
				if r.IntN(2) == 0 {
					uri, uu = "s3://b/"+u, u
				}
				dep := rd("in-"+c, uri, d)
				all, plain = append(all, dep), append(plain, dep)
				sum += fmt.Sprintf(" %s@%s", c, uu)
			}
			b, p := stmt(t, src, subject, all...), stmt(t, src, subject, plain...)
			steps = append(steps, step{build: &b, plain: &p, summary: sum})
			continue
		}
		var sets [2]openlineage.Dataset
		sum := "run"
		for k := range sets {
			ns, name := "s3://b", propURIs[r.IntN(len(propURIs))]
			table := r.IntN(3) == 0
			if table {
				ns, name = propWarehouse, propTables[r.IntN(len(propTables))]
			}
			var facet map[string]string
			c := ""
			// A table without a version holds no one content, so it gets no
			// digest facet here: before format v1, an in-toto entry that
			// named it first kept it without a digest, while an OpenLineage
			// dataset that came first took the facet's digest
			// (TestTableNamedFirstTakesNoFacetDigest). The wider generator
			// of formatv1_property_test.go puts facets on tables.
			if !table && r.IntN(3) == 0 {
				facet, c = digest()
			}
			sets[k] = ds(ns, name, "", facet)
			sum += fmt.Sprintf(" %s#%s", name, c)
		}
		steps = append(steps, step{summary: sum,
			events: run(fmt.Sprintf("r%d", i), openlineage.Complete, []openlineage.Dataset{sets[0]}, []openlineage.Dataset{sets[1]})})
	}
	return steps
}

// importSteps imports the steps in order, as the CLI does: a step whose
// import reports an error, or whose graph does not validate, fails.
func importSteps(steps []step, stripped bool) (*lineage.Graph, string) {
	g := &lineage.Graph{Version: lineage.Version}
	for i, s := range steps {
		var out *lineage.Graph
		var issues []lineage.Issue
		if s.build != nil {
			st := *s.build
			if stripped {
				st = *s.plain
			}
			out, issues = intoto.ToGraphWith([]intoto.Statement{st}, g, intoto.Options{SubjectKind: lineage.KindModel, JoinByURI: true})
		} else {
			out, issues, _ = openlineage.ToGraphWith(s.events, g, openlineage.Options{JoinByURI: true})
		}
		if lineage.HasErrors(issues) {
			return nil, fmt.Sprintf("step %d: %v", i, issues)
		}
		if _, issues := lineage.Build(out); lineage.HasErrors(issues) {
			return nil, fmt.Sprintf("step %d: graph: %v", i, issues)
		}
		g = out
	}
	return g, ""
}

// lostReach returns what an artifact reaches over edges of from that are
// not uncertain and does not reach in to, or "". An artifact of from is
// matched in to by its ID, or, when to has no artifact with that ID, by
// its digest (an ID can differ between the two: the artifact keeps the
// one it had first). An artifact reaches itself.
func lostReach(from, to *lineage.Graph) string {
	byDigest, byID := map[string]string{}, map[string]string{}
	for _, a := range to.Artifacts {
		byID[a.ID] = a.ID
		if d := a.Digest(); d != "" {
			byDigest[d] = a.ID
		}
	}
	match := func(a lineage.Artifact) string {
		if id, ok := byID[a.ID]; ok {
			return id
		}
		if id, ok := byDigest[a.Digest()]; ok && a.Digest() != "" {
			return id
		}
		return "missing " + a.ID
	}
	reach := func(g *lineage.Graph, sure bool, from string) map[string]bool {
		adj := map[string][]string{}
		for _, e := range g.Edges {
			if !sure || !lineage.Uncertain(e) {
				adj[e.From] = append(adj[e.From], e.To)
			}
		}
		seen := map[string]bool{from: true}
		stack := []string{from}
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, m := range adj[n] {
				if !seen[m] {
					seen[m] = true
					stack = append(stack, m)
				}
			}
		}
		return seen
	}
	art := map[string]lineage.Artifact{}
	for _, a := range from.Artifacts {
		art[a.ID] = a
	}
	var miss []string
	for _, a := range from.Artifacts {
		after := reach(to, false, match(a))
		for b := range reach(from, true, a.ID) {
			if !after[match(art[b])] {
				miss = append(miss, a.ID+" -> "+b)
			}
		}
	}
	if len(miss) == 0 {
		return ""
	}
	sort.Strings(miss)
	return "reach lost: " + strings.Join(miss, ", ")
}

func describe(steps []step) string {
	var out []string
	for _, s := range steps {
		out = append(out, "  "+s.summary)
	}
	return strings.Join(out, "\n")
}

// TestKnownBug_TableNamedFirstTakesNoFacetDigest (seed 1621 of the
// property above, with a digest facet on the table): a build names the
// warehouse table t1 without a digest, so import intoto records t1 by
// name; an OpenLineage run then reads t1 with a digest facet a, and a later
// build is made from content a. A table named by in-toto never takes a
// digest, so the facet's a is not recorded (digest_not_recorded) and the
// later build's input a is another artifact: an event on t1 does not
// reach that build. Had the OpenLineage run come first, t1 would have
// taken a and the event would reach it. Since v0.14 (warehouse joins);
// fixed by format v1: content a is a version of t1 in either order, and
// the event on t1 reaches the build through table scope.
func TestTableNamedFirstTakesNoFacetDigest(t *testing.T) {
	const table = propWarehouse + "/shop.public.t1"
	a := map[string]string{"sha256": hex("a", 64)}
	g, _ := importIntoto(t, nil, lineage.KindModel,
		stmt(t, "b.jsonl", rd("b", "", map[string]string{"sha256": hex("b", 64)}), rd("shop.public.t1", table, nil)))
	g, _ = importOL(t, g, run("r", openlineage.Complete,
		[]openlineage.Dataset{ds(propWarehouse, "shop.public.t1", "", a)}, []openlineage.Dataset{ds("s3://b", "u1", "", nil)}))
	g, _ = importIntoto(t, g, lineage.KindModel,
		stmt(t, "d.jsonl", rd("d", "", map[string]string{"sha256": hex("d", 64)}), rd("a", "s3://b/u0", a)))
	r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: table})
	if !has(r, "sha256:"+hex("d", 12)) {
		t.Errorf("an event on %s does not reach the build of content a: %s", table, r.findings())
	}
}
