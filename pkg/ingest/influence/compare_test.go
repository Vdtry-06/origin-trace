package influence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func inPick[T any](rng *rand.Rand, xs ...T) T { return xs[rng.Intn(len(xs))] }

// genGraph is a graph whose artifacts have IDs holding " -[" or "|" and
// digests, with several relations between the same two artifacts and edges
// with the same key.
func genGraph(rng *rand.Rand) *lineage.Graph {
	g := &lineage.Graph{Version: lineage.Version}
	n := 2 + rng.Intn(8)
	for i := 0; i < n; i++ {
		a := lineage.Artifact{ID: inPick(rng, "m", "x -[r]-> y", "a|b") + fmt.Sprint(i), Kind: "model"}
		if rng.Intn(2) == 0 {
			a.SetDigest(fmt.Sprintf("sha256:%064x", i))
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	for k := 1 + rng.Intn(4*n); k > 0; k-- {
		e := lineage.Edge{From: g.Artifacts[rng.Intn(n)].ID, To: g.Artifacts[rng.Intn(n)].ID, Relation: inPick(rng, "trained_on", "trained_on", "fine_tuned_from")}
		if e.From == e.To {
			continue // never in edges (lineage.SelfEdge)
		}
		if rng.Intn(3) == 0 {
			s := 0.5
			e.Evidence = []lineage.Evidence{{Type: lineage.Influence, Score: &s, Method: "m0", Ref: "r0", Verification: inPick(rng, lineage.SignatureValid, lineage.Unsigned)}}
		}
		g.Edges = append(g.Edges, e)
	}
	return g
}

// genReports are reports whose results name artifacts by ID or digest,
// with or without a relation, some on missing or ambiguous edges.
func genReports(rng *rand.Rand, g *lineage.Graph, n int) []Report {
	name := func() string {
		a := g.Artifacts[rng.Intn(len(g.Artifacts))]
		if a.Digest() != "" && rng.Intn(2) == 0 {
			return a.Digest()
		}
		return inPick(rng, a.ID, a.ID, a.ID, "nope")
	}
	var reps []Report
	for i := 0; i < n; i++ {
		rep := Report{Version: "origin-trace/influence-report/v0", Method: inPick(rng, "m0", "m1"), MeasuredAt: "2026-11-20T09:00:00Z",
			Source: inPick(rng, "r0", "r1", "r2"), SourceFile: "rep.json",
			Verification: inPick(rng, lineage.SignatureValid, lineage.Unsigned, lineage.InvalidSignature)}
		for k := 1 + rng.Intn(5); k > 0; k-- {
			s := rng.Float64()
			r := Result{From: name(), To: name(), Relation: inPick(rng, "", "", "trained_on", "fine_tuned_from", "other"), Score: &s, Ref: inPick(rng, "", "r0", "x")}
			if rng.Intn(4) == 0 {
				r.StdErr = &s
			}
			rep.Results = append(rep.Results, r)
		}
		if rng.Intn(3) == 0 {
			rep.Statement = &intoto.Statement{Subject: []intoto.ResourceDescriptor{{Digest: map[string]string{"sha256": fmt.Sprintf("%064x", rng.Intn(4))}}}}
		}
		reps = append(reps, rep)
	}
	return reps
}

func graphJSON(t *testing.T, g *lineage.Graph) []byte {
	t.Helper()
	b, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMatchesReference (#34): on random imports the importer gives the
// graph (byte for byte) and issues of the code before #34, including the
// errors for missing and ambiguous edges.
func TestMatchesReference(t *testing.T) {
	ambiguous := 0
	for seed := int64(0); seed < 3000; seed++ {
		rng := rand.New(rand.NewSource(seed))
		existing := genGraph(rng)
		for round := 0; round < 2; round++ {
			reps := genReports(rng, existing, 1+rng.Intn(4))
			g, issues := ToGraph(reps, existing)
			rg, rissues, _ := refToGraph(reps, existing)
			if !bytes.Equal(graphJSON(t, g), graphJSON(t, rg)) {
				t.Fatalf("seed %d round %d: graph differs from the reference:\n%s\nwant:\n%s", seed, round, graphJSON(t, g), graphJSON(t, rg))
			}
			issues = withoutCodes(t, issues)
			rissues = clearCodes(rissues)
			if !reflect.DeepEqual(issues, rissues) {
				t.Fatalf("seed %d round %d: issues differ:\n%v\nwant:\n%v", seed, round, issues, rissues)
			}
			for _, i := range issues {
				if strings.Contains(i.Message, "several edges") {
					ambiguous++
				}
			}
			existing = g
		}
	}
	if ambiguous == 0 {
		t.Error("no ambiguous edge: the generator does not reach that path")
	}
}

// withoutCodes checks that every issue has a known code, and returns the
// issues with their codes cleared: the reference implementation, which only
// checks behaviour, sets none.
func withoutCodes(t *testing.T, issues []lineage.Issue) []lineage.Issue {
	t.Helper()
	if issues == nil {
		return nil
	}
	out := make([]lineage.Issue, len(issues))
	for i, is := range issues {
		if !is.Code.Known() {
			t.Fatalf("issue without a known code: %v (code %q)", is, is.Code)
		}
		is.Code = ""
		out[i] = is
	}
	return out
}

// clearCodes returns issues with their codes cleared, checking nothing.
func clearCodes(issues []lineage.Issue) []lineage.Issue {
	if issues == nil {
		return nil
	}
	out := make([]lineage.Issue, len(issues))
	for i, is := range issues {
		is.Code = ""
		out[i] = is
	}
	return out
}
