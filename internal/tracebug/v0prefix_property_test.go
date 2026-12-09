package tracebug

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPropertyImportIntoMigratedV0OrderFree: a graph made by format v0
// importers, then migrated, takes later imports in any order. For each
// seed of genSteps, testdata/v0prefix.jsonl holds the graph the first half
// of the steps gave with the format v0 importers (written at db18cd4, the
// last commit with them, with rand.NewPCG(seed, 2026)); the other steps
// are imported into it in every order. Either every order imports or none
// does, and when they import, the graphs are the same bytes.
func TestPropertyImportIntoMigratedV0OrderFree(t *testing.T) {
	f, err := os.Open("testdata/v0prefix.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	cases, fromV0, imported, permuted := 0, 0, 0, 0
	for sc.Scan() {
		var rec struct {
			Seed  uint64          `json:"seed"`
			Graph json.RawMessage `json:"graph"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		base, err := lineage.Parse(rec.Graph)
		if err != nil || base.ReadFrom != lineage.VersionV0 {
			t.Fatalf("seed %d: %v, read from %q", rec.Seed, err, base.ReadFrom)
		}
		base.ReadFrom = "" // as migrate writes it
		if len(lineage.FromV0(base)) > 0 {
			fromV0++
		}
		steps := genSteps(t, rand.New(rand.NewPCG(rec.Seed, 2026)))
		rest := steps[len(steps)/2:]
		var want string
		wantOK := false
		first := true
		permute(len(rest), func(p []int) bool {
			g, fail := importOnto(base, rest, p)
			ok := fail == ""
			got := fail
			if ok {
				b, err := lineage.Marshal(g)
				if err != nil {
					t.Fatal(err)
				}
				got = string(b)
			}
			switch {
			case first:
				want, wantOK, first = got, ok, false
			case ok != wantOK || ok && got != want:
				t.Errorf("seed %d: order %v gives another graph (imports %v, first order %v):\n%s\nvs\n%s", rec.Seed, p, ok, wantOK, want, got)
				return false
			}
			return true
		})
		cases++
		if wantOK {
			imported++
			if len(rest) > 1 {
				permuted++
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if cases < 80 || fromV0 == 0 || permuted < cases/2 {
		t.Fatalf("%d cases, %d with names or versions from format v0, %d imported in more than one order", cases, fromV0, permuted)
	}
	t.Logf("%d seeds, %d with names or versions from format v0; %d import, %d of them in more than one order", cases, fromV0, imported, permuted)
}

// importOnto imports steps in the order p into a copy of base, as
// importSteps does.
func importOnto(base *lineage.Graph, steps []step, p []int) (*lineage.Graph, string) {
	var buf bytes.Buffer
	b, err := lineage.Marshal(base)
	if err != nil {
		return nil, err.Error()
	}
	buf.Write(b)
	g, err := lineage.Parse(buf.Bytes())
	if err != nil {
		return nil, err.Error()
	}
	for _, i := range p {
		s := steps[i]
		var out *lineage.Graph
		var issues []lineage.Issue
		if s.build != nil {
			out, issues = intoto.ToGraphWith([]intoto.Statement{*s.build}, g, intoto.Options{SubjectKind: lineage.KindModel, JoinByURI: true})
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
