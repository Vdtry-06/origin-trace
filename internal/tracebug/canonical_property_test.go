package tracebug

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPropertyDigestOnlyImportOrderFree: for in-toto builds that name every
// input by digest, and for OpenLineage runs without digest facets, the
// import order does not matter. Either every order imports or none does,
// and when they import, the written graphs are the same bytes
// (lineage.Marshal).
//
// The builds agree on each content's name and uri. An artifact keeps the
// name, uri and declared kind of the first record that gave one, so records
// that disagree still give a graph that depends on the order; so do joins by
// name. Both are for design B, which keeps every claim.
func TestPropertyDigestOnlyImportOrderFree(t *testing.T) {
	const cases = 500
	for seed := uint64(1); seed <= cases; seed++ {
		r := rand.New(rand.NewPCG(seed, 1))
		builds := digestBuilds(t, r)
		var runs []step
		for _, s := range genSteps(t, r) {
			if s.build != nil {
				continue
			}
			for i := range s.events {
				s.events[i].Inputs = noFacets(s.events[i].Inputs)
				s.events[i].Outputs = noFacets(s.events[i].Outputs)
			}
			runs = append(runs, s)
		}
		for name, steps := range map[string][]step{"builds": builds, "runs": runs} {
			if len(steps) < 2 {
				continue
			}
			want, wantErr := written(steps)
			for k := 0; k < 4; k++ {
				p := append([]step(nil), steps...)
				r.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
				got, gotErr := written(p)
				switch {
				case (wantErr == "") != (gotErr == ""):
					t.Errorf("seed %d %s: one order imports, another does not: %q / %q\n%s\nvs\n%s", seed, name, wantErr, gotErr, describe(steps), describe(p))
				case wantErr == "" && !bytes.Equal(want, got):
					t.Errorf("seed %d %s: graphs differ by import order\n%s\n%s\nvs\n%s\n%s", seed, name, describe(steps), want, describe(p), got)
				}
			}
		}
	}
}

// written imports steps in order and returns the graph as it is written.
func written(steps []step) ([]byte, string) {
	g, err := importSteps(steps, false)
	if err != "" {
		return nil, err
	}
	b, merr := lineage.Marshal(g)
	if merr != nil {
		return nil, fmt.Sprint(merr)
	}
	return b, ""
}

func noFacets(ds []openlineage.Dataset) []openlineage.Dataset {
	out := make([]openlineage.Dataset, len(ds))
	for i, d := range ds {
		d.Facets = nil
		out[i] = d
	}
	return out
}

// digestBuilds returns 2 to 5 builds whose subject and inputs are contents
// a to d, all named by digest. Content c is always named "art-c"; its uri,
// when a record gives one, is always s3://b/c.
func digestBuilds(t *testing.T, r *rand.Rand) []step {
	desc := func() (intoto.ResourceDescriptor, string) {
		c := string("abcd"[r.IntN(4)])
		uri := ""
		if r.IntN(2) == 0 {
			uri = "s3://b/" + c
		}
		return rd("art-"+c, uri, map[string]string{"sha256": hex(c, 64)}), c
	}
	var steps []step
	for i, n := 0, 2+r.IntN(4); i < n; i++ {
		subject, c := desc()
		sum := "build " + c + " <-"
		var deps []intoto.ResourceDescriptor
		for k := 0; k < 1+r.IntN(2); k++ {
			d, dc := desc()
			deps = append(deps, d)
			sum += " " + dc
		}
		st := stmt(t, fmt.Sprintf("s%d.jsonl", i), subject, deps...)
		steps = append(steps, step{build: &st, plain: &st, summary: sum})
	}
	return steps
}
