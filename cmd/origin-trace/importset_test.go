package main

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPropertyMeasurementsAnyOrder: reports on one edge with the same or
// another ref, signed, unsigned and altered after signing, imported by the
// CLI with and without -trust in any order, one at a time or together, and
// some of them twice, give the same graph byte for byte. The edge is
// affected whenever a counted measurement reaches the threshold, and clears
// only when every measurement is below it with none in doubt, with and
// without require_verified.
func TestPropertyMeasurementsAnyOrder(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	const threshold = 0.5
	type record struct {
		path          string
		score         float64
		signed, trust bool
		altered       bool
	}
	seen := map[string]int{}
	for seed := uint64(1); seed <= 40; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x73657473))
		c := newE2E(t)
		e2ePipeline(c)
		c.policy(lineage.Policy{ID: "any", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: threshold})
		c.policy(lineage.Policy{ID: "verified", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: threshold, RequireVerified: true})
		base, err := os.ReadFile(c.graph)
		if err != nil {
			t.Fatal(err)
		}
		var recs []record
		for i := range 2 + r.IntN(3) {
			rec := record{path: filepath.Join(c.dir, fmt.Sprintf("m%d.json", i)), score: []float64{0.1, 0.1, 0.2, 0.9}[r.IntN(4)],
				signed: r.IntN(3) > 0, trust: r.IntN(3) > 0}
			ref := []string{"m", "m", "other"}[r.IntN(3)]
			c.signedInfluence(rec.path, "sha256:"+e2eS, "sha256:"+e2eX, relExport, rec.score, nil, ref)
			switch {
			case !rec.signed:
				write(t, rec.path, []byte(fmt.Sprintf(`{"version":"origin-trace/influence-report/v0","method":"ablation-retrain","measured_at":"2026-11-20T09:00:00Z","results":[{"from":"sha256:%s","to":"sha256:%s","relation":%q,"score":%v,"ref":%q}]}`,
					e2eS, e2eX, relExport, rec.score, ref)))
			case r.IntN(4) == 0:
				rec.altered = true
				breakSignature(t, rec.path)
			}
			recs = append(recs, rec)
		}
		want := map[string]string{"any": "cleared", "verified": "cleared"}
		counted := map[string]bool{}
		for _, rec := range recs {
			bad := rec.altered && rec.trust
			valid := rec.signed && rec.trust && !bad
			for policy, counts := range map[string]bool{"any": !bad, "verified": valid} {
				counted[policy] = counted[policy] || counts
				switch {
				case counts && rec.score >= threshold:
					want[policy] = "affected"
				case (bad || rec.score >= threshold) && want[policy] != "affected":
					want[policy] = "needs_review"
				}
			}
		}
		for policy, any := range counted {
			if !any {
				want[policy] = "needs_review"
			}
		}
		first := ""
		for k := range 5 {
			write(t, c.graph, base)
			order := r.Perm(len(recs))
			order = append(order, order[r.IntN(len(order))]) // one of them again
			for i := 0; i < len(order); i++ {
				args := []string{"import", "influence", recs[order[i]].path}
				trusted := recs[order[i]].trust
				if i+1 < len(order) && recs[order[i+1]].trust == trusted && order[i] != order[i+1] && r.IntN(2) == 0 {
					i++
					args = append(args, recs[order[i]].path)
				}
				args = append(args, "-into", c.graph)
				if trusted {
					args = append(args, "-trust", c.root)
				}
				runOK(t, 0, args...)
			}
			b, err := os.ReadFile(c.graph)
			if err != nil {
				t.Fatal(err)
			}
			if k == 0 {
				first = string(b)
			} else if string(b) != first {
				t.Fatalf("seed %d: the order %v changes the graph (%+v):\n%s\nvs\n%s", seed, order, recs, first, b)
			}
		}
		for policy, w := range want {
			if got := c.statuses(e2eEvent, policy)["sha256:"+e2eX[:12]]; got != w {
				t.Fatalf("seed %d, policy %s: %s, want %s: %+v", seed, policy, got, w, recs)
			}
			seen[policy+" "+w]++
		}
	}
	for _, policy := range []string{"any", "verified"} {
		for _, s := range []string{"affected", "needs_review", "cleared"} {
			if seen[policy+" "+s] == 0 {
				t.Errorf("no case with %s %s: %v", policy, s, seen)
			}
		}
	}
}

// TestPropertyAttestationsAnyOrder: attestations of one step, one of them
// naming its input both by digest and by uri, imported with and without
// -trust in any order, give the same graph byte for byte.
func TestPropertyAttestationsAnyOrder(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	for seed := uint64(1); seed <= 25; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x61747465))
		c := newE2E(t)
		type step struct {
			path  string
			trust bool
		}
		var steps []step
		for i := range 2 + r.IntN(2) {
			deps := [][]string{{e2eDep("s3://lake/x", e2eX)}, {`{"uri":"s3://lake/x"}`}, {e2eDep("s3://lake/x", e2eX), `{"uri":"s3://lake/x"}`}}[r.IntN(3)]
			p := c.attestation(filepath.Join(c.dir, fmt.Sprintf("a%d.intoto.jsonl", i)), e2eSubject("y", e2eY), deps, r.IntN(4) == 0)
			steps = append(steps, step{p, true}, step{p, false})
		}
		first := ""
		for k := range 5 {
			os.Remove(c.graph)
			for _, i := range r.Perm(len(steps)) {
				args := []string{"import", "intoto", steps[i].path, "-into", c.graph}
				if steps[i].trust {
					args = append(args, "-trust", c.root)
				}
				runOK(t, 0, args...)
			}
			b, err := os.ReadFile(c.graph)
			if err != nil {
				t.Fatal(err)
			}
			if k == 0 {
				first = string(b)
			} else if string(b) != first {
				t.Fatalf("seed %d: the order changes the graph:\n%s\nvs\n%s", seed, first, b)
			}
		}
	}
}
