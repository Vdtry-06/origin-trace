package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestPropertyVerifyAfterImport: a graph built by real imports, from files
// that did not change since, has no discrepancy, and checking it again does
// not change a verdict. The records name one content by sha256, sha512 or
// both, or by its version, so later records join artifacts, change their
// IDs and give them digests that earlier records do not have; reports name
// their ends by any digest or by version, and have several results for one
// edge, with and without a ref.
func TestPropertyVerifyAfterImport(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	type content struct{ name, h256, h512 string }
	x := content{"x", e2eX, strings.Repeat("4", 128)}
	y := content{"y", e2eY, strings.Repeat("5", 128)}
	digests := func(c content, algs int) (members string, texts []string) {
		var m []string
		if algs&1 != 0 {
			m, texts = append(m, `"sha256":"`+c.h256+`"`), append(texts, "sha256:"+c.h256)
		}
		if algs&2 != 0 {
			m, texts = append(m, `"sha512":"`+c.h512+`"`), append(texts, "sha512:"+c.h512)
		}
		return strings.Join(m, ","), texts
	}
	seen := map[string]int{}
	for seed := uint64(1); seed <= 60; seed++ {
		r := rand.New(rand.NewPCG(seed, 0x76657269))
		c := newE2E(t)
		dataset := func(d content, algs int) string {
			facets := []string{`"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json","datasetVersion":"7"}`}
			if m, _ := digests(d, algs); m != "" {
				facets = append(facets, `"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://example.com/s.json",`+m+`}`)
			}
			return fmt.Sprintf(`{"namespace":"s3://lake","name":%q,"facets":{%s}}`, d.name, strings.Join(facets, ","))
		}
		descriptor := func(d content, algs int) string {
			m, _ := digests(d, algs)
			return fmt.Sprintf(`{"name":%q,"digest":{%s}}`, d.name, m)
		}
		for i := range 2 + r.IntN(4) {
			ax, ay := r.IntN(4), r.IntN(4) // 0: by version only
			relation := e2eJobNS + "/one"
			if r.IntN(2) == 0 {
				ax, ay = max(ax, 1), max(ay, 1)
				relation = "built_from"
				p := c.attestation(filepath.Join(c.dir, fmt.Sprintf("a%d.intoto.jsonl", i)), descriptor(y, ay), []string{descriptor(x, ax)}, false)
				c.intoto(p)
			} else {
				c.events(fmt.Sprintf(`{"eventType":"COMPLETE","eventTime":"2026-11-20T00:00:00Z","producer":"https://example.com","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":%q},"job":{"namespace":%q,"name":"one"},"inputs":[%s],"outputs":[%s]}`,
					e2eRun(i), e2eJobNS, dataset(x, ax), dataset(y, ay)))
			}
			// A report about the edge just imported, named as its record
			// names it.
			end := func(d content, algs int) string {
				_, texts := digests(d, algs)
				if relation != "built_from" {
					texts = append(texts, "s3://lake/"+d.name+"@7")
				}
				return texts[r.IntN(len(texts))]
			}
			var results []map[string]any
			for k := range 1 + r.IntN(3) {
				res := map[string]any{"from": end(x, ax), "to": end(y, ay), "relation": relation, "score": []float64{0.1, 0.2, 0.9}[r.IntN(3)]}
				if k > 0 {
					res["ref"] = fmt.Sprintf("m%d", k)
				}
				if r.IntN(2) == 0 {
					res["stderr"] = 0.01
				}
				results = append(results, res)
			}
			b, _ := json.Marshal(map[string]any{"version": "origin-trace/influence-report/v0", "method": "ablation-retrain",
				"measured_at": "2026-11-20T09:00:00Z", "results": results})
			p := filepath.Join(c.dir, fmt.Sprintf("r%d.json", i))
			write(t, p, b)
			runOK(t, 0, "import", "influence", p, "-into", c.graph)
		}
		if out := runOK(t, 0, "verify", "-g", c.graph, "-trust", c.root); strings.Contains(out, "DISCREPANCY") {
			t.Fatalf("seed %d: %s", seed, out)
		}
		g, err := lineage.Load(c.graph)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range g.Artifacts {
			seen[fmt.Sprintf("%d digests", len(a.Digests))]++
		}
		source := ""
		for _, e := range g.Edges {
			source = e.From
		}
		c.policy(lineage.Policy{ID: "p", Source: source, Trigger: lineage.TriggerInfluence, Threshold: 0.5, ClearMargin: 0.05})
		impact := func(extra ...string) string {
			var out, errb bytes.Buffer
			if code := run(append([]string{"impact", "-g", c.graph, "-e", "dataset_right_revoked:" + source, "-policy", "p", "-trust", c.root}, extra...), &out, &errb); code != 0 && code != 3 {
				t.Fatalf("seed %d: impact exit %d: %s", seed, code, errb.String())
			}
			return out.String()
		}
		if plain, again := impact(), impact("-reverify"); plain != again {
			t.Fatalf("seed %d: -reverify changes the result:\n%s\nvs\n%s", seed, plain, again)
		}
	}
	if seen["2 digests"] == 0 || seen["1 digests"] == 0 {
		t.Errorf("no artifact with one digest or none with two: %v", seen)
	}
}
