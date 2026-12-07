package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestImportersInEitherOrder (#56): a training run reported by OpenLineage,
// with the digest facet on its input and its output, and signed with
// -subject-kind model. Imported in either order, the model is a model and
// the coverage counts are the same. IDs differ: a digest join keeps the ID
// the artifact got first (docs/importing.md).
func TestImportersInEitherOrder(t *testing.T) {
	dir := t.TempDir()
	att, root := signedTrain(t, dir, `{"name":"features.csv","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`)
	facet := func(hex string) string {
		return `"facets":{"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://example.com/digest.json","sha256":"` + hex + `"}}`
	}
	events := filepath.Join(dir, "events.jsonl")
	write(t, events, []byte(fmt.Sprintf(`{"eventType":"COMPLETE","eventTime":"2026-12-01T00:00:00Z","producer":"https://example.com","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"0190a000-0000-7000-8000-000000000001"},"job":{"namespace":"steps","name":"train"},"inputs":[{"namespace":"file","name":"/work/features.csv",%s}],"outputs":[{"namespace":"file","name":"/work/model.bin",%s}]}`+"\n",
		facet(strings.Repeat("c", 64)), facet(strings.Repeat("a", 64)))))

	type result struct {
		kinds    string
		coverage string
	}
	build := func(name string, intotoFirst bool) result {
		g := filepath.Join(dir, name+".json")
		intoto := []string{"import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model", "-dependency-kind", "dataset"}
		ol := []string{"import", "openlineage", events, "-into", g}
		if intotoFirst {
			runOK(t, 0, intoto...)
			runOK(t, 0, ol...)
		} else {
			runOK(t, 0, ol...)
			runOK(t, 0, intoto...)
		}
		graph, err := lineage.Load(g)
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, a := range graph.Artifacts {
			kinds = append(kinds, fmt.Sprintf("%s %s assumed=%v", a.Digest(), a.Kind, a.KindAssumed))
		}
		sort.Strings(kinds)
		var rep coverage.Report
		if err := json.Unmarshal([]byte(runOK(t, 0, "coverage", "-g", g, "-o", "json")), &rep); err != nil {
			t.Fatal(err)
		}
		cov := fmt.Sprintf("models %d datasets %d", rep.Models, rep.Datasets)
		for _, m := range rep.Metrics {
			cov += fmt.Sprintf("\n%s %d/%d", m.Name, m.N, m.Total)
		}
		return result{strings.Join(kinds, "\n"), cov}
	}
	a := build("intoto-first", true)
	b := build("openlineage-first", false)
	if a.kinds != b.kinds {
		t.Errorf("kinds differ:\nin-toto first:\n%s\nOpenLineage first:\n%s", a.kinds, b.kinds)
	}
	if a.coverage != b.coverage {
		t.Errorf("coverage differs:\nin-toto first:\n%s\nOpenLineage first:\n%s", a.coverage, b.coverage)
	}
	if !strings.Contains(a.kinds, "sha256:"+strings.Repeat("a", 64)+" model assumed=false") ||
		!strings.Contains(a.coverage, "models 1 ") {
		t.Errorf("the model is not a model:\n%s\n%s", a.kinds, a.coverage)
	}
}
