package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// viDataset is an OpenLineage dataset ns/name, with content digests (by
// algorithm) and a version when given.
func viDataset(name, version string, digests map[string]string) string {
	facets := map[string]any{}
	if len(digests) > 0 {
		d := map[string]any{"_producer": "https://example.com", "_schemaURL": "https://example.com/s.json"}
		for alg, hex := range digests {
			d[alg] = hex
		}
		facets["originTrace_digest"] = d
	}
	if version != "" {
		facets["version"] = map[string]any{"_producer": "https://example.com",
			"_schemaURL": "https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json", "datasetVersion": version}
	}
	b, _ := json.Marshal(map[string]any{"namespace": "ns", "name": name, "facets": facets})
	return string(b)
}

func viRun(n int, job, in, out string) string {
	return fmt.Sprintf(`{"eventType":"COMPLETE","eventTime":"2026-01-01T00:00:00Z","producer":"https://example.com",`+
		`"schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"00000000-0000-0000-0000-%012d"},`+
		`"job":{"namespace":"j","name":"%s"},"inputs":[%s],"outputs":[%s]}`, n, job, in, out)
}

// viResult is one result of a report; ref "" leaves the field out.
func viResult(from, to string, score float64, ref string) string {
	if ref != "" {
		ref = `"ref":"` + ref + `",`
	}
	return fmt.Sprintf(`{"from":"%s","to":"%s",%s"score":%g}`, from, to, ref, score)
}

func viReport(results ...string) string {
	return `{"version":"origin-trace/influence-report/v0","method":"m","measured_at":"2026-01-01T00:00:00Z","results":[` + strings.Join(results, ",") + `]}`
}

func viBuild(subject, dep map[string]string) string {
	s, _ := json.Marshal(subject)
	d, _ := json.Marshal(dep)
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"o","digest":` + string(s) + `}],"predicateType":"https://slsa.dev/provenance/v1",` +
		`"predicate":{"buildDefinition":{"buildType":"https://example.com/b","externalParameters":{},"resolvedDependencies":[{"name":"raw","digest":` + string(d) + `}]},` +
		`"runDetails":{"builder":{"id":"https://example.com/ci"}}}}`
}

// viStep is one import: the importer and the record.
type viStep struct{ kind, record string }

// viImport imports steps, one command each, into a new graph. It returns the
// graph, the trust root next to it, and the steps that imported: a refused
// import writes nothing.
func viImport(t *testing.T, steps []viStep) (graph, root string, imported []viStep) {
	t.Helper()
	dir := t.TempDir()
	graph, root = filepath.Join(dir, "graph.json"), filepath.Join(dir, "trust.json")
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "influence", "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, b)
	for i, s := range steps {
		p := filepath.Join(dir, fmt.Sprintf("%d.json", i))
		write(t, p, []byte(s.record))
		args := []string{"import", s.kind, p, "-into", graph}
		if s.kind != "openlineage" {
			args = append(args, "-trust", root)
		}
		if code, _, _ := runOut(t, args...); code == 0 {
			imported = append(imported, s)
		}
	}
	return graph, root, imported
}

// TestVerifyAgreesWithImport: verify finds what import recorded, however a
// record names an artifact and whatever a later import adds to it.
func TestVerifyAgreesWithImport(t *testing.T) {
	a, b, c, d := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 128), strings.Repeat("d", 64)
	sha := func(h string) map[string]string { return map[string]string{"sha256": h} }
	y := viDataset("y", "", sha(b))
	for name, steps := range map[string][]viStep{
		"an ID the artifact had before it got a digest of a preferred algorithm": {
			{"openlineage", viRun(1, "one", viDataset("t", "", map[string]string{"sha512": c}), y)},
			{"influence", viReport(viResult("sha512:"+c[:12], "sha256:"+b, 0.9, "one"))},
			{"openlineage", viRun(2, "two", viDataset("raw", "", sha(d)), viDataset("t", "", map[string]string{"sha256": a, "sha512": c}))},
		},
		"a version": {
			{"openlineage", viRun(1, "one", viDataset("t", "7", sha(d)), y)},
			{"influence", viReport(viResult("ns/t@7", "sha256:"+b, 0.9, "one"))},
		},
		"two results on one edge, one without a ref": {
			{"openlineage", viRun(1, "one", viDataset("t", "", sha(d)), y)},
			{"influence", viReport(viResult("sha256:"+d, "sha256:"+b, 0.2, ""), viResult("sha256:"+d, "sha256:"+b, 0.9, "one"))},
		},
		"a build whose output got another digest": {
			{"intoto", viBuild(map[string]string{"sha512": c}, sha(d))},
			{"intoto", viBuild(map[string]string{"sha512": c, "sha256": a}, sha(d))},
		},
		"a build whose input got another digest": {
			{"intoto", viBuild(sha(b), map[string]string{"sha512": c})},
			{"openlineage", viRun(2, "two", viDataset("raw", "", sha(d)), viDataset("t", "", map[string]string{"sha256": a, "sha512": c}))},
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, root, imported := viImport(t, steps)
			if len(imported) != len(steps) {
				t.Fatalf("%d of %d records imported", len(imported), len(steps))
			}
			if code, out, stderr := runOut(t, "verify", "-g", g, "-trust", root); code != 0 || strings.Contains(out, "MISMATCH") {
				t.Errorf("verify exits %d:\n%s%s", code, out, stderr)
			}
		})
	}
}

// viGen returns 2 to 6 random imports over few names, digests and versions.
func viGen(r *rand.Rand) []viStep {
	digits := func(c string) map[string]string {
		m := map[string]string{}
		k := r.IntN(3)
		if k != 1 {
			m["sha256"] = strings.Repeat(c, 64)
		}
		if k != 0 {
			m["sha512"] = strings.Repeat(c, 128)
		}
		return m
	}
	// Mostly one input and one output, so that records meet on an edge.
	const in, out = "aaab", "ddde"
	pick := func(s string) string { return s[r.IntN(len(s)):][:1] }
	dataset := func(set string) string {
		c, v := pick(set), ""
		if r.IntN(2) == 0 {
			v = "1"
		}
		var dg map[string]string
		if r.IntN(4) > 0 {
			dg = digits(c)
		}
		return viDataset("t"+c, v, dg)
	}
	end := func(set string) string {
		c := pick(set)
		return []string{"sha256:" + strings.Repeat(c, 64), "sha512:" + strings.Repeat(c, 128), "sha256:" + strings.Repeat(c, 12),
			"sha512:" + strings.Repeat(c, 12), "ns/t" + c, "ns/t" + c + "@1"}[r.IntN(6)]
	}
	var steps []viStep
	for i, n := 0, 2+r.IntN(5); i < n; i++ {
		switch k := r.IntN(5); {
		case i == 0 || k == 0:
			steps = append(steps, viStep{"openlineage", viRun(i, "job", dataset(in), dataset(out))})
		case k == 1:
			steps = append(steps, viStep{"intoto", viBuild(digits(pick(out)), digits(pick(in)))})
		default:
			var rs []string
			for j, m := 0, 1+r.IntN(2); j < m; j++ {
				rs = append(rs, viResult(end(in), end(out), []float64{0.01, 0.9}[r.IntN(2)], []string{"", fmt.Sprintf("r%d-%d", i, j)}[r.IntN(2)]))
			}
			steps = append(steps, viStep{"influence", viReport(rs...)})
		}
	}
	return steps
}

var viStatus = regexp.MustCompile(`"status": "[a-z_]+"`)

// TestPropertyVerifyAgreesWithImport: on a graph import wrote, with the
// records unchanged and the same trust root, verify reports no difference,
// and impact gives the same statuses with -reverify as without.
func TestPropertyVerifyAgreesWithImport(t *testing.T) {
	const cases = 400
	measured := 0
	for seed := uint64(1); seed <= cases; seed++ {
		g, root, kept := viImport(t, viGen(rand.New(rand.NewPCG(seed, 160))))
		if len(kept) == 0 {
			continue
		}
		describe := func() string {
			var b strings.Builder
			for _, s := range kept {
				fmt.Fprintln(&b, s.kind, s.record)
			}
			return b.String()
		}
		if code, out, stderr := runOut(t, "verify", "-g", g, "-trust", root); code != 0 || regexp.MustCompile(`MISMATCH|NOT_FOUND`).MatchString(out) {
			t.Errorf("seed %d: verify exits %d:\n%s%s\n%s", seed, code, out, stderr, describe())
			continue
		}
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `"score"`) {
			continue
		}
		measured++
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		src := doc["edges"].([]any)[0].(map[string]any)["from"].(string)
		doc["policies"] = []any{map[string]any{"id": "p", "source": src, "trigger": "influence", "threshold": 0.2, "clear_margin": 0.05,
			"accept_evidence": []string{"influence"}, "influence_methods": []string{"m"}}}
		b, _ = json.Marshal(doc)
		write(t, g, b)
		args := []string{"impact", "-g", g, "-e", "dataset_right_revoked:" + src, "-trust", root, "-format", "json"}
		c1, plain, _ := runOut(t, args...)
		c2, again, _ := runOut(t, append(args, "-reverify")...)
		if x, y := viStatus.FindAllString(plain, -1), viStatus.FindAllString(again, -1); c1 != c2 || len(x) == 0 || fmt.Sprint(x) != fmt.Sprint(y) {
			t.Errorf("seed %d: impact exits %d %v, with -reverify %d %v\n%s", seed, c1, x, c2, y, describe())
		}
	}
	if measured < cases/20 {
		t.Errorf("only %d of %d graphs have a measurement", measured, cases)
	}
	t.Logf("%d of %d graphs with a measurement", measured, cases)
}
