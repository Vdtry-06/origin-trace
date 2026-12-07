package openlineage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// olPick returns one of xs.
func olPick[T any](rng *rand.Rand, xs ...T) T { return xs[rng.Intn(len(xs))] }

// olDigest is one of a few sha256 digests, so datasets share content.
func olDigest(rng *rand.Rand) string {
	return "sha256:" + strings.Repeat(string("0123456789abcdef"[rng.Intn(4)]), 64)
}

// genExisting is a graph to import into: artifacts with and without
// version, digest and URI (several with the same URI), name joins, aliases,
// and edges, some with the same key, some with IDs holding " -[" or "|".
func genExisting(rng *rand.Rand) *lineage.Graph {
	if rng.Intn(4) == 0 {
		return nil
	}
	g := &lineage.Graph{Version: lineage.Version}
	n := 1 + rng.Intn(12)
	for i := 0; i < n; i++ {
		a := lineage.Artifact{ID: olPick(rng, "s3://b", "s3://b/", "x -[r]-> y", "a|b", "postgres://h/t") + fmt.Sprint(i), Kind: "dataset"}
		switch rng.Intn(5) {
		case 0:
			a.ID = olPick(rng, "s3://b/d", "s3://b/e", "file:///p/q") // the ID an import would give
		case 1:
			a.SetDigest(olDigest(rng))
		}
		if rng.Intn(2) == 0 {
			a.URI = olPick(rng, "s3://b/d", "s3://b/e", "file:///p/q", "s3://b/f")
		}
		if rng.Intn(5) == 0 {
			a.Series = []lineage.Membership{{Series: olPick(rng, "s3://b/d", "s3://b/e"), Version: olPick(rng, "v1", "v2"), Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		}
		if rng.Intn(5) == 0 {
			a.Names = append(a.Names, lineage.Name{Name: olPick(rng, "s3://b/d", "s3://b/e", "file:///p/q"), Basis: lineage.BasisURI,
				Source: olPick(rng, "openlineage", "other"), URI: a.URI})
		}
		if rng.Intn(8) == 0 {
			series, version, _ := strings.Cut(olPick(rng, "s3://b/d@v3", "s3://b/e@v1"), "@")
			a.Series = append(a.Series, lineage.Membership{Series: series, Version: version, Basis: lineage.BasisDigest, Source: lineage.SourceGraphV0})
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	for k := rng.Intn(3 * n); k > 0; k-- {
		f, t := g.Artifacts[rng.Intn(n)].ID, g.Artifacts[rng.Intn(n)].ID
		e := lineage.Edge{From: f, To: t, Relation: olPick(rng, "ns/job0", "ns/job1", "r")}
		if rng.Intn(2) == 0 {
			e.Evidence = []lineage.Evidence{{Type: lineage.Execution, Ref: olPick(rng, "run0", "run1", "old")}}
		}
		g.Edges = append(g.Edges, e)
	}
	return g
}

// genDataset is one of a small pool of datasets: joinable or not, with user
// information, with or without version and digest facets.
func genDataset(rng *rand.Rand) Dataset {
	d := Dataset{Namespace: olPick(rng, "s3://b", "s3://b", "s3://tok@b", "postgres://h", "file"),
		Name: olPick(rng, "d", "e", "f", "/d", "/p/q", "t")}
	facets := map[string]json.RawMessage{}
	switch rng.Intn(6) {
	case 0:
		facets[VersionFacet] = json.RawMessage(fmt.Sprintf(`{"datasetVersion":%q}`, olPick(rng, "v1", "v2", "v3", "")))
	case 1:
		facets[VersionFacet] = json.RawMessage(`{"_deleted":true}`)
	}
	if rng.Intn(3) == 0 {
		alg, hex, _ := strings.Cut(olDigest(rng), ":")
		facets[DigestFacet] = json.RawMessage(fmt.Sprintf(`{%q:%q}`, alg, hex))
	}
	if len(facets) > 0 {
		d.Facets = facets
	}
	return d
}

// genEvents is a stream of run events: several events per run, runs that
// complete, fail or never end, datasets shared between runs.
func genEvents(rng *rand.Rand, runs int) []Event {
	var evs []Event
	for r := 0; r < runs; r++ {
		job := &Job{Namespace: "ns", Name: fmt.Sprintf("job%d", rng.Intn(3))}
		id := fmt.Sprintf("run%d", rng.Intn(runs+2))
		datasets := func() []Dataset {
			var ds []Dataset
			for k := rng.Intn(4); k > 0; k-- {
				ds = append(ds, genDataset(rng))
			}
			return ds
		}
		evs = append(evs, Event{EventType: "START", EventTime: "2026-01-01T00:00:00Z", Run: &Run{RunID: id}, Job: job,
			Inputs: datasets(), Source: "events.jsonl"})
		end := olPick(rng, Complete, Complete, Complete, Fail, "")
		if end != "" {
			evs = append(evs, Event{EventType: end, EventTime: olPick(rng, "2026-01-01T00:01:00Z", "not a time"),
				Run: &Run{RunID: id}, Job: job, Inputs: datasets(), Outputs: datasets(), Source: "events.jsonl"})
		}
	}
	rng.Shuffle(len(evs), func(i, j int) {
		if rng.Intn(4) == 0 {
			evs[i], evs[j] = evs[j], evs[i]
		}
	})
	return evs
}

// withoutTableWarnings drops the warning about tables not named as
// OpenLineage names them (Phase 14), which the reference predates. The
// generated events name no table an in-toto dependency created, so the
// graphs stay the same.
func withoutTableWarnings(issues []lineage.Issue) []lineage.Issue {
	var out []lineage.Issue
	for _, is := range issues {
		if !strings.Contains(is.Message, "not a table named as OpenLineage names it") {
			out = append(out, is)
		}
	}
	return out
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
// graph (byte for byte), issues and stats of the code before #34, with and
// without joining by URI, and again when the result is imported into.
func TestMatchesReference(t *testing.T) {
	joined := 0
	for seed := int64(0); seed < 3000; seed++ {
		rng := rand.New(rand.NewSource(seed))
		existing := genExisting(rng)
		opt := Options{JoinByURI: rng.Intn(2) == 0}
		for round := 0; round < 2; round++ {
			events := genEvents(rng, 1+rng.Intn(10))
			g, issues, st := ToGraphWith(events, existing, opt)
			rg, rissues, rst, _ := refToGraphWith(events, existing, opt)
			issues = withoutTableWarnings(issues)
			if !bytes.Equal(graphJSON(t, g), graphJSON(t, rg)) {
				t.Fatalf("seed %d round %d: graph differs from the reference:\n%s\nwant:\n%s", seed, round, graphJSON(t, g), graphJSON(t, rg))
			}
			issues = withoutCodes(t, issues)
			rissues = clearCodes(rissues)
			if !reflect.DeepEqual(issues, rissues) || st != rst {
				t.Fatalf("seed %d round %d: issues or stats differ:\n%v %+v\nwant:\n%v %+v", seed, round, issues, st, rissues, rst)
			}
			for _, a := range g.Artifacts {
				joined += len(a.NameJoins())
			}
			if g == nil || lineage.HasErrors(issues) {
				break
			}
			existing = g
		}
	}
	if joined == 0 {
		t.Error("no import joined by URI: the generator does not reach that path")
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
