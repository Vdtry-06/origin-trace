package intoto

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

func itPick[T any](rng *rand.Rand, xs ...T) T { return xs[rng.Intn(len(xs))] }

// itHex is one of a few hex strings of length n, so descriptors share digests.
func itHex(rng *rand.Rand, n int) string {
	return strings.Repeat(string("0123456789abcdef"[rng.Intn(5)]), n)
}

var itURIs = []string{"s3://b/d", "s3://b/e", "s3://b/d/", "s3://tok@b/d", "file:///p/q", "%zz", ""}

// genDescriptor is a subject or dependency: sha256, gitCommit, md5 only
// (not accepted) or no digest, with a URI from a small pool.
func genDescriptor(rng *rand.Rand) ResourceDescriptor {
	d := ResourceDescriptor{Name: itPick(rng, "", "model.bin", "data"), URI: itPick(rng, itURIs...)}
	switch rng.Intn(6) {
	case 0:
		d.Digest = map[string]string{"gitCommit": itHex(rng, 40)}
	case 1:
		d.Digest = map[string]string{"md5": itHex(rng, 32)}
	case 2:
	default:
		d.Digest = map[string]string{"sha256": itHex(rng, 64)}
	}
	return d
}

// genExisting is a graph to import into: datasets without digest at the
// pool's URIs (several at one URI), artifacts with digests, and built_from
// edges, some with the same key, some with IDs holding " -[" or "|".
func genExisting(rng *rand.Rand) *lineage.Graph {
	if rng.Intn(4) == 0 {
		return nil
	}
	g := &lineage.Graph{Version: lineage.Version}
	n := 1 + rng.Intn(10)
	for i := 0; i < n; i++ {
		a := lineage.Artifact{ID: itPick(rng, "ds", "x -[built_from]-> y", "a|b") + fmt.Sprint(i), Kind: itPick(rng, "dataset", DefaultKind, "model")}
		if rng.Intn(3) == 0 {
			a.SetDigest("sha256:" + itHex(rng, 64))
		}
		if rng.Intn(3) > 0 {
			a.URI = itPick(rng, "s3://b/d", "s3://b/e", "file:///p/q")
		}
		if rng.Intn(6) == 0 {
			a.Series = []lineage.Membership{{Version: "v1", Basis: lineage.BasisName, Source: lineage.SourceGraphV0}}
		}
		if rng.Intn(5) == 0 {
			a.Names = []lineage.Name{{Name: a.ID, Basis: lineage.BasisURI, Source: lineage.SourceOpenLineage, URI: a.URI}}
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	for k := rng.Intn(3 * n); k > 0; k-- {
		e := lineage.Edge{From: g.Artifacts[rng.Intn(n)].ID, To: g.Artifacts[rng.Intn(n)].ID, Relation: itPick(rng, Relation, Relation, "other")}
		if rng.Intn(2) == 0 {
			e.Evidence = []lineage.Evidence{{Type: lineage.Execution, Ref: itPick(rng, "att0", "att1"),
				Verification: itPick(rng, lineage.SignatureValid, lineage.Unverified)}}
		}
		g.Edges = append(g.Edges, e)
	}
	return g
}

// genStatements are SLSA provenance statements (and a few of another
// predicate type) over the descriptor pool.
func genStatements(rng *rand.Rand, n int) []Statement {
	var sts []Statement
	for i := 0; i < n; i++ {
		var subj, deps []ResourceDescriptor
		for k := 1 + rng.Intn(2); k > 0; k-- {
			subj = append(subj, genDescriptor(rng))
		}
		for k := rng.Intn(4); k > 0; k-- {
			deps = append(deps, genDescriptor(rng))
		}
		pred, _ := json.Marshal(map[string]any{
			"buildDefinition": map[string]any{"buildType": "t", "resolvedDependencies": deps},
			"runDetails": map[string]any{"builder": map[string]any{"id": itPick(rng, "ci", "ci2")},
				"metadata": map[string]any{"finishedOn": itPick(rng, "2026-01-01T00:00:00Z", "", "soon")}},
		})
		sts = append(sts, Statement{Type: "https://in-toto.io/Statement/v1", Subject: subj,
			PredicateType: itPick(rng, SLSAProvenance1, SLSAProvenance1, SLSAProvenance1, "https://example.com/other"), Predicate: pred,
			Signer: itPick(rng, "", "key1"), Source: itPick(rng, "att0", "att1", "att2", ""),
			Verification: itPick(rng, lineage.SignatureValid, lineage.Unverified, lineage.InvalidSignature),
			SourceFile:   "a.jsonl", Digest: itPick(rng, "", "sha256:"+itHex(rng, 64))})
	}
	return sts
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
// graph (byte for byte) and issues of the code before #34, with and without
// joining by URI, and again when the result is imported into.
func TestMatchesReference(t *testing.T) {
	joined := 0
	for seed := int64(0); seed < 3000; seed++ {
		rng := rand.New(rand.NewSource(seed))
		existing := genExisting(rng)
		opt := Options{JoinByURI: rng.Intn(2) == 0, SubjectKind: itPick(rng, "", "model"), DependencyKind: itPick(rng, "", "dataset")}
		for round := 0; round < 2; round++ {
			sts := genStatements(rng, 1+rng.Intn(8))
			g, issues := ToGraphWith(sts, existing, opt)
			rg, rissues, _ := refToGraphWith(sts, existing, opt)
			if !bytes.Equal(graphJSON(t, g), graphJSON(t, rg)) {
				t.Fatalf("seed %d round %d: graph differs from the reference:\n%s\nwant:\n%s", seed, round, graphJSON(t, g), graphJSON(t, rg))
			}
			issues = withoutCodes(t, issues)
			rissues = clearCodes(rissues)
			if !reflect.DeepEqual(issues, rissues) {
				t.Fatalf("seed %d round %d: issues differ:\n%v\nwant:\n%v", seed, round, issues, rissues)
			}
			for _, i := range issues {
				if strings.Contains(i.Message, "joined to") {
					joined++
				}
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
