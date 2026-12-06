package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// signedBuilds writes one signed SLSA statement per dependency, each with
// its own model subject, and one trust root for all of them.
func signedBuilds(t *testing.T, dir string, deps map[string]string) (atts map[string]string, root string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atts = map[string]string{}
	for name, dep := range deps {
		st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1",
	 "subject":[{"name":"model-%s.bin","digest":{"sha256":"%x"}}],
	 "predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/train/v1","externalParameters":{},
	   "resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`,
			name, []byte(strings.Repeat(name, 32)), dep)
		sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
		env, _ := json.Marshal(map[string]any{
			"payloadType": "application/vnd.in-toto+json",
			"payload":     base64.StdEncoding.EncodeToString([]byte(st)),
			"signatures":  []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}},
		})
		atts[name] = filepath.Join(dir, name+".intoto.jsonl")
		write(t, atts[name], env)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root = filepath.Join(dir, "trust.json")
	write(t, root, b)
	return atts, root
}

// sortedGraph is the graph's artifacts and edges, sorted, as JSON.
func sortedGraph(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var g lineage.Graph
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	sort.Slice(g.Artifacts, func(i, j int) bool { return g.Artifacts[i].ID < g.Artifacts[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool { return g.Edges[i].Key() < g.Edges[j].Key() })
	out, _ := json.MarshalIndent(struct {
		A []lineage.Artifact
		E []lineage.Edge
	}{g.Artifacts, g.Edges}, "", " ")
	return string(out)
}

// TestImportOrderByName (review of #78, F5): builds B and C name
// s3://bucket/data.csv without a digest, build A with one. Importing B, A,
// C gives the graph A, B, C gives, and verify exits 0 on both. Before, A
// gave B's location artifact its digest: verify reported B's edge as a
// wrong edge, and C was skipped ("ID already an artifact").
func TestImportOrderByName(t *testing.T) {
	const loc = `{"name":"data","uri":"s3://bucket/data.csv"}`
	deps := map[string]string{
		"a": `{"name":"data","uri":"s3://bucket/data.csv","digest":{"sha256":"` + strings.Repeat("d", 64) + `"}}`,
		"b": loc, "c": loc,
	}
	dir := t.TempDir()
	atts, root := signedBuilds(t, dir, deps)
	graphs := map[string]string{}
	for _, order := range []string{"bac", "abc"} {
		g := filepath.Join(dir, order+".json")
		for _, name := range order {
			runOK(t, 0, "import", "intoto", atts[string(name)], "-into", g, "-trust", root, "-subject-kind", "model")
		}
		if out := runOK(t, 0, "verify", "-g", g, "-trust", root); !strings.Contains(out, "0 discrepancies") && strings.Contains(out, "discrepanc") {
			t.Errorf("%s: verify:\n%s", order, out)
		}
		graphs[order] = sortedGraph(t, g)
	}
	if graphs["bac"] != graphs["abc"] {
		t.Errorf("B,A,C:\n%s\nA,B,C:\n%s", graphs["bac"], graphs["abc"])
	}
	if n := strings.Count(graphs["abc"], `"ByName": true`) + strings.Count(graphs["abc"], `"by_name": true`); n != 4 {
		t.Errorf("by_name evidence: %d, want 4 (B and C):\n%s", n, graphs["abc"])
	}
}

// TestImportOrderWithOpenLineage (review of #78, round 3, P2): an
// OpenLineage run reads s3://bucket/data.csv (O); build A names it with a
// digest, build B without one. verify exits 0 in all four orders. With O
// first, an event on the location reaches the same artifacts whichever of
// A and B comes next; the other two orders are pinned as they are.
func TestImportOrderWithOpenLineage(t *testing.T) {
	dir := t.TempDir()
	atts, root := signedBuilds(t, dir, map[string]string{
		"a": `{"name":"data","uri":"s3://bucket/data.csv","digest":{"sha256":"` + strings.Repeat("d", 64) + `"}}`,
		"b": `{"name":"data","uri":"s3://bucket/data.csv"}`,
	})
	ol := filepath.Join(dir, "events.jsonl")
	ev := func(typ string) string {
		return `{"eventType":"` + typ + `","eventTime":"2026-12-01T00:00:00Z","producer":"https://example.com/p","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",` +
			`"run":{"runId":"0190a000-0000-7000-8000-000000000001"},"job":{"namespace":"jobs","name":"report"},` +
			`"inputs":[{"namespace":"s3://bucket","name":"data.csv"}],"outputs":[{"namespace":"s3://bucket","name":"report.csv"}]}`
	}
	write(t, ol, []byte(ev("START")+"\n"+ev("COMPLETE")+"\n"))
	imports := map[byte][]string{
		'O': {"import", "openlineage", ol},
		'A': {"import", "intoto", atts["a"], "-trust", root, "-subject-kind", "model"},
		'B': {"import", "intoto", atts["b"], "-trust", root, "-subject-kind", "model"},
	}
	reached := map[string]string{}
	for _, order := range []string{"OAB", "OBA", "AOB", "BOA"} {
		g := filepath.Join(dir, order+".json")
		for i := range order {
			runOK(t, 0, append(imports[order[i]], "-into", g)...)
		}
		runOK(t, 0, "verify", "-g", g, "-trust", root)
		out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:s3://bucket/data.csv", "-o", "json")
		var rep struct {
			Results []struct {
				Findings []struct{ Artifact, Status string }
			}
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Results) != 1 {
			t.Fatalf("%s: %v\n%s", order, err, out)
		}
		var got []string
		for _, f := range rep.Results[0].Findings {
			got = append(got, f.Artifact+"="+f.Status)
		}
		sort.Strings(got)
		reached[order] = strings.Join(got, " ")
	}
	// O first: the dataset takes A's digest whether B comes before A or
	// after, and the event reaches all three.
	all := "s3://bucket/report.csv=affected sha256:616161616161=affected sha256:626262626262=needs_review"
	// Pinned, not wanted (docs/limits.md): an artifact keeps the ID it had
	// first. A first: A's input is sha256:dddd…, which OpenLineage joins by
	// uri, and B's entry gets its own location s3://bucket/data.csv; the
	// event names only that one. B first: B's location is made by import
	// intoto, which never takes a digest (so in-toto entries alone do not
	// depend on order), and A's input is a second artifact. v0.19.1, which
	// skipped B, reached A's model in the B, O, A order.
	want := map[string]string{
		"OAB": all, "OBA": all,
		"AOB": "sha256:626262626262=needs_review",
		"BOA": "s3://bucket/report.csv=affected sha256:626262626262=needs_review",
	}
	for order, w := range want {
		if reached[order] != w {
			t.Errorf("%s reached %s, want %s", order, reached[order], w)
		}
	}
}
