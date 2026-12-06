package main

import (
	"bytes"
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

// TestImportOrderByName (review of #78, F5; round 3, P2): builds B and C
// name s3://bucket/data.csv without a digest, build A with one. In every
// order verify exits 0 and B's and C's evidence is by_name (it binds no
// from_digest). The graphs may differ in shape: in B, A, C the location
// takes A's digest, in A, B, C it does not (an artifact keeps the ID it
// had first). What an event reaches in each order is pinned in
// internal/tracebug (TestImportOrderReach). Before F5, A gave B's location
// its digest and verify then reported B's edge as a wrong edge, and C was
// skipped ("ID already an artifact").
func TestImportOrderByName(t *testing.T) {
	const loc = `{"name":"data","uri":"s3://bucket/data.csv"}`
	deps := map[string]string{
		"a": `{"name":"data","uri":"s3://bucket/data.csv","digest":{"sha256":"` + strings.Repeat("d", 64) + `"}}`,
		"b": loc, "c": loc,
	}
	dir := t.TempDir()
	atts, root := signedBuilds(t, dir, deps)
	for _, order := range []string{"bac", "abc", "cba"} {
		g := filepath.Join(dir, order+".json")
		for _, name := range order {
			runOK(t, 0, "import", "intoto", atts[string(name)], "-into", g, "-trust", root, "-subject-kind", "model")
		}
		runOK(t, 0, "verify", "-g", g, "-trust", root)
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		var graph lineage.Graph
		if err := json.Unmarshal(b, &graph); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range graph.Edges {
			for _, ev := range e.Evidence {
				if ev.ByName {
					n++
					if ev.FromDigest != "" {
						t.Errorf("%s: by_name evidence binds %s", order, ev.FromDigest)
					}
				}
			}
		}
		if n != 4 {
			t.Errorf("%s: by_name evidence: %d, want 4 (B and C)", order, n)
		}
	}
}

// TestImportOrderWithOpenLineage (review of #78, round 3, P2): an
// OpenLineage run reads s3://bucket/data.csv (O); build A names it with a
// digest, build B without one. verify exits 0 in all four orders. An event
// on the location reaches the same artifacts in three of them; A, O, B is
// pinned as it is.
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
	// The location takes A's digest unless A came first, and the event
	// reaches all three.
	all := "s3://bucket/report.csv=affected sha256:616161616161=affected sha256:626262626262=needs_review"
	// Pinned, not wanted (docs/limits.md): an artifact keeps the ID it had
	// first. A first: A's input is sha256:dddd…, which OpenLineage joins by
	// uri, and B's entry gets its own location s3://bucket/data.csv; the
	// event names only that one.
	want := map[string]string{
		"OAB": all, "OBA": all, "BOA": all,
		"AOB": "sha256:626262626262=needs_review",
	}
	for order, w := range want {
		if reached[order] != w {
			t.Errorf("%s reached %s, want %s", order, reached[order], w)
		}
	}
}

// signedStatements writes one signed SLSA statement per entry (subject and
// dependency JSON), and one trust root for all of them.
func signedStatements(t *testing.T, dir string, stmts map[string][2]string) (map[string]string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	atts := map[string]string{}
	for name, sd := range stmts {
		st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[%s],"predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/b/v1","externalParameters":{},"resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`, sd[0], sd[1])
		sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
		env, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString([]byte(st)),
			"signatures": []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}}})
		atts[name] = filepath.Join(dir, name+".intoto.jsonl")
		write(t, atts[name], env)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root := filepath.Join(dir, "trust.json")
	write(t, root, b)
	return atts, root
}

// TestJoinByURIOnACycle (review of #78, final review): B1 builds model m1
// from s3://b/data.csv, named without a digest; B3 builds the file at
// s3://b/data.csv (digest d1) from m1. The location takes d1, and B1's
// by_name edge location -> m1 closes the cycle location -> m1 -> location:
// the import failed with "nothing written". Refusing the join (0feb2f3)
// lost lineage elsewhere; now the by_name edge yields, with a cycle
// warning. In the other order nothing is joined and nothing yields. Both
// orders exit 0, give a valid graph, and verify.
func TestJoinByURIOnACycle(t *testing.T) {
	m1 := strings.Repeat("1", 64)
	dir := t.TempDir()
	atts, root := signedStatements(t, dir, map[string][2]string{
		"b1": {`{"name":"m1","digest":{"sha256":"` + m1 + `"}}`, `{"name":"data","uri":"s3://b/data.csv"}`},
		"b3": {`{"name":"data","uri":"s3://b/data.csv","digest":{"sha256":"` + strings.Repeat("e", 64) + `"}}`, `{"name":"m1","digest":{"sha256":"` + m1 + `"}}`},
	})
	for _, order := range [][]string{{"b1", "b3"}, {"b3", "b1"}} {
		g := filepath.Join(dir, strings.Join(order, "-")+".json")
		var out string
		for _, name := range order {
			var o, e bytes.Buffer
			if code := run([]string{"import", "intoto", atts[name], "-into", g, "-trust", root}, &o, &e); code != 0 {
				t.Fatalf("%v: import %s: exit %d\n%s%s", order, name, code, o.String(), e.String())
			}
			out = o.String() + e.String()
		}
		yielded := strings.Contains(out, "edge s3://b/data.csv -[built_from]-> sha256:111111111111 removed: recorded only by records that name the input without a digest (by_name)")
		if yielded != (order[0] == "b1") {
			t.Errorf("%v: cycle warning %v:\n%s", order, yielded, out)
		}
		runOK(t, 0, "validate", g)
		runOK(t, 0, "verify", "-g", g, "-trust", root)
	}
}
