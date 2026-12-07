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
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

const (
	whTable = "postgres://db.example.com:5432/shop.public.orders"
	whModel = "sha256:aaaaaaaaaaaa"
)

// signedTrain writes a signed SLSA attestation for model.bin built from
// dep (one resolvedDependencies entry, as JSON) and a training script, and
// the trust root that verifies it. Returns the two paths.
func signedTrain(t *testing.T, dir, dep string) (att, root string) {
	t.Helper()
	st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1",
	 "subject":[{"name":"model.bin","digest":{"sha256":"%s"}}],
	 "predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/train/v1","externalParameters":{},
	   "resolvedDependencies":[%s,{"name":"train.py","digest":{"sha256":"%s"}}]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`,
		strings.Repeat("a", 64), dep, strings.Repeat("b", 64))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
	env, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString([]byte(st)),
		"signatures":  []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	att = filepath.Join(dir, "train.intoto.jsonl")
	write(t, att, env)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	root = filepath.Join(dir, "trust.json")
	write(t, root, b)
	return att, root
}

// tableEvents: two nightly loads write versions v1 and v2 of the table.
// versioned false: the loads send no version facet.
func tableEvents(t *testing.T, dir string, versioned bool) string {
	t.Helper()
	var lines []string
	for i, v := range []string{"v1", "v2"} {
		facets := ""
		if versioned {
			facets = `,"facets":{"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet","datasetVersion":"` + v + `"}}`
		}
		lines = append(lines, fmt.Sprintf(`{"eventType":"COMPLETE","eventTime":"2026-11-2%dT00:00:00Z","producer":"https://example.com","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":"0190a000-0000-7000-8000-00000000000%d"},"job":{"namespace":"airflow://scheduler.example.com","name":"shop.load_orders"},"inputs":[{"namespace":"s3://raw-orders","name":"day%d"}],"outputs":[{"namespace":"postgres://db.example.com:5432","name":"shop.public.orders"%s}]}`,
			i+1, i+1, i+1, facets))
	}
	p := filepath.Join(dir, "events.jsonl")
	write(t, p, []byte(strings.Join(lines, "\n")+"\n"))
	return p
}

// whGraph imports the events and the attestation in the given order.
func whGraph(t *testing.T, dep string, versioned, intotoFirst bool, flags ...string) (g, root string) {
	t.Helper()
	dir := t.TempDir()
	att, root := signedTrain(t, dir, dep)
	events := tableEvents(t, dir, versioned)
	g = filepath.Join(dir, "graph.json")
	steps := [][]string{
		append([]string{"import", "openlineage", events, "-into", g}, flags...),
		append([]string{"import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model"}, flags...),
	}
	if intotoFirst {
		steps[0], steps[1] = steps[1], steps[0]
	}
	for _, s := range steps {
		runOK(t, 0, s...)
	}
	runOK(t, 0, "validate", g)
	return g, root
}

// TestWarehouseJoin is Phase 14's key test: a signed SLSA attestation names
// the table without a version; OpenLineage records versions v1 and v2.
func TestWarehouseJoin(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	dep := `{"uri":"` + whTable + `"}`
	var outs []string
	for _, intotoFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("intoto first %v", intotoFirst), func(t *testing.T) {
			g, root := whGraph(t, dep, true, intotoFirst)
			loaded, err := lineage.Load(g)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, a := range loaded.Artifacts {
				ids = append(ids, a.ID)
			}
			if got := strings.Join(ids, " "); !strings.Contains(got, whTable+" ") || !strings.Contains(got, whTable+"@v1") || !strings.Contains(got, whTable+"@v2") {
				t.Fatalf("artifacts %s", got)
			}

			// On the table: both versions and the model.
			out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable)
			if !strings.Contains(out, "the event applies to its 3 artifacts") || !strings.Contains(out, "NEEDS_REVIEW  "+whModel) {
				t.Errorf("event on the table:\n%s", out)
			}

			// On v1: the model was trained on some version: needs review,
			// and a result with only needs_review exits 3.
			out = runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable+"@v1")
			reason := whTable + " has no version: which version was used is not known (the event is on " + whTable + "@v1)"
			if !strings.Contains(out, "affected=0 needs_review=1 cleared=0") || !strings.Contains(out, "NEEDS_REVIEW  "+whModel) || !strings.Contains(out, reason) {
				t.Errorf("event on v1:\n%s", out)
			}
			outs = append(outs, out)
			for _, f := range []string{"md", "html", "json"} {
				rep := runOK(t, 3, "audit", "-g", g, "-e", "dataset_right_revoked:"+whTable+"@v1", "-trust", root, "-reverify", "-o", f)
				if !strings.Contains(rep, "has no version: which version was used is not known") {
					t.Errorf("audit -o %s does not give the reason", f)
				}
				if f == "md" && (!strings.Contains(rep, "**NEEDS_REVIEW** | "+whModel) || !strings.Contains(rep, "name\\_joins\\_without\\_version")) {
					t.Errorf("audit -o md:\n%s", rep)
				}
			}

			// A version that is not in the graph: exit 1.
			runOK(t, 1, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable+"@v7")

			// The signed record still verifies, and supports both its edges
			// (2 evidence each); the OpenLineage evidence is skipped.
			if out := runOK(t, 0, "verify", "-g", g, "-trust", root); strings.Contains(out, "DISCREPANCY") || !strings.Contains(out, "ok=4 skipped=2") {
				t.Errorf("verify:\n%s", out)
			}
			// Moved to a version the record does not name: a discrepancy.
			b, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			moved := strings.Replace(string(b), `"from": "`+whTable+`",`, `"from": "`+whTable+`@v2",`, 1)
			if moved == string(b) {
				t.Fatal("no edge from the table")
			}
			bad := filepath.Join(filepath.Dir(g), "moved.json")
			write(t, bad, []byte(moved))
			if out := runOK(t, 4, "verify", "-g", bad, "-trust", root); !strings.Contains(out, "wrong edge: the record does not derive "+whModel+" from "+whTable+"@v2") {
				t.Errorf("verify on a moved edge:\n%s", out)
			}
			out = runOK(t, 0, "coverage", "-g", g)
			if !strings.Contains(out, "name_joins_without_version           1/") {
				t.Errorf("coverage:\n%s", out)
			}
		})
	}
	if len(outs) == 2 && outs[0] != outs[1] {
		t.Errorf("the import order changes the result:\n%s\n---\n%s", outs[0], outs[1])
	}
}

// TestWarehouseJoinWithVersion: originTrace_datasetVersion names the version.
func TestWarehouseJoinWithVersion(t *testing.T) {
	dep := `{"uri":"` + whTable + `","annotations":{"originTrace_datasetVersion":"v1"}}`
	for _, intotoFirst := range []bool{false, true} {
		g, _ := whGraph(t, dep, true, intotoFirst)
		if out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable+"@v1"); !strings.Contains(out, "NEEDS_REVIEW  "+whModel) {
			t.Errorf("event on v1:\n%s", out)
		}
		if out := runOK(t, 0, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable+"@v2"); strings.Contains(out, whModel) {
			t.Errorf("event on v2 reaches the model trained on v1:\n%s", out)
		}
		if out := runOK(t, 0, "coverage", "-g", g); strings.Contains(out, "name_joins_without_version") {
			t.Errorf("coverage shows the empty metric:\n%s", out)
		}
	}
}

// TestWarehouseJoinVersionWithoutFacet: the attestation names version v9;
// OpenLineage sends no version facet, so it records the table only.
func TestWarehouseJoinVersionWithoutFacet(t *testing.T) {
	dep := `{"uri":"` + whTable + `","annotations":{"originTrace_datasetVersion":"v9"}}`
	for _, intotoFirst := range []bool{false, true} {
		g, _ := whGraph(t, dep, false, intotoFirst)
		loaded, err := lineage.Load(g)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range loaded.Artifacts {
			if a.ID == whTable+"@v9" {
				found = len(a.Series) == 1 && a.Series[0].Ref() == whTable+"@v9"
			}
		}
		if !found {
			t.Fatalf("no %s@v9 in series %s: %+v", whTable, whTable, loaded.Artifacts)
		}
		out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable)
		if !strings.Contains(out, "NEEDS_REVIEW  "+whModel) {
			t.Errorf("the event on the table does not reach the model:\n%s", out)
		}
	}
}

// TestWarehouseJoinOff: -join-by-uri=false skips the dependency, as before.
func TestWarehouseJoinOff(t *testing.T) {
	g, _ := whGraph(t, `{"uri":"`+whTable+`"}`, true, false, "-join-by-uri=false")
	if out := runOK(t, 0, "impact", "-g", g, "-e", "dataset_right_revoked:"+whTable); strings.Contains(out, whModel) {
		t.Errorf("reached the model without the join:\n%s", out)
	}
}

// TestWarehouseJoinRealEvents: events recorded from real Airflow and dbt
// runs with the host configured as DB.E2E.Internal (dbt-ol keeps the case,
// #54), and an attestation that trains on the last table without a digest:
// an event on the source table reaches the model, which needs review
// (it names the table without a digest).
func TestWarehouseJoinRealEvents(t *testing.T) {
	const real = "../../pkg/ingest/openlineage/testdata/real/"
	dir := t.TempDir()
	att, root := signedTrain(t, dir, `{"uri":"postgres://db.e2e.internal:5432/shop.analytics.features"}`)
	g := filepath.Join(dir, "graph.json")
	runOK(t, 0, "import", "openlineage", real+"airflow-load-orders-upper-host.jsonl", real+"dbt-run-upper-host.jsonl", "-into", g)
	runOK(t, 0, "import", "intoto", att, "-into", g, "-trust", root, "-subject-kind", "model")
	out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:postgres://DB.E2E.Internal:5432/shop.landing.orders")
	if !strings.Contains(out, "NEEDS_REVIEW  "+whModel) {
		t.Errorf("landing.orders does not reach the model through raw, stg_orders and features:\n%s", out)
	}
	b, err := os.ReadFile(g)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"name": "postgres://db.e2e.internal:5432/shop.analytics.features"`) {
		t.Error("the join is not recorded in names")
	}
	if strings.Contains(string(b), "DB.E2E.Internal") {
		t.Error("the uppercase host reached graph.json")
	}
}
