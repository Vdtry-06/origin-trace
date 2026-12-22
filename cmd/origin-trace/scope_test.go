package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// scopeExample is examples/slsa-build with both statements signed again by
// a new key named ci-runner-2026, under a trust root whose scopes bind each
// runner to its builder (RFC 0004, acceptance criterion 5, without the
// forgery count of RFC 0003). It returns the directory.
func scopeExample(t *testing.T, scoped bool) string {
	t.Helper()
	dir := t.TempDir()
	ci, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gpu, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"preprocess.intoto.jsonl", "train.intoto.jsonl"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", "slsa-build", name))
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(b), &env); err != nil {
			t.Fatal(err)
		}
		payload, _ := base64.StdEncoding.DecodeString(env.Payload)
		h := sha256.Sum256(trust.PAE(env.PayloadType, payload))
		sig, _ := ecdsa.SignASN1(rand.Reader, ci, h[:])
		out, _ := json.Marshal(map[string]any{"payloadType": env.PayloadType, "payload": env.Payload,
			"signatures": []map[string]string{{"keyid": "ci-runner-2026", "sig": base64.StdEncoding.EncodeToString(sig)}}})
		write(t, filepath.Join(dir, name), append(out, '\n'))
	}
	pemOf := func(k *ecdsa.PrivateKey) string {
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	keys := []map[string]any{
		{"keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(ci), "status": "trusted"},
		{"keyid": "gpu-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": pemOf(gpu), "status": "trusted"},
	}
	root := map[string]any{"keys": keys}
	if scoped {
		root["version"] = trust.VersionV1
		keys[0]["scope"] = map[string]any{"evidence": []string{"execution", "integrity"}, "builders": []string{"https://ci.example.com/runners/cpu"}}
		keys[1]["scope"] = map[string]any{"evidence": []string{"execution", "integrity"}, "builders": []string{"https://ci.example.com/runners/gpu-a100"}}
	}
	b, _ := json.Marshal(root)
	write(t, filepath.Join(dir, "trust.json"), b)
	return dir
}

func runBoth(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != want {
		t.Fatalf("%v: exit %d, want %d\nstdout: %s\nstderr: %s", args, code, want, out.String(), errb.String())
	}
	return out.String(), errb.String()
}

func TestScopeSLSABuild(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		dir := scopeExample(t, scoped)
		g, tr := filepath.Join(dir, "graph.json"), filepath.Join(dir, "trust.json")
		runBoth(t, 0, "import", "intoto", filepath.Join(dir, "preprocess.intoto.jsonl"), "-into", g, "-trust", tr, "-subject-kind", "dataset")
		out, errs := runBoth(t, 0, "import", "intoto", filepath.Join(dir, "train.intoto.jsonl"), "-into", g, "-trust", tr, "-subject-kind", "model")
		wantStatus, wantWarn := "verification: valid=1", ""
		if scoped {
			wantStatus = "verification: out_of_scope=1"
			wantWarn = "ci-runner-2026 is trusted for builders https://ci.example.com/runners/cpu, not https://ci.example.com/runners/gpu-a100"
		}
		if !strings.Contains(out, wantStatus) || !strings.Contains(errs, wantWarn) {
			t.Fatalf("scoped %t: train import:\n%s\n%s", scoped, out, errs)
		}
		// Require verified evidence and revoke the cleaned photos.
		b, _ := os.ReadFile(g)
		var graph lineage.Graph
		if err := json.Unmarshal(b, &graph); err != nil {
			t.Fatal(err)
		}
		graph.Policies = []lineage.Policy{{ID: "verified", Source: "sha256:2329964a2db7", Trigger: lineage.TriggerUse, RequireVerified: true}}
		b, _ = json.MarshalIndent(&graph, "", "  ")
		write(t, g, b)
		want := 3 // affected
		imp, _ := runBoth(t, want, "impact", "-g", g, "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", tr, "-format", "json")
		var rep struct {
			Results []struct {
				Findings []struct {
					Artifact, Status string
					Path             []struct{ Note string }
				}
			}
		}
		if err := json.Unmarshal([]byte(imp), &rep); err != nil {
			t.Fatal(err)
		}
		f := rep.Results[0].Findings[0]
		if f.Artifact != "sha256:a3bc7702f692" {
			t.Fatalf("finding %+v", f)
		}
		if !scoped && f.Status != "affected" {
			t.Fatalf("unscoped: %+v", f)
		}
		if scoped && (f.Status != "needs_review" || !strings.Contains(f.Path[0].Note, "execution:out_of_scope (ci-runner-2026 is trusted for builders https://ci.example.com/runners/cpu, not https://ci.example.com/runners/gpu-a100)")) {
			t.Fatalf("scoped: %+v", f)
		}
		// verify agrees with the graph; a graph edited to say valid is a
		// discrepancy (exit 4).
		runBoth(t, 0, "verify", "-g", g, "-trust", tr)
		if scoped {
			edited := strings.ReplaceAll(string(b), `"out_of_scope"`, `"valid"`)
			write(t, g, []byte(edited))
			out, _ := runBoth(t, 4, "verify", "-g", g, "-trust", tr)
			if !strings.Contains(out, "out_of_scope") {
				t.Fatalf("verify:\n%s", out)
			}
			// impact -trust downgrades it again from the builder alone.
			imp, _ := runBoth(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", tr)
			if !strings.Contains(imp, "needs_review") {
				t.Fatalf("impact on edited graph:\n%s", imp)
			}
		}
	}
}

// A trust root without scopes gives the same analysis whether it says v0,
// v1 or no version.
func TestUnscopedRootVersionsAgree(t *testing.T) {
	b, err := os.ReadFile("../../examples/slsa-build/trust.json")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	json.Unmarshal(b, &root)
	var outs []string
	for _, v := range []string{"", trust.Version, trust.VersionV1} {
		if v != "" {
			root["version"] = v
		}
		p := filepath.Join(t.TempDir(), "trust.json")
		rb, _ := json.Marshal(root)
		write(t, p, rb)
		// impact, not audit: an audit report records the trust root's digest.
		o, _ := runBoth(t, 3, "impact", "-g", "../../examples/slsa-build/graph.json", "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", p, "-format", "json")
		outs = append(outs, strings.ReplaceAll(o, p, "TRUST"))
	}
	if outs[0] != outs[1] || outs[1] != outs[2] {
		t.Fatal("outputs differ between trust root versions")
	}
}

// A scope that can cover no record is loaded, with a warning on every
// command that takes -trust.
func TestScopeCoversNothingWarns(t *testing.T) {
	dir := scopeExample(t, true)
	tr := filepath.Join(dir, "trust.json")
	b, _ := os.ReadFile(tr)
	var root map[string]any
	json.Unmarshal(b, &root)
	root["keys"].([]any)[0].(map[string]any)["scope"] = map[string]any{"builders": []string{"https://ci.example.com/runners/cpu"}, "methods": []string{"m"}}
	b, _ = json.Marshal(root)
	write(t, tr, b)
	_, errs := runBoth(t, 3, "impact", "-g", "../../examples/slsa-build/graph.json", "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", tr)
	if !strings.Contains(errs, "warning: trust root: key ci-runner-2026: scope: it lists both builders and methods") {
		t.Fatalf("stderr:\n%s", errs)
	}
	// An unscoped root warns nothing.
	if _, errs := runBoth(t, 3, "impact", "-g", "../../examples/slsa-build/graph.json", "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", "../../examples/slsa-build/trust.json"); strings.Contains(errs, "warning: trust root") {
		t.Fatalf("unscoped:\n%s", errs)
	}
}

// A trust root whose scope lists subjects is refused by every command that
// loads it, naming the entry: a subject name does not bind the artifact
// (RFC 0004, deferred). Nothing is analysed with the key trusted for more.
func TestScopeSubjectsRefused(t *testing.T) {
	dir := scopeExample(t, true)
	tr := filepath.Join(dir, "trust.json")
	b, _ := os.ReadFile(tr)
	var root map[string]any
	json.Unmarshal(b, &root)
	root["keys"].([]any)[0].(map[string]any)["scope"] = map[string]any{"evidence": []string{"execution", "integrity"}, "subjects": []string{"models/*"}}
	b, _ = json.Marshal(root)
	write(t, tr, b)
	const g = "../../examples/slsa-build/graph.json"
	for _, args := range [][]string{
		{"impact", "-g", g, "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", tr},
		{"verify", "-g", g, "-trust", tr, "-base", "../../examples"},
		{"coverage", "-g", g, "-trust", tr},
		{"audit", "-g", g, "-e", "dataset_right_revoked:sha256:2329964a2db7", "-trust", tr},
	} {
		_, errs := runBoth(t, 1, args...)
		if !strings.Contains(errs, `key "ci-runner-2026": scope: subjects is not supported in this release: a subject name does not bind the artifact; see RFC 0004`) {
			t.Errorf("%s: stderr:\n%s", args[0], errs)
		}
	}
}
