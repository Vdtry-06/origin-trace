// Package perf measures how origin-trace scales on synthetic lineage graphs:
// time and peak memory of reading and writing graph.json, validate, impact,
// coverage, verify and import openlineage, each in its own process.
//
// Graphs are generated, not sampled from real pipelines: every node after the
// first derives from earlier nodes chosen at random, so the source N0000000
// reaches most of the graph. Results hold for these shapes and sizes only.
package perf

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Shape is one generated graph.
type Shape struct {
	Nodes int
	// Density is the mean number of incoming edges per node (after the first).
	Density float64
	// Evidence: each edge carries the execution and integrity evidence that
	// import intoto records for a signed attestation, and the attestations
	// are written so that verify can re-check them. Without it, edges carry
	// no evidence.
	Evidence bool
	Seed     uint64
}

func (s Shape) String() string {
	ev := "no evidence"
	if s.Evidence {
		ev = "signed evidence"
	}
	return fmt.Sprintf("%d nodes, density %g, %s", s.Nodes, s.Density, ev)
}

// Files of a generated shape, relative to its directory.
const (
	GraphFile  = "graph.json"
	AttestFile = "attest.intoto.jsonl"
	TrustFile  = "trust.json"
	EventsFile = "events.jsonl"
	keyID      = "perf-key"
	builderID  = "https://example.com/perf-builder"
	relation   = "built_from"
)

// Generated describes what Generate wrote.
type Generated struct {
	Edges      int
	GraphBytes int64
}

// ID is the artifact ID of node i.
func ID(i int) string { return fmt.Sprintf("N%07d", i) }

func digestHex(i int) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(i)))
	return hex.EncodeToString(sum[:])
}

// parents returns the sources of node i's incoming edges: distinct earlier
// nodes, Density on average.
func parents(r *rand.Rand, i int, density float64) []int {
	if i == 0 {
		return nil
	}
	k := int(density)
	if r.Float64() < density-float64(k) {
		k++
	}
	k = min(max(k, 1), i)
	seen := map[int]bool{}
	out := make([]int, 0, k)
	for len(out) < k {
		p := r.IntN(i)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// key is the test signing key: fixed, so generated files are reproducible.
func key() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("origin-trace perf key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Generate writes the shape's graph (and, with Evidence, its attestations and
// trust root) into dir, streaming so that large graphs never sit in memory.
func Generate(dir string, s Shape) (Generated, error) {
	var out Generated
	gf, err := os.Create(filepath.Join(dir, GraphFile))
	if err != nil {
		return out, err
	}
	defer gf.Close()
	g := bufio.NewWriterSize(gf, 1<<20)

	var att *bufio.Writer
	if s.Evidence {
		af, err := os.Create(filepath.Join(dir, AttestFile))
		if err != nil {
			return out, err
		}
		defer af.Close()
		att = bufio.NewWriterSize(af, 1<<20)
		if err := writeTrust(filepath.Join(dir, TrustFile)); err != nil {
			return out, err
		}
	}

	fmt.Fprintf(g, "{\n  \"version\": %q,\n  \"artifacts\": [\n", lineage.Version)
	for i := 0; i < s.Nodes; i++ {
		kind := "model"
		if i < max(1, s.Nodes/10) {
			kind = "dataset"
		}
		sep := ","
		if i == s.Nodes-1 {
			sep = ""
		}
		fmt.Fprintf(g, "    {\"id\": %q, \"kind\": %q, \"digests\": {\"sha256\": %q}}%s\n", ID(i), kind, digestHex(i), sep)
	}
	fmt.Fprintf(g, "  ],\n  \"edges\": [")
	r := rand.New(rand.NewPCG(s.Seed, uint64(s.Nodes)))
	priv := key()
	first := true
	for i := 1; i < s.Nodes; i++ {
		ps := parents(r, i, s.Density)
		var srcDigest string
		if s.Evidence {
			if srcDigest, err = writeAttestation(att, priv, i, ps); err != nil {
				return out, err
			}
		}
		for _, p := range ps {
			if !first {
				g.WriteString(",")
			}
			first = false
			out.Edges++
			fmt.Fprintf(g, "\n    {\"from\": %q, \"to\": %q, \"relation\": %q, \"evidence\": [", ID(p), ID(i), relation)
			if s.Evidence {
				common := fmt.Sprintf(`"ref": %q, "signer": %q, "verification": "valid", "source": %q, "source_digest": %q`,
					AttestFile, keyID, AttestFile, srcDigest)
				fmt.Fprintf(g, `{"type": "execution", %s, "builder": %q}, `, common, builderID)
				fmt.Fprintf(g, `{"type": "integrity", %s, "from_digest": "sha256:%s", "to_digest": "sha256:%s"}`, common, digestHex(p), digestHex(i))
			}
			g.WriteString("]}")
		}
	}
	fmt.Fprintf(g, "\n  ],\n  \"policies\": [{\"id\": \"p\", \"source\": %q, \"trigger\": \"use\"}]\n}\n", ID(0))
	if err := g.Flush(); err != nil {
		return out, err
	}
	if att != nil {
		if err := att.Flush(); err != nil {
			return out, err
		}
	}
	st, err := gf.Stat()
	if err != nil {
		return out, err
	}
	out.GraphBytes = st.Size()
	return out, nil
}

// writeAttestation writes one signed SLSA provenance statement deriving node
// i from ps, as a DSSE envelope line, and returns the payload's digest.
func writeAttestation(w *bufio.Writer, priv ed25519.PrivateKey, i int, ps []int) (string, error) {
	type rd struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	}
	deps := make([]rd, len(ps))
	for k, p := range ps {
		deps[k] = rd{Name: ID(p), Digest: map[string]string{"sha256": digestHex(p)}}
	}
	payload, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []rd{{Name: ID(i), Digest: map[string]string{"sha256": digestHex(i)}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{"buildType": "https://example.com/perf", "resolvedDependencies": deps},
			"runDetails":      map[string]any{"builder": map[string]string{"id": builderID}},
		},
	})
	if err != nil {
		return "", err
	}
	const payloadType = "application/vnd.in-toto+json"
	sig := ed25519.Sign(priv, trust.PAE(payloadType, payload))
	env, err := json.Marshal(map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		return "", err
	}
	w.Write(env)
	w.WriteByte('\n')
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func writeTrust(path string) error {
	der, err := x509.MarshalPKIXPublicKey(key().Public())
	if err != nil {
		return err
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	b, err := json.MarshalIndent(map[string]any{"keys": []map[string]string{{
		"keyid": keyID, "algorithm": "ed25519", "public_key_pem": string(pemKey), "status": "trusted"}}}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// GenerateEvents writes OpenLineage run events for the shape into dir: one
// run per node with inputs, START with its inputs and COMPLETE with its
// output, datasets in a Postgres namespace (not joined by URI).
func GenerateEvents(dir string, s Shape) error {
	f, err := os.Create(filepath.Join(dir, EventsFile))
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	r := rand.New(rand.NewPCG(s.Seed, uint64(s.Nodes)))
	ds := func(i int) map[string]string {
		return map[string]string{"namespace": "postgres://perf:5432", "name": fmt.Sprintf("n%07d", i)}
	}
	for i := 1; i < s.Nodes; i++ {
		ps := parents(r, i, s.Density)
		ins := make([]map[string]string, len(ps))
		for k, p := range ps {
			ins[k] = ds(p)
		}
		run := map[string]string{"runId": fmt.Sprintf("00000000-0000-4000-8000-%012d", i)}
		job := map[string]string{"namespace": "perf", "name": "job"}
		for _, ev := range []map[string]any{
			{"eventType": "START", "eventTime": "2026-12-01T00:00:00Z", "run": run, "job": job, "inputs": ins, "outputs": []any{},
				"producer": "https://example.com/perf", "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"},
			{"eventType": "COMPLETE", "eventTime": "2026-12-01T00:01:00Z", "run": run, "job": job, "inputs": []any{}, "outputs": []any{ds(i)},
				"producer": "https://example.com/perf", "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"},
		} {
			b, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			w.Write(b)
			w.WriteByte('\n')
		}
	}
	return w.Flush()
}
