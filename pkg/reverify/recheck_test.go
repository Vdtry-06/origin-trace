package reverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

var recheckCases = flag.Int("recheck.cases", 500, "random cases of TestPropertyRecheck")

// recSig is one signature of an envelope: the key that made it (k1, k2, or
// zz, which no trust root has), and the key ID the envelope claims.
type recSig struct{ key, claims string }

// recEnv is one envelope of a source file: a payload and its signatures
// (none: the statement without an envelope).
type recEnv struct {
	payload string
	sigs    []recSig
	broken  bool // the signatures are over another payload
}

// recFile is a source file; nil is a file that does not exist.
type recFile []recEnv

var recKeys = func() map[string]ed25519.PrivateKey {
	m := map[string]ed25519.PrivateKey{}
	for _, k := range []string{"k1", "k2", "zz"} {
		_, m[k], _ = ed25519.GenerateKey(rand.Reader)
	}
	return m
}()

// recRoot is a trust root with k1 as status says ("absent": not listed,
// "scoped": trusted for another method only) and k2 trusted.
func recRoot(t *testing.T, status string) *trust.Root {
	t.Helper()
	var keys []map[string]any
	for _, k := range []string{"k1", "k2"} {
		der, err := x509.MarshalPKIXPublicKey(recKeys[k].Public())
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]any{"keyid": k, "algorithm": "ed25519", "status": "trusted",
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
		if k == "k1" {
			switch status {
			case "absent":
				continue
			case "revoked":
				m["status"], m["revoked_at"] = "revoked", "2026-12-01T00:00:00Z"
			case "scoped":
				m["scope"] = map[string]any{"methods": []string{"other"}}
			}
		}
		keys = append(keys, m)
	}
	b, _ := json.Marshal(map[string]any{"version": "origin-trace/trust/v1", "keys": keys})
	root, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func (f recFile) text() string {
	var b strings.Builder
	for _, e := range f {
		if len(e.sigs) == 0 {
			b.WriteString(e.payload + "\n")
			continue
		}
		signed := e.payload
		if e.broken {
			signed += " "
		}
		var sigs []map[string]string
		for _, s := range e.sigs {
			sig := ed25519.Sign(recKeys[s.key], trust.PAE(pt, []byte(signed)))
			sigs = append(sigs, map[string]string{"keyid": s.claims, "sig": base64.StdEncoding.EncodeToString(sig)})
		}
		env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString([]byte(e.payload)), "signatures": sigs})
		b.Write(append(env, '\n'))
	}
	return b.String()
}

// signedBy returns the keys of root that signed payload in f, worked out
// from how f was made.
func (f recFile) signedBy(payload string, root *trust.Root) []string {
	var out []string
	for _, e := range f {
		for _, s := range e.sigs {
			if _, ok := root.Key(s.key); ok && e.payload == payload && !e.broken {
				out = append(out, s.key)
			}
		}
	}
	return lineage.SortedSigners(out)
}

type recWorld struct {
	t       *testing.T
	dir     string
	report  bool // an influence report; else SLSA provenance
	payload string
}

func (w *recWorld) put(f recFile) {
	p := filepath.Join(w.dir, "r.jsonl")
	if f == nil {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			w.t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(p, []byte(f.text()), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

// importFile imports f as the CLI does, with root (nil: without -trust).
func (w *recWorld) importFile(f recFile, root *trust.Root) *lineage.Graph {
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(dD)}, {ID: "M1", Kind: "model", Digests: lineage.DigestSet(dM1)}},
		Policies:  []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.4, ClearMargin: 0.05}}}
	var issues []lineage.Issue
	if w.report {
		g.Edges = []lineage.Edge{{From: "D", To: "M1", Relation: "trained_on"}}
		reps, _, err := influence.Parse(strings.NewReader(f.text()))
		if err != nil {
			w.t.Fatal(err)
		}
		for i := range reps {
			reps[i].Source, reps[i].SourceFile = "r.jsonl", "r.jsonl"
		}
		influence.Verify(reps, root)
		g, issues = influence.ToGraph(reps, g)
	} else {
		stmts, err := intoto.Parse(strings.NewReader(f.text()))
		if err != nil {
			w.t.Fatal(err)
		}
		for i := range stmts {
			stmts[i].Source, stmts[i].SourceFile = "r.jsonl", "r.jsonl"
		}
		intoto.Verify(stmts, root)
		g, issues = intoto.ToGraph(stmts, g)
	}
	if lineage.HasErrors(issues) {
		w.t.Fatal(issues)
	}
	return g
}

func (w *recWorld) check(g *lineage.Graph, root *trust.Root) (*lineage.Graph, *Report) {
	rep, err := Verify(g, Options{GraphDir: w.dir, Trust: root})
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := Apply(g, rep)
	if err != nil {
		w.t.Fatal(err)
	}
	return out, rep
}

// status is the status of M1 for an event, "" when it is not reached.
func (w *recWorld) status(g *lineage.Graph, typ lineage.EventType, target string, opt impact.Options) string {
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		w.t.Fatal(issues)
	}
	r, err := impact.Analyze(ix, lineage.Event{Type: typ, Target: target}, opt)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, f := range r.Results[0].Findings {
		if f.Artifact == "M1" {
			return f.Status.String()
		}
	}
	return ""
}

func (w *recWorld) revocationFinds(g *lineage.Graph, root *trust.Root, reverified bool) []string {
	var out []string
	for _, k := range []string{"k1", "k2"} {
		if w.status(g, lineage.KeyRevoked, k, impact.Options{Trust: root, Reverified: reverified}) != "" {
			out = append(out, k)
		}
	}
	return out
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(b, x) })
}

// TestPropertyRecheck: what checking evidence again may and may not change,
// over random source files, trust roots and changes to the file, through the
// importers, files and the analysis:
//
//   - the fields the import stored never change;
//   - with the file as it was, a stored check contradicts nothing, and
//     checking again stores the same;
//   - evidence just imported with the root it is checked with, from one
//     signature, gets no recheck;
//   - the status after two checks is that of the last one alone;
//   - every key that signed the record in a check is found by its
//     revocation, then and after any later check, and so is every key that
//     was found before the check;
//   - evidence the graph counts as valid whose signer no longer signs the
//     record in the file is a discrepancy;
//   - evidence imported as invalid_signature counts again only as valid;
//   - a check clears an edge only when a record now verifies as valid that
//     did not before, and never when the file is gone.
func TestPropertyRecheck(t *testing.T) {
	statuses := []string{"trusted", "revoked", "scoped", "absent"}
	roots := map[string]*trust.Root{}
	for _, s := range statuses {
		roots[s] = recRoot(t, s)
	}
	dir := t.TempDir()
	seen := map[string]int{}
	for seed := range uint64(*recheckCases) {
		r := mrand.New(mrand.NewPCG(seed, 272))
		w := &recWorld{t: t, dir: dir, report: r.IntN(3) > 0}
		w.payload = provenance()
		if w.report {
			w.payload = influenceStmt()
		}
		other := strings.Replace(w.payload, "2026-11-", "2026-10-", 1)
		sigs := []recSig{{"k1", "k1"}, {"k1", "k1"}, {"k1", "x"}, {"k2", "k2"}, {"zz", "k1"}, {"k1", ""}, {"k2", "k1"}}
		env := func(payload string) recEnv {
			e := recEnv{payload: payload, broken: r.IntN(6) == 0}
			for range r.IntN(3) {
				e.sigs = append(e.sigs, sigs[r.IntN(len(sigs))])
			}
			return e
		}
		file := func() recFile {
			f := recFile{env(w.payload)}
			if r.IntN(3) == 0 {
				f = append(f, env(w.payload))
			}
			return f
		}
		change := func() recFile {
			switch r.IntN(5) {
			case 0:
				return nil
			case 1:
				return recFile{env(other)}
			}
			return file()
		}
		first := file()
		importRoot := roots[statuses[r.IntN(len(statuses))]]
		if r.IntN(3) == 0 {
			importRoot = nil
		}
		root := roots[statuses[r.IntN(len(statuses))]]
		fail := func(format string, a ...any) {
			t.Helper()
			t.Errorf("seed %d, report %v, file %+v: %s", seed, w.report, first, fmt.Sprintf(format, a...))
		}
		w.put(first)
		g := w.importFile(first, importRoot)
		evs := func(g *lineage.Graph) []lineage.Evidence { return g.Edges[0].Evidence }

		same, _ := w.check(g, root)
		again, rep := w.check(same, root)
		if rep.Discrepancies != 0 || !reflect.DeepEqual(again, same) {
			fail("checked twice, the file unchanged: %d discrepancies, equal %v", rep.Discrepancies, reflect.DeepEqual(again, same))
		}
		if root == importRoot && len(first) == 1 && len(first[0].sigs) < 2 && !reflect.DeepEqual(evs(same), evs(g)) {
			fail("just imported, and the check stores something: %+v", evs(same)[0].Recheck)
		}

		a, b := change(), change()
		w.put(a)
		ga, _ := w.check(g, root)
		// After the first check is stored, the change is seen as well.
		_, repChanged := w.check(same, root)
		for i, ev := range evs(same) {
			cur := ev.Current()
			if cur.Verification == lineage.SignatureValid && !slices.Contains(a.signedBy(w.payload, root), cur.Signer) && !repChanged.Findings[i].Discrepancy {
				fail("valid by %s, now %+v: no discrepancy: %+v", cur.Signer, a, repChanged.Findings[i])
			}
		}
		w.put(b)
		gab, _ := w.check(ga, root)
		gb, _ := w.check(g, root)
		for i, ev := range evs(g) {
			x := evs(gab)[i]
			x.Recheck = nil
			if !reflect.DeepEqual(x, ev) {
				fail("the import's fields changed: %+v", x)
			}
			c, d := evs(gab)[i], evs(gb)[i]
			cc, dc := c.Current(), d.Current()
			if cc.Verification != dc.Verification || cc.Signer != dc.Signer || c.Unconfirmed() != d.Unconfirmed() {
				fail("after %+v then %+v: %s by %q, after the last alone: %s by %q", a, b, cc.Verification, cc.Signer, dc.Verification, dc.Signer)
			}
			now := evs(ga)[i].Current().Verification
			if ev.Verification == lineage.InvalidSignature && now != lineage.InvalidSignature && now != lineage.SignatureValid {
				fail("imported as invalid_signature, checked as %s", now)
			}
			if a == nil && !evs(ga)[i].Unconfirmed() && now != lineage.InvalidSignature {
				fail("the file is gone, and the evidence is %s and not in doubt", now)
			}
		}
		before, afterA, afterAB := w.revocationFinds(g, root, false), w.revocationFinds(ga, root, true), w.revocationFinds(gab, root, true)
		if !subset(before, afterA) || !subset(a.signedBy(w.payload, root), afterA) || !subset(afterA, afterAB) || !subset(b.signedBy(w.payload, root), afterAB) {
			fail("revocations find %v at the import, %v after %+v, %v after %+v", before, afterA, a, afterAB, b)
		}
		if w.report {
			for _, strict := range []bool{false, true} {
				g.Policies[0].RequireVerified, ga.Policies[0].RequireVerified = strict, strict
				was := w.status(g, lineage.DatasetRightRevoked, "D", impact.Options{Trust: root})
				now := w.status(ga, lineage.DatasetRightRevoked, "D", impact.Options{Trust: root, Reverified: true})
				seen[was+" -> "+now]++
				verified := false
				for i := range evs(g) {
					verified = verified || evs(ga)[i].Current().Verification == lineage.SignatureValid && evs(g)[i].Verification != lineage.SignatureValid
				}
				if now == "cleared" && (a == nil || was != "cleared" && !verified) {
					fail("%s -> cleared with -reverify after %+v (require_verified %v)", was, a, strict)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	for _, s := range []string{"cleared -> cleared", "cleared -> needs_review", "needs_review -> cleared", "needs_review -> needs_review"} {
		if *recheckCases >= 500 && seen[s] == 0 {
			t.Errorf("no case %s: %v", s, seen)
		}
	}
}

// TestRecheckSigningTime: the signing time a Sigstore check stored holds
// only with its status. A record that then has another one no longer
// supports what the import, or an earlier release's verify -write, stored.
func TestRecheckSigningTime(t *testing.T) {
	g, dir := keylessGraph(t)
	checks := lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckTrusted}
	for i := range g.Edges {
		for j := range g.Edges[i].Evidence {
			ev := &g.Edges[i].Evidence[j]
			ev.Verification, ev.Signer, ev.SignedAt, ev.Checks = lineage.SignatureValid, "release", "2026-11-28T10:00:00Z", &checks
		}
	}
	for _, tc := range []struct {
		signedAt      string
		want          lineage.Verification
		discrepancies bool
	}{{"2026-11-28T10:00:00Z", "", false}, {"2026-11-28T11:00:00Z", lineage.InvalidSignature, true}} {
		fs := &fakeSigstore{out: Outcome{Status: lineage.SignatureValid, Signer: "release", SignedAt: tc.signedAt, Checks: &checks}}
		rep, err := Verify(g, Options{GraphDir: dir, Sigstore: fs})
		if err != nil {
			t.Fatal(err)
		}
		out, err := Apply(g, rep)
		if err != nil {
			t.Fatal(err)
		}
		c := out.Edges[0].Evidence[0].Recheck
		if (rep.Discrepancies > 0) != tc.discrepancies || (c == nil) != (tc.want == "") || c != nil && (c.Verification != tc.want || !slices.Equal(c.Signers, []string{"release"})) {
			t.Errorf("signed at %s: %d discrepancies, recheck %+v", tc.signedAt, rep.Discrepancies, c)
		}
	}
}
