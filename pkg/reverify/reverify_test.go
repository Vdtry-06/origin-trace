package reverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/influence"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

var (
	dD  = "sha256:" + strings.Repeat("a", 64)
	dM1 = "sha256:" + strings.Repeat("b", 64)
	dM7 = "sha256:" + strings.Repeat("c", 64)
)

const pt = "application/vnd.in-toto+json"

// fixture is a graph directory with a signed provenance (D -> M1) and a
// signed influence report (D -> M1, 0.3), imported with a trust root.
type fixture struct {
	dir   string
	key   ed25519.PrivateKey
	root  *trust.Root
	graph *lineage.Graph
}

func hexOf(d string) string { _, h, _ := strings.Cut(d, ":"); return h }

func provenance() string {
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m1","digest":{"sha256":"` + hexOf(dM1) + `"}}],` +
		`"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"x","externalParameters":{},` +
		`"resolvedDependencies":[{"name":"d","digest":{"sha256":"` + hexOf(dD) + `"}}]},` +
		`"runDetails":{"builder":{"id":"https://ci/b"},"metadata":{"finishedOn":"2026-11-01T10:00:00Z"}}}}`
}

func influenceStmt() string {
	rep := `{"version":"origin-trace/influence-report/v0","method":"ablation","measured_at":"2026-11-20T09:00:00Z",` +
		`"results":[{"from":"` + dD + `","to":"` + dM1 + `","score":0.3}]}`
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"sha256":"` + hexOf(dM1) + `"}}],` +
		`"predicateType":"` + influence.PredicateType + `","predicate":` + rep + `}`
}

func envelope(key ed25519.PrivateKey, payload, signed string) string {
	sig := ed25519.Sign(key, trust.PAE(pt, []byte(signed)))
	return `{"payloadType":"` + pt + `","payload":"` + base64.StdEncoding.EncodeToString([]byte(payload)) +
		`","signatures":[{"keyid":"lab","sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}]}` + "\n"
}

func newFixture(t *testing.T, withTrust bool) *fixture {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader) // in memory only
	der, _ := x509.MarshalPKIXPublicKey(pub)
	rb, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "lab", "algorithm": "ed25519", "status": "trusted",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}})
	root, err := trust.Parse(rb)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{dir: t.TempDir(), key: key, root: root}
	f.write(t, "att.intoto.jsonl", envelope(key, provenance(), provenance()))
	f.write(t, "reports/infl.intoto.jsonl", envelope(key, influenceStmt(), influenceStmt()))

	var importRoot *trust.Root
	if withTrust {
		importRoot = root
	}
	g := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{
		{ID: "D", Kind: "dataset", Digests: lineage.DigestSet(dD)}, {ID: "M1", Kind: "model", Digests: lineage.DigestSet(dM1)}, {ID: "M7", Kind: "model", Digests: lineage.DigestSet(dM7)}},
		Edges: []lineage.Edge{{From: "D", To: "M7", Relation: "trained_on", Evidence: []lineage.Evidence{{Type: lineage.Declared}}}}}

	stmts := f.parseIntoto(t, "att.intoto.jsonl")
	intoto.Verify(stmts, importRoot)
	g, issues := intoto.ToGraph(stmts, g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	reps, _, err := influence.Parse(strings.NewReader(f.read(t, "reports/infl.intoto.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	reps[0].Source, reps[0].SourceFile = "reports/infl.intoto.jsonl", "reports/infl.intoto.jsonl"
	influence.Verify(reps, importRoot)
	g, issues = influence.ToGraph(reps, g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	f.graph = g
	return f
}

func (f *fixture) write(t *testing.T, rel, s string) {
	t.Helper()
	p := filepath.Join(f.dir, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) parseIntoto(t *testing.T, rel string) []intoto.Statement {
	t.Helper()
	stmts, err := intoto.Parse(strings.NewReader(f.read(t, rel)))
	if err != nil {
		t.Fatal(err)
	}
	for i := range stmts {
		stmts[i].Source, stmts[i].SourceFile = rel, rel
	}
	return stmts
}

func (f *fixture) verify(t *testing.T, g *lineage.Graph) *Report {
	t.Helper()
	rep, err := Verify(g, Options{GraphDir: f.dir, Trust: f.root})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// evidence finds edge from->to and the first evidence of type typ on it.
func evidence(g *lineage.Graph, from, to string, typ lineage.EvidenceType) (int, int) {
	for ei, e := range g.Edges {
		if e.From == from && e.To == to {
			for vi, ev := range e.Evidence {
				if ev.Type == typ {
					return ei, vi
				}
			}
		}
	}
	return -1, -1
}

func finding(rep *Report, ei, vi int) Finding {
	for _, f := range rep.Findings {
		if f.EdgeIndex == ei && f.EvidenceIndex == vi {
			return f
		}
	}
	return Finding{}
}

func clone(t *testing.T, g *lineage.Graph) *lineage.Graph {
	t.Helper()
	c, err := g.Clone()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCleanGraphVerifies(t *testing.T) {
	f := newFixture(t, true)
	rep := f.verify(t, f.graph)
	if rep.Discrepancies != 0 {
		t.Fatalf("discrepancies on an untouched graph: %+v", rep.Findings)
	}
	for _, fd := range rep.Findings {
		want := OK
		if fd.Type == lineage.Declared {
			want = Skipped
		}
		if fd.Result != want {
			t.Errorf("%s %s: %s (%s)", fd.Edge, fd.Type, fd.Result, fd.Reason)
		}
	}
}

// Hand edit: an evidence that verifies as invalid_signature is set to valid.
func TestEditedInvalidToValidIsDetected(t *testing.T) {
	f := newFixture(t, true)
	// Replace the attestation with a forged one (one byte), re-import.
	forged := strings.Replace(provenance(), `"https://ci/b"`, `"https://ci/x"`, 1)
	f.write(t, "att.intoto.jsonl", envelope(f.key, forged, provenance()))
	stmts := f.parseIntoto(t, "att.intoto.jsonl")
	intoto.Verify(stmts, f.root)
	g, issues := intoto.ToGraph(stmts, &lineage.Graph{Version: lineage.Version, Artifacts: f.graph.Artifacts})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	ei, vi := evidence(g, "D", "M1", lineage.Execution)
	if g.Edges[ei].Evidence[vi].Verification != lineage.InvalidSignature {
		t.Fatal("setup: forged attestation should import as invalid_signature")
	}
	g.Edges[ei].Evidence[vi].Verification = lineage.SignatureValid // the hand edit

	rep := f.verify(t, g)
	fd := finding(rep, ei, vi)
	if fd.Result != Downgraded || !fd.Discrepancy || fd.Actual != lineage.InvalidSignature {
		t.Fatalf("finding %+v", fd)
	}
}

func TestEditedScoreIsDetected(t *testing.T) {
	f := newFixture(t, true)
	g := clone(t, f.graph)
	ei, vi := evidence(g, "D", "M1", lineage.Influence)
	s := 0.01
	g.Edges[ei].Evidence[vi].Score = &s
	fd := finding(f.verify(t, g), ei, vi)
	if fd.Result != ContentMismatch || !fd.Discrepancy || !strings.Contains(fd.Reason, "score 0.01, record 0.3") {
		t.Fatalf("finding %+v", fd)
	}
}

// A valid evidence copied from D -> M1 onto D -> M7 must not pass.
func TestCopiedToWrongEdgeIsDetected(t *testing.T) {
	for _, typ := range []lineage.EvidenceType{lineage.Influence, lineage.Execution, lineage.Integrity} {
		f := newFixture(t, true)
		g := clone(t, f.graph)
		ei, vi := evidence(g, "D", "M1", typ)
		ej, _ := evidence(g, "D", "M7", lineage.Declared)
		g.Edges[ej].Evidence = append(g.Edges[ej].Evidence, g.Edges[ei].Evidence[vi])
		vj := len(g.Edges[ej].Evidence) - 1
		if typ == lineage.Integrity { // keep the integrity check from failing first
			g.Edges[ej].Evidence[vj].ToDigest = dM7
		}
		fd := finding(f.verify(t, g), ej, vj)
		if fd.Result != ContentMismatch || !fd.Discrepancy || !strings.Contains(fd.Reason, "wrong edge") {
			t.Errorf("%s copied to D -> M7: %+v", typ, fd)
		}
	}
}

func TestSourceDeletedOrChanged(t *testing.T) {
	f := newFixture(t, true)
	ei, vi := evidence(f.graph, "D", "M1", lineage.Execution)

	f.write(t, "att.intoto.jsonl", strings.Replace(f.read(t, "att.intoto.jsonl"), `"keyid":"lab"`, `"keyid":"lbb"`, 1))
	// The payload is unchanged, so the record is still found: only the
	// unauthenticated keyid hint changed and the signature still verifies.
	if fd := finding(f.verify(t, f.graph), ei, vi); fd.Result != OK {
		t.Fatalf("keyid hint change: %+v", fd)
	}

	env := f.read(t, "att.intoto.jsonl")
	f.write(t, "att.intoto.jsonl", strings.Replace(env, `"payload":"ey`, `"payload":"ex`, 1))
	if fd := finding(f.verify(t, f.graph), ei, vi); fd.Result != RecordNotFound || !fd.Discrepancy {
		t.Fatalf("edited source: %+v", fd)
	}

	os.Remove(filepath.Join(f.dir, "att.intoto.jsonl"))
	if fd := finding(f.verify(t, f.graph), ei, vi); fd.Result != SourceMissing || !fd.Discrepancy {
		t.Fatalf("deleted source: %+v", fd)
	}
}

func TestPathTraversalIsBlocked(t *testing.T) {
	f := newFixture(t, true)
	outside := filepath.Join(filepath.Dir(f.dir), "secret.intoto.jsonl")
	os.WriteFile(outside, []byte(f.read(t, "att.intoto.jsonl")), 0o644)
	defer os.Remove(outside)
	ei, vi := evidence(f.graph, "D", "M1", lineage.Execution)
	for _, src := range []string{"../secret.intoto.jsonl", "reports/../../secret.intoto.jsonl", filepath.ToSlash(outside), "/etc/passwd"} {
		g := clone(t, f.graph)
		g.Edges[ei].Evidence[vi].Source = src
		if fd := finding(f.verify(t, g), ei, vi); fd.Result != OutsideBase || !fd.Discrepancy {
			t.Errorf("source %q: %+v", src, fd)
		}
	}
	// A symlink inside the base pointing outside it.
	if err := os.Symlink(outside, filepath.Join(f.dir, "link.intoto.jsonl")); err != nil {
		t.Logf("symlink not supported here (%v); skipping that case", err)
		return
	}
	g := clone(t, f.graph)
	g.Edges[ei].Evidence[vi].Source = "link.intoto.jsonl"
	if fd := finding(f.verify(t, g), ei, vi); fd.Result != OutsideBase || !fd.Discrepancy {
		t.Errorf("symlink: %+v", fd)
	}
}

func TestUnbackedValid(t *testing.T) {
	f := newFixture(t, true)
	g := clone(t, f.graph)
	ej, _ := evidence(g, "D", "M7", lineage.Declared)
	g.Edges[ej].Evidence = append(g.Edges[ej].Evidence,
		lineage.Evidence{Type: lineage.Execution, Signer: "lab", Verification: lineage.SignatureValid, SourceDigest: "sha256:ab", Ref: "run-1"},
		lineage.Evidence{Type: lineage.Influence, Score: ptr(0.9), Method: "ablation", Verification: lineage.SignatureValid},
		lineage.Evidence{Type: lineage.Influence, Score: ptr(0.9), Method: "ablation", Verification: lineage.SignatureValid, Source: "https://example.com/r.json"},
		lineage.Evidence{Type: lineage.Declared, Verification: lineage.SignatureValid},
	)
	rep := f.verify(t, g)
	for vi := 1; vi <= 4; vi++ {
		if fd := finding(rep, ej, vi); fd.Result != UnbackedValid || !fd.Discrepancy {
			t.Errorf("evidence %d: %+v", vi, fd)
		}
	}
	applied, err := Apply(g, rep)
	if err != nil {
		t.Fatal(err)
	}
	if v := applied.Edges[ej].Evidence[2].Verification; v != lineage.Unverified {
		t.Errorf("Apply: unbacked valid became %s, want unverified", v)
	}
}

func ptr(x float64) *float64 { return &x }

func TestSkippedAndNotClaimed(t *testing.T) {
	f := newFixture(t, true)
	g := clone(t, f.graph)
	ej, _ := evidence(g, "D", "M7", lineage.Declared)
	g.Edges[ej].Evidence = append(g.Edges[ej].Evidence,
		// OpenLineage: unsigned, ref is a runId.
		lineage.Evidence{Type: lineage.Execution, Ref: "0193a1c0-5c2e-7d40-9f00-00000000aa02", Verification: lineage.Unsigned, SourceDigest: ""},
		// Hand-written, pointing at a file that does not exist, no claim made.
		lineage.Evidence{Type: lineage.Execution, Ref: "attestations/missing.intoto.jsonl"},
	)
	rep := f.verify(t, g)
	if fd := finding(rep, ej, 1); fd.Discrepancy || fd.Result != Skipped {
		// A runId is not a file: nothing to re-verify.
		t.Errorf("runId evidence: %+v", fd)
	}
	if fd := finding(rep, ej, 2); fd.Discrepancy || fd.Result != SourceMissing {
		t.Errorf("hand-written evidence: %+v", fd)
	}
	if rep.Discrepancies != 0 {
		t.Errorf("discrepancies %d", rep.Discrepancies)
	}
}

func TestUpgradedAndApplyInImpact(t *testing.T) {
	f := newFixture(t, false) // imported without a trust root: unverified
	ei, vi := evidence(f.graph, "D", "M1", lineage.Influence)
	rep := f.verify(t, f.graph)
	fd := finding(rep, ei, vi)
	if fd.Result != Upgraded || fd.Discrepancy || fd.Actual != lineage.SignatureValid {
		t.Fatalf("finding %+v", fd)
	}

	// A policy that requires verified evidence: affected only after -reverify.
	f.graph.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.1,
		ClearMargin: 0.02, RequireVerified: true}}
	status := func(g *lineage.Graph) string {
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		r, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, impact.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range r.Results[0].Findings {
			if x.Artifact == "M1" {
				return x.Status.String()
			}
		}
		return ""
	}
	if s := status(f.graph); s != "needs_review" {
		t.Fatalf("stored (unverified): %s", s)
	}
	applied, err := Apply(f.graph, rep)
	if err != nil {
		t.Fatal(err)
	}
	if s := status(applied); s != "affected" {
		t.Fatalf("after re-verify: %s", s)
	}

	// And a score edited to look affected does not count after re-verify.
	g := clone(t, f.graph)
	g.Edges[ei].Evidence[vi].Verification = lineage.SignatureValid
	g.Edges[ei].Evidence[vi].Score = ptr(0.99)
	applied, _ = Apply(g, f.verify(t, g))
	if v := applied.Edges[ei].Evidence[vi].Verification; v != lineage.InvalidSignature {
		t.Fatalf("edited score: %s", v)
	}
}

func TestOldGraphWithoutSourceDigest(t *testing.T) {
	f := newFixture(t, true)
	g := clone(t, f.graph)
	ei, vi := evidence(g, "D", "M1", lineage.Execution)
	ev := &g.Edges[ei].Evidence[vi]
	ev.Source, ev.SourceDigest = "", "" // as written before v0.7.0; ref is the file
	if fd := finding(f.verify(t, g), ei, vi); fd.Result != OK {
		t.Fatalf("finding %+v", fd)
	}
	ev.Builder = "https://ci/other"
	if fd := finding(f.verify(t, g), ei, vi); fd.Result != RecordNotFound || !fd.Discrepancy {
		t.Fatalf("edited old evidence: %+v", fd)
	}
}

func TestReportCounts(t *testing.T) {
	f := newFixture(t, true)
	rep := f.verify(t, f.graph)
	total := 0
	for _, c := range rep.Counts {
		total += c.N
	}
	if total != rep.Evidence || rep.Evidence != len(rep.Findings) {
		t.Fatalf("counts %+v, evidence %d", rep.Counts, rep.Evidence)
	}
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(rep); err != nil || !strings.Contains(b.String(), `"discrepancies":0`) {
		t.Fatalf("json: %v %s", err, b.String())
	}
	if _, err := Verify(f.graph, Options{GraphDir: filepath.Join(f.dir, "nope"), Trust: f.root}); err == nil {
		t.Error("missing base should fail")
	}
}

// Digests keep the algorithm's case (gitCommit); only hex is case-folded.
func TestGitCommitDigests(t *testing.T) {
	if got := normDigest("gitCommit:ABCD"); got != "gitCommit:abcd" {
		t.Fatalf("normDigest %q", got)
	}
	f := newFixture(t, true)
	commit := strings.Repeat("d", 40)
	prov := strings.Replace(provenance(), `"resolvedDependencies":[`,
		`"resolvedDependencies":[{"uri":"git+https://example.com/train","digest":{"gitCommit":"`+commit+`"}},`, 1)
	f.write(t, "git.intoto.jsonl", envelope(f.key, prov, prov))
	stmts := f.parseIntoto(t, "git.intoto.jsonl")
	intoto.Verify(stmts, f.root)
	g, issues := intoto.ToGraph(stmts, f.graph)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep := f.verify(t, g)
	if rep.Discrepancies != 0 {
		for _, fd := range rep.Findings {
			if fd.Discrepancy {
				t.Errorf("%s %s: %s %s", fd.Edge, fd.Type, fd.Result, fd.Reason)
			}
		}
	}
	ei, vi := evidence(g, "gitCommit:"+commit[:12], "M1", lineage.Execution)
	if ei < 0 || finding(rep, ei, vi).Result != OK {
		t.Fatalf("git dependency edge: %d %+v", ei, finding(rep, ei, vi))
	}
}

// Messages show the base as the caller gave it, never an absolute path the
// caller did not type.
func TestOutsideBaseReasonShowsBaseAsGiven(t *testing.T) {
	f := newFixture(t, true)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(wd, f.dir)
	if err != nil {
		t.Skipf("no relative path to the fixture: %v", err)
	}
	ei, vi := evidence(f.graph, "D", "M1", lineage.Execution)
	g := clone(t, f.graph)
	g.Edges[ei].Evidence[vi].Source = "../elsewhere.intoto.jsonl"
	rep, err := Verify(g, Options{GraphDir: rel, Trust: f.root})
	if err != nil {
		t.Fatal(err)
	}
	// Compare the whole reason: on Unix the relative path ("../../tmp/x")
	// contains the absolute one ("/tmp/x") as a substring, so a "does not
	// contain the absolute path" check cannot tell them apart.
	fd := finding(rep, ei, vi)
	if want := "source is outside the base " + filepath.ToSlash(rel) + "; not opened"; fd.Result != OutsideBase || fd.Reason != want {
		t.Fatalf("reason %q, want %q", fd.Reason, want)
	}
	if rep.Base != filepath.ToSlash(rel) {
		t.Fatalf("report base %q, want %q", rep.Base, filepath.ToSlash(rel))
	}
}

// TestInfluenceEndsByDigest: verify finds a report's ends as the import
// does: by any digest of an artifact, and a full digest never by an ID.
func TestInfluenceEndsByDigest(t *testing.T) {
	d512 := "sha512:" + strings.Repeat("d", 128)
	f := newFixture(t, true)
	stmt := strings.Replace(influenceStmt(), `"from":"`+dD+`"`, `"from":"`+d512+`"`, 1)
	f.write(t, "reports/infl.intoto.jsonl", envelope(f.key, stmt, stmt))
	g := clone(t, f.graph)
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == "D" {
			g.Artifacts[i].Digests = lineage.DigestSet(dD, d512)
		}
	}
	ei, vi := evidence(g, "D", "M1", lineage.Influence)
	g.Edges[ei].Evidence[vi].SourceDigest = ""
	if fd := finding(f.verify(t, g), ei, vi); fd.Discrepancy {
		t.Errorf("by the second digest: %+v", fd)
	}

	// The digest is now only the ID of the artifact the edge comes from.
	for i := range g.Artifacts {
		if g.Artifacts[i].ID == "D" {
			g.Artifacts[i].ID, g.Artifacts[i].Digests = d512, lineage.DigestSet(dD)
		}
	}
	for i := range g.Edges {
		if g.Edges[i].From == "D" {
			g.Edges[i].From = d512
		}
	}
	if fd := finding(f.verify(t, g), ei, vi); !fd.Discrepancy || !strings.Contains(fd.Reason, "wrong edge") {
		t.Errorf("by an ID that is another content's digest: %+v", fd)
	}
}
