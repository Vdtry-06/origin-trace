package influence

import (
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
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

var (
	digestD  = "sha256:" + strings.Repeat("a", 64)
	digestM1 = "sha256:" + strings.Repeat("b", 64)
)

func baseGraph(t *testing.T) *lineage.Graph {
	t.Helper()
	g, err := lineage.Load(filepath.Join("testdata", "graph.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func parseString(t *testing.T, doc, source string) ([]Report, []string) {
	t.Helper()
	reps, warns, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	for i := range reps {
		reps[i].Source = source
	}
	return reps, warns
}

func parseFile(t *testing.T, name string) ([]Report, error) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reps, _, err := Parse(f)
	for i := range reps {
		reps[i].Source = name
	}
	return reps, err
}

func mustImport(t *testing.T, reps []Report, root *trust.Root, g *lineage.Graph) (*lineage.Graph, []lineage.Issue) {
	t.Helper()
	Verify(reps, root)
	out, issues := ToGraph(reps, g)
	if lineage.HasErrors(issues) {
		t.Fatalf("errors: %v", issues)
	}
	if _, more := lineage.Build(out); lineage.HasErrors(more) {
		t.Fatalf("invalid graph: %v", more)
	}
	return out, issues
}

func influenceOn(g *lineage.Graph, from, to, relation string) []lineage.Evidence {
	var out []lineage.Evidence
	for _, e := range g.Edges {
		if e.From == from && e.To == to && (relation == "" || e.Relation == relation) {
			for _, ev := range e.Evidence {
				if ev.Type == lineage.Influence {
					out = append(out, ev)
				}
			}
		}
	}
	return out
}

func TestImportBareReport(t *testing.T) {
	reps, err := parseFile(t, "report.json")
	if err != nil {
		t.Fatal(err)
	}
	g, issues := mustImport(t, reps, nil, baseGraph(t))
	if len(issues) != 0 {
		t.Errorf("unexpected issues %v", issues)
	}
	// By digest (upper-case hex normalised), explicit ref.
	ev := influenceOn(g, "D", "M1", "")
	if len(ev) != 1 || *ev[0].Score != 0.31 || ev[0].Method != "ablation-retrain" || ev[0].Ref != "runs/d-m1.json" ||
		ev[0].ClaimedAt != "2026-11-20T09:00:00Z" || ev[0].Verification != lineage.Unsigned || ev[0].Signer != "" {
		t.Errorf("D -> M1: %+v", ev)
	}
	// relation picks one of two edges; ref defaults to the report file.
	if ev := influenceOn(g, "M1", "M2", "merged_from"); len(ev) != 1 || ev[0].Ref != "report.json" {
		t.Errorf("M1 -merged_from-> M2: %+v", ev)
	}
	if ev := influenceOn(g, "M1", "M2", "distilled_from"); len(ev) != 0 {
		t.Errorf("distilled_from got evidence: %+v", ev)
	}
}

func TestReimportAndMultipleMeasurements(t *testing.T) {
	reps, _ := parseFile(t, "report.json")
	once, _ := mustImport(t, reps, nil, baseGraph(t))
	twice, _ := mustImport(t, reps, nil, once)
	a, _ := json.Marshal(once)
	b, _ := json.Marshal(twice)
	if string(a) != string(b) {
		t.Fatal("re-import changed the graph")
	}

	// Another method on the same edge is kept.
	tracin, _ := parseFile(t, "tracin.json")
	both, _ := mustImport(t, tracin, nil, once)
	if ev := influenceOn(both, "D", "M3", ""); len(ev) != 2 {
		t.Fatalf("want ablation + tracin on D -> M3, got %+v", ev)
	}

	// Same method and ref with a new score replaces the old one.
	reps[0].Results[2].Score = ptr(0.09)
	updated, _ := mustImport(t, reps, nil, both)
	ev := influenceOn(updated, "D", "M3", "")
	if len(ev) != 2 || *ev[0].Score != 0.09 || ev[1].Method != "tracin" {
		t.Fatalf("D -> M3 after update: %+v", ev)
	}

	// impact: influence_methods decides which score counts.
	policy := func(methods ...string) *lineage.Graph {
		g, _ := updated.Clone()
		g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.1, InfluenceMethods: methods}}
		return g
	}
	if s := statusOf(t, policy("ablation-retrain"), "M3"); s != "cleared" {
		t.Errorf("ablation only: M3 %s", s)
	}
	if s := statusOf(t, policy("tracin"), "M3"); s != "affected" {
		t.Errorf("tracin only: M3 %s", s)
	}
	if s := statusOf(t, policy(), "M3"); s != "affected" {
		t.Errorf("all methods (max): M3 %s", s)
	}
}

func statusOf(t *testing.T, g *lineage.Graph, id string) string {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Results[0].Findings {
		if f.Artifact == id {
			return f.Status.String()
		}
	}
	return ""
}

func ptr(f float64) *float64 { return &f }

func TestParseErrors(t *testing.T) {
	for file, want := range map[string]string{
		"bad-version.json":   "version",
		"bad-score.json":     "outside [0,1]",
		"missing-score.json": "score is required",
		"bad-time.json":      "RFC 3339",
		"no-method.json":     "method is required",
		"empty-results.json": "results is empty",
		"unknown-field.json": "unknown field",
	} {
		if _, err := parseFile(t, file); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", file, err, want)
		}
	}
	for name, doc := range map[string]string{"empty": "", "syntax": "{", "array": "[]",
		"only other envelope": `{"payloadType":"application/vnd.cyclonedx+json","payload":"e30=","signatures":[]}`} {
		if _, _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestGraphErrors(t *testing.T) {
	for file, want := range map[string]string{
		"no-edge.json":          "does not create one",
		"ambiguous-edge.json":   "set relation",
		"wrong-relation.json":   "have distilled_from, merged_from",
		"unknown-artifact.json": `"M9" matches no artifact`,
		"duplicate.json":        "same measurement",
	} {
		reps, err := parseFile(t, file)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		Verify(reps, nil)
		_, issues := ToGraph(reps, baseGraph(t))
		if !lineage.HasErrors(issues) || !strings.Contains(messages(issues), want) {
			t.Errorf("%s: want error %q, got %v", file, want, issues)
		}
	}

	// A value that is one artifact's ID and another's digest is ambiguous.
	g := baseGraph(t)
	g.Artifacts = append(g.Artifacts, lineage.Artifact{ID: digestM1, Kind: "model"})
	g.Edges = append(g.Edges, lineage.Edge{From: "D", To: digestM1, Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}})
	reps, _ := parseString(t, report(`{"from":"D","to":"`+digestM1+`","score":0.1}`), "r.json")
	if _, issues := ToGraph(reps, g); !strings.Contains(messages(issues), "is the ID of") {
		t.Errorf("ambiguous ID/digest: %v", issues)
	}
}

func report(results ...string) string {
	return `{"version":"origin-trace/influence-report/v0","method":"ablation-retrain","measured_at":"2026-11-20T09:00:00Z","results":[` +
		strings.Join(results, ",") + `]}`
}

// statement wraps a report in an in-toto Statement whose subject lists digests.
func statement(rep string, subject ...string) string {
	var subs []string
	for _, d := range subject {
		alg, hex, _ := strings.Cut(d, ":")
		subs = append(subs, `{"digest":{"`+alg+`":"`+hex+`"}}`)
	}
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[` + strings.Join(subs, ",") +
		`],"predicateType":"` + PredicateType + `","predicate":` + rep + `}`
}

// sign returns a DSSE envelope over payload (signed over signedPayload).
func sign(key ed25519.PrivateKey, keyid, payload, signedPayload string) string {
	sig := ed25519.Sign(key, trust.PAE("application/vnd.in-toto+json", []byte(signedPayload)))
	return `{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString([]byte(payload)) +
		`","signatures":[{"keyid":"` + keyid + `","sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}]}`
}

func rootFor(t *testing.T, pub ed25519.PublicKey) *trust.Root {
	t.Helper()
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "lab", "algorithm": "ed25519", "status": "trusted",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignedReports(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader) // in memory only
	root := rootFor(t, pub)
	rep := report(
		`{"from":"`+digestD+`","to":"`+digestM1+`","score":0.31}`, // digests, to in subject
		`{"from":"D","to":"M3","score":0.004}`,                    // IDs
		`{"from":"M1","to":"M2","relation":"merged_from","score":0.27}`,
	)
	st := statement(rep, digestM1)
	other := statement(report(`{"from":"D","to":"M3","score":0.5}`), digestM1)
	other = strings.Replace(other, PredicateType, "https://slsa.dev/provenance/v1", 1)
	bundle := sign(key, "lab", st, st) + "\n" + sign(key, "lab", other, other) + "\n" +
		`{"payloadType":"application/vnd.cyclonedx+json","payload":"e30=","signatures":[]}` + "\n"

	reps, warns := parseString(t, bundle, "signed.intoto.jsonl")
	if len(reps) != 1 || len(warns) != 2 {
		t.Fatalf("reports %d, warnings %v", len(reps), warns)
	}
	g, issues := mustImport(t, reps, root, baseGraph(t))
	for _, ev := range append(influenceOn(g, "D", "M1", ""), influenceOn(g, "D", "M3", "")...) {
		if ev.Verification != lineage.SignatureValid || ev.Signer != "lab" {
			t.Errorf("evidence %+v", ev)
		}
	}
	msgs := messages(issues)
	if strings.Count(msgs, "refers to an artifact by ID") != 2 || strings.Contains(msgs, "results[0]") {
		t.Errorf("want ID warnings on results 1 and 2 only:\n%s", msgs)
	}

	// to as a digest that is not in the subject.
	notInSubject := statement(report(`{"from":"D","to":"`+digestM1+`","score":0.2}`), "sha256:"+strings.Repeat("c", 64))
	reps, _ = parseString(t, sign(key, "lab", notInSubject, notInSubject), "s.jsonl")
	_, issues = mustImport(t, reps, root, baseGraph(t))
	if !strings.Contains(messages(issues), "is not in the statement subject") {
		t.Errorf("issues %v", issues)
	}

	// Verification states.
	cases := []struct {
		name string
		doc  string
		root *trust.Root
		want lineage.Verification
	}{
		{"no trust root", sign(key, "lab", st, st), nil, lineage.Unverified},
		{"tampered", sign(key, "lab", strings.Replace(st, "0.31", "0.01", 1), st), root, lineage.InvalidSignature},
		{"bare statement", st, root, lineage.Unsigned},
		{"bare report", rep, root, lineage.Unsigned},
		{"bare report, no root", rep, nil, lineage.Unsigned},
	}
	for _, c := range cases {
		reps, _ := parseString(t, c.doc, "x")
		Verify(reps, c.root)
		if reps[0].Verification != c.want {
			t.Errorf("%s: %s, want %s", c.name, reps[0].Verification, c.want)
		}
	}
}

func messages(issues []lineage.Issue) string {
	var b strings.Builder
	for _, i := range issues {
		b.WriteString(i.String() + "\n")
	}
	return b.String()
}

// Regression: a signed report whose payload was altered after signing (one
// byte of a score) verifies as invalid_signature. It must not replace the
// valid measurement, and impact must not use the altered score.
func TestTamperedScoreIsNeverUsed(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader) // in memory only
	root := rootFor(t, pub)
	st := statement(report(`{"from":"`+digestD+`","to":"`+digestM1+`","score":0.31,"ref":"runs/d-m1"}`), digestM1)
	tampered := strings.Replace(st, `"score":0.31`, `"score":0.91`, 1) // one byte: 3 -> 9
	if len(tampered) != len(st) || tampered == st {
		t.Fatal("tampering must change exactly one byte")
	}
	good := sign(key, "lab", st, st)
	forged := sign(key, "lab", tampered, st) // signature over the original

	// (a) Import the valid report, then the forged one: the valid score stays.
	reps, _ := parseString(t, good, "lab.intoto.jsonl")
	g, _ := mustImport(t, reps, root, baseGraph(t))
	reps, _ = parseString(t, forged, "lab.intoto.jsonl")
	if reps[0].Results[0].Score == nil || *reps[0].Results[0].Score != 0.91 {
		t.Fatal("forged payload not parsed as intended")
	}
	g, issues := mustImport(t, reps, root, g)
	ev := influenceOn(g, "D", "M1", "")
	if len(ev) != 1 || *ev[0].Score != 0.31 || ev[0].Verification != lineage.SignatureValid {
		t.Fatalf("valid measurement replaced: %+v", ev)
	}
	msgs := messages(issues)
	if !strings.Contains(msgs, "INVALID SIGNATURE") || !strings.Contains(msgs, "kept the valid measurement") {
		t.Errorf("warnings:\n%s", msgs)
	}

	// (b) The forged report alone: recorded, but impact ignores its score.
	reps, _ = parseString(t, forged, "lab.intoto.jsonl")
	g, _ = mustImport(t, reps, root, baseGraph(t))
	ev = influenceOn(g, "D", "M1", "")
	if len(ev) != 1 || *ev[0].Score != 0.91 || ev[0].Verification != lineage.InvalidSignature {
		t.Fatalf("forged evidence: %+v", ev)
	}
	g.Policies = []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5}}
	ix, _ := lineage.Build(g)
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, impact.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Results[0].Findings {
		if f.Artifact == "M1" {
			if f.Status != impact.NeedsReview || !strings.Contains(f.Reason(), "evidence with invalid signature ignored [influence]") {
				t.Fatalf("M1: %s %q", f.Status, f.Reason())
			}
			return
		}
	}
	t.Fatal("M1 not in findings")
}

func TestStdErr(t *testing.T) {
	reps, _ := parseString(t, report(`{"from":"D","to":"M3","score":0.02,"stderr":0.015}`, `{"from":"M1","to":"M2","relation":"merged_from","score":0.3}`), "r.json")
	g, _ := mustImport(t, reps, nil, baseGraph(t))
	if ev := influenceOn(g, "D", "M3", ""); len(ev) != 1 || ev[0].StdErr == nil || *ev[0].StdErr != 0.015 {
		t.Fatalf("stderr not recorded: %+v", ev)
	}
	if ev := influenceOn(g, "M1", "M2", "merged_from"); len(ev) != 1 || ev[0].StdErr != nil {
		t.Fatalf("absent stderr must stay absent: %+v", ev)
	}
	for _, bad := range []string{"-0.1", "1.5"} {
		if _, _, err := Parse(strings.NewReader(report(`{"from":"D","to":"M3","score":0.02,"stderr":` + bad + `}`))); err == nil ||
			!strings.Contains(err.Error(), "stderr") {
			t.Errorf("stderr %s: %v", bad, err)
		}
	}
}

func TestSourceFields(t *testing.T) {
	doc := report(`{"from":"D","to":"M3","score":0.02}`)
	reps, _ := parseString(t, doc, "r.json")
	reps[0].SourceFile = "reports/r.json"
	if reps[0].Digest != intoto.RecordDigest([]byte(doc)) {
		t.Fatalf("bare report digest %q", reps[0].Digest)
	}
	g, _ := mustImport(t, reps, nil, baseGraph(t))
	ev := influenceOn(g, "D", "M3", "")
	if len(ev) != 1 || ev[0].Source != "reports/r.json" || ev[0].SourceDigest != reps[0].Digest {
		t.Fatalf("evidence %+v", ev)
	}

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	st := statement(doc, digestM1)
	reps, _ = parseString(t, sign(key, "lab", st, st), "s.jsonl")
	if reps[0].Digest != intoto.RecordDigest([]byte(st)) {
		t.Fatalf("signed report digest %q should be the payload's", reps[0].Digest)
	}
}

// TestCollidingKeysAreNotDuplicates (#43): the edges x -[r]-> "y -[r]-> z"
// and "x -[r]-> y" -[r]-> z once had the same key. Two measurements with the
// same method and ref, one on each, are two measurements, not a duplicate.
func TestCollidingKeysAreNotDuplicates(t *testing.T) {
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "x", Kind: "model"}, {ID: "y -[r]-> z", Kind: "model"}, {ID: "x -[r]-> y", Kind: "model"}, {ID: "z", Kind: "model"}},
		Edges: []lineage.Edge{
			{From: "x", To: "y -[r]-> z", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
			{From: "x -[r]-> y", To: "z", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
		}}
	reps, err := parseString(t, report(`{"from":"x","to":"y -[r]-> z","score":0.1,"ref":"m"}`,
		`{"from":"x -[r]-> y","to":"z","score":0.2,"ref":"m"}`), "r.json")
	if err != nil {
		t.Fatal(err)
	}
	out, issues := ToGraph(reps, g)
	if lineage.HasErrors(issues) {
		t.Fatalf("issues: %v", issues)
	}
	for i, want := range []float64{0.1, 0.2} {
		var got []float64
		for _, ev := range out.Edges[i].Evidence {
			if ev.Type == lineage.Influence {
				got = append(got, *ev.Score)
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("edge %s: scores %v, want [%v]", out.Edges[i].Key(), got, want)
		}
	}
}

// TestWeakerCopyKeepsMeasurement: a copy of a measurement with an invalid
// signature replaces none without one, in either order, and a signed
// measurement marked unconfirmed is replaced only by a report that verifies.
func TestWeakerCopyKeepsMeasurement(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader) // in memory only
	root := rootFor(t, pub)
	one := func(score string) string {
		return report(`{"from":"` + digestD + `","to":"` + digestM1 + `","score":` + score + `,"ref":"r"}`)
	}
	st := statement(one("0.31"), digestM1)
	other := strings.Replace(st, "0.31", "0.01", 1)
	const signed, bare, invalid = "signed", "bare", "invalid"
	load := func(kind string) []Report {
		doc := map[string]string{signed: sign(key, "lab", st, st), bare: one("0.02"), invalid: sign(key, "lab", other, st)}[kind]
		reps, _ := parseString(t, doc, kind+".json")
		return reps
	}
	for _, tc := range []struct {
		name          string
		first         string
		trusted, mark bool // the first import has the trust root; its evidence is then marked
		second        string
		score         float64
		marked        bool
	}{
		{"never checked, then invalid", signed, false, false, invalid, 0.31, false},
		{"unsigned, then invalid", bare, false, false, invalid, 0.02, false},
		{"invalid, then unsigned", invalid, true, false, bare, 0.02, false},
		{"invalid, then valid", invalid, true, false, signed, 0.31, false},
		{"marked, then invalid", signed, false, true, invalid, 0.31, true},
		{"marked and invalid, then invalid", invalid, true, true, invalid, 0.01, true},
		{"marked, then unsigned", signed, false, true, bare, 0.31, true},
		{"marked, then valid", signed, false, true, signed, 0.31, false},
		{"marked and unsigned, then unsigned", bare, false, true, bare, 0.02, false},
		{"unsigned, then valid", bare, false, false, signed, 0.31, false},
	} {
		r := root
		if !tc.trusted {
			r = nil
		}
		g, _ := mustImport(t, load(tc.first), r, baseGraph(t))
		for i := range g.Edges {
			for j := range g.Edges[i].Evidence {
				if ev := &g.Edges[i].Evidence[j]; ev.Type == lineage.Influence && ev.Ref == "r" {
					ev.Unconfirmed = tc.mark
				}
			}
		}
		g, _ = mustImport(t, load(tc.second), root, g)
		if ev := influenceOn(g, "D", "M1", ""); len(ev) != 1 || *ev[0].Score != tc.score || ev[0].Unconfirmed != tc.marked {
			t.Errorf("%s: %+v, want score %g, unconfirmed %t", tc.name, ev, tc.score, tc.marked)
		}
	}
}
