package lineage

import (
	"strings"
	"testing"
)

func TestExampleIsValid(t *testing.T) {
	g, err := Load("../../examples/model-lineage/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	_, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := map[string]string{
		"cycle": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"declared"}]},
			         {"from":"B","to":"A","relation":"r","evidence":[{"type":"declared"}]}]}`,
		"unknown artifact": `{"artifacts":[{"id":"A"}],
			"edges":[{"from":"A","to":"Z","relation":"r","evidence":[{"type":"declared"}]}]}`,
		"influence without score": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence"}]}]}`,
		"score out of range": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence","score":1.5}]}]}`,
		"bad trigger": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"sometimes"}]}`,
		"influence without threshold": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"influence"}]}`,
		"duplicate id":        `{"artifacts":[{"id":"A"},{"id":"A"}],"edges":[]}`,
		"other major version": `{"version":"origin-trace/v2","artifacts":[{"id":"A"}],"edges":[]}`,
		"unknown version":     `{"version":"something-else","artifacts":[{"id":"A"}],"edges":[]}`,
		"empty relation": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"","evidence":[{"type":"declared"}]}]}`,
		"missing relation": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","evidence":[{"type":"declared"}]}]}`,
		"empty policy id": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"source":"A","trigger":"use"}]}`,
		"influence_methods on use trigger": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"use","influence_methods":["ablation-retrain"]}]}`,
		"empty influence method": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.1,"influence_methods":[""]}]}`,
		"negative stderr": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence","score":0.1,"stderr":-0.01}]}]}`,
		"stderr above 1": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"influence","score":0.1,"stderr":1.5}]}]}`,
		"negative clear_margin": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.1,"clear_margin":-0.1}]}`,
		"clear_margin on use trigger": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"use","clear_margin":0.05}]}`,
		"bad source_digest": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"execution","source":"x.jsonl","source_digest":"md5:00"}]}]}`,
		"duplicate policy id": `{"artifacts":[{"id":"A"}],"edges":[],
			"policies":[{"id":"p","source":"A","trigger":"use"},{"id":"p","source":"A","trigger":"use"}]}`,
		"unknown verification": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"execution","verification":"trusted-ish"}]}]}`,
		"bad claimed_at": `{"artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"execution","claimed_at":"yesterday"}]}]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			g, err := Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			_, issues := Build(g)
			if !HasErrors(issues) {
				t.Fatalf("expected an error, got %v", issues)
			}
		})
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	_, err := Parse([]byte(`{"artifacts":[],"edges":[],"typo":1}`))
	if err == nil || !strings.Contains(err.Error(), "typo") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestTopologicalOrder(t *testing.T) {
	g, _ := Parse([]byte(`{"artifacts":[{"id":"C"},{"id":"B"},{"id":"A"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"declared"}]},
		         {"from":"B","to":"C","relation":"r","evidence":[{"type":"declared"}]}]}`))
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	if got := strings.Join(ix.Order(), ","); got != "A,B,C" {
		t.Fatalf("order = %s", got)
	}
}

func TestNewEvidenceFieldsRoundTrip(t *testing.T) {
	doc := `{"version":"origin-trace/v0","artifacts":[{"id":"A"},{"id":"B"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[
			{"type":"execution","signer":"k","builder":"https://ci/b","verification":"valid","claimed_at":"2026-11-01T10:00:00Z"}]}],
		"policies":[{"id":"p","source":"A","trigger":"use","require_verified":true}]}`
	g, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if _, issues := Build(g); HasErrors(issues) || len(issues) != 0 {
		t.Fatal(issues)
	}
	ev := g.Edges[0].Evidence[0]
	if ev.Builder != "https://ci/b" || ev.Verification != SignatureValid || ev.ClaimedAt == "" || !g.Policies[0].RequireVerified {
		t.Fatalf("fields not decoded: %+v %+v", ev, g.Policies[0])
	}
	for _, v := range []Verification{Unverified, Unsigned, SignatureValid, InvalidSignature, UnknownKey, RevokedKey} {
		if !v.Known() {
			t.Errorf("%s not known", v)
		}
	}
}

func TestBuilderOnNonExecutionWarns(t *testing.T) {
	g, _ := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A"},{"id":"B"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[{"type":"declared","builder":"b"}]}]}`))
	_, issues := Build(g)
	if HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, "builder") {
		t.Fatal(issues)
	}
}

func TestValidationWarnings(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"missing version": {`{"artifacts":[{"id":"A"}],"edges":[]}`, `no version; read as origin-trace/v0`},
		"digest no alg":   {`{"version":"origin-trace/v0","artifacts":[{"id":"A","digest":"abcd"}],"edges":[]}`, "not <alg>:<lowercase hex>"},
		"digest upper":    {`{"version":"origin-trace/v0","artifacts":[{"id":"A","digest":"sha256:ABCD"}],"edges":[]}`, "not <alg>:<lowercase hex>"},
		"digest not hex":  {`{"version":"origin-trace/v0","artifacts":[{"id":"A","digest":"sha256:xyz"}],"edges":[]}`, "not <alg>:<lowercase hex>"},
		"empty evidence": {`{"version":"origin-trace/v0","artifacts":[{"id":"A"},{"id":"B"}],
			"edges":[{"from":"A","to":"B","relation":"r","evidence":[]}]}`, "no evidence"},
	}
	for name, c := range cases {
		g, err := Parse([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, issues := Build(g)
		if HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, c.want) {
			t.Errorf("%s: want one warning containing %q, got %v", name, c.want, issues)
		}
	}
	// Accepted digest forms produce no warning.
	for _, d := range []string{"sha256:1d9f0c7a", "sha3_256:00ff", "gitCommit:695252f664b9"} {
		g, _ := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A","digest":"` + d + `"}],"edges":[]}`))
		if _, issues := Build(g); len(issues) != 0 {
			t.Errorf("%s: unexpected %v", d, issues)
		}
	}
}

func TestInfluenceMethods(t *testing.T) {
	g, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A"}],"edges":[],
		"policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.1,"clear_margin":0.02,"influence_methods":["ablation-retrain","tracin"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, issues := Build(g); len(issues) != 0 {
		t.Fatal(issues)
	}
	p := g.Policies[0]
	if !p.AcceptsMethod("ablation-retrain") || !p.AcceptsMethod("tracin") || p.AcceptsMethod("teacher-agreement") || p.AcceptsMethod("") {
		t.Fatalf("AcceptsMethod wrong for %v", p.InfluenceMethods)
	}
	if !(Policy{}).AcceptsMethod("anything") {
		t.Fatal("empty influence_methods must accept every method")
	}
}

func TestStdErrAndClearMargin(t *testing.T) {
	g, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A"},{"id":"B"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[
			{"type":"influence","score":0.02,"stderr":0,"method":"m"},
			{"type":"declared","stderr":0.1}]}],
		"policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.1,"clear_margin":0.05}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, issues := Build(g)
	if HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, "stderr set on declared") {
		t.Fatalf("issues %v", issues)
	}
	if se := g.Edges[0].Evidence[0].StdErr; se == nil || *se != 0 {
		t.Fatal("stderr 0 must be kept (not dropped as empty)")
	}
	if g.Policies[0].ClearMargin != 0.05 {
		t.Fatal("clear_margin not decoded")
	}
}

func TestNoClearMarginWarns(t *testing.T) {
	cases := map[string]bool{
		`{"id":"p","source":"A","trigger":"influence","threshold":0.1}`:                     true,
		`{"id":"p","source":"A","trigger":"influence","threshold":0.1,"clear_margin":0.02}`: false,
		`{"id":"p","source":"A","trigger":"use"}`:                                           false,
	}
	for policy, warn := range cases {
		g, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A"}],"edges":[],"policies":[` + policy + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, issues := Build(g)
		got := len(issues) == 1 && issues[0].Severity == "warning" &&
			issues[0].Message == "no clear_margin: noisy measurements near the threshold can clear affected artifacts; see docs/benchmark.md"
		if got != warn || HasErrors(issues) || (!warn && len(issues) != 0) {
			t.Errorf("%s: issues %v, want warning %v", policy, issues, warn)
		}
	}
}

func TestSourceFields(t *testing.T) {
	g, err := Parse([]byte(`{"version":"origin-trace/v0","artifacts":[{"id":"A"},{"id":"B"}],
		"edges":[{"from":"A","to":"B","relation":"r","evidence":[
			{"type":"execution","source":"att.jsonl","source_digest":"sha256:ab12"},
			{"type":"declared","source_digest":"sha256:cd34"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, issues := Build(g)
	if HasErrors(issues) || len(issues) != 1 || !strings.Contains(issues[0].Message, "source_digest without source") {
		t.Fatalf("issues %v", issues)
	}
	if ev := g.Edges[0].Evidence[0]; ev.Source != "att.jsonl" || ev.SourceDigest != "sha256:ab12" {
		t.Fatalf("fields not decoded: %+v", ev)
	}
}

func TestDeclaredOnlyAndModelsWithoutInputs(t *testing.T) {
	if !(Edge{}).DeclaredOnly() || !(Edge{Evidence: []Evidence{{Type: Declared}, {Type: Declared}}}).DeclaredOnly() {
		t.Error("empty or declared-only edge")
	}
	if (Edge{Evidence: []Evidence{{Type: Declared}, {Type: Execution}}}).DeclaredOnly() {
		t.Error("edge with execution evidence is not declared-only")
	}
	g, err := Load("../../examples/model-lineage/graph.json")
	if err != nil {
		t.Fatal(err)
	}
	ix, _ := Build(g)
	if got := ix.ModelsWithoutInputs(); len(got) != 2 || got[0] != "M0" || got[1] != "M3" {
		t.Fatalf("orphan models %v", got)
	}
}

func TestVersionsAndSeries(t *testing.T) {
	g := &Graph{Version: Version, Artifacts: []Artifact{
		{ID: "db/t", Kind: "dataset"}, // an unversioned artifact named like the series
		{ID: "db/t@1", Kind: "dataset", Series: []Membership{{Series: "db/t", Version: "1", Basis: "name", Source: "graph_v0"}}},
		{ID: "db/t@2", Kind: "dataset", Series: []Membership{{Series: "db/t", Version: "2", Basis: "name", Source: "graph_v0"}}},
		{ID: "db/u@1", Kind: "dataset", Series: []Membership{{Series: "db/u", Version: "1", Basis: "name", Source: "graph_v0"}}},
		{ID: "m", Kind: "model"},
	}}
	ix, issues := Build(g)
	if HasErrors(issues) {
		t.Fatal(issues)
	}
	for target, want := range map[string]string{
		"db/t":   "db/t db/t@1 db/t@2", // the table: the unversioned artifact and every version
		"db/t@2": "db/t@2",             // one version
		"db/u":   "db/u@1",             // a series with no unversioned artifact
		"m":      "m",
		"db/t@9": "", // no such version
		"nope":   "",
	} {
		if got := strings.Join(ix.Resolve(target), " "); got != want {
			t.Errorf("Resolve(%q) = %q, want %q", target, got, want)
		}
	}
	if got := strings.Join(ix.Versions("db/t"), " "); got != "db/t@1 db/t@2" {
		t.Errorf("Versions = %q", got)
	}
}

func TestVersionSeriesValidation(t *testing.T) {
	for name, arts := range map[string][]Artifact{
		"version without series":  {{ID: "a", Kind: "dataset", Series: []Membership{{Series: "", Version: "1", Basis: "name", Source: "graph_v0"}}}},
		"no basis":                {{ID: "a", Kind: "dataset", Series: []Membership{{Series: "s", Version: "1", Source: "graph_v0"}}}},
		"basis not an enum value": {{ID: "a", Kind: "dataset", Series: []Membership{{Series: "s", Version: "1", Basis: "By Name", Source: "graph_v0"}}}},
		"series is a version":     {{ID: "s@1", Kind: "dataset", Series: []Membership{{Series: "s", Version: "1", Basis: "name", Source: "graph_v0"}}}, {ID: "x", Kind: "dataset", Series: []Membership{{Series: "s@1", Version: "2", Basis: "name", Source: "graph_v0"}}}},
	} {
		if _, issues := Build(&Graph{Version: Version, Artifacts: arts}); !HasErrors(issues) {
			t.Errorf("%s: no error", name)
		}
	}
	// A series without a version: content a record places in a dataset
	// without naming a version.
	ok := []Artifact{{ID: "a", Kind: "dataset", Series: []Membership{{Series: "s", Basis: BasisDigest, Source: SourceOpenLineage}}}}
	if _, issues := Build(&Graph{Version: Version, Artifacts: ok}); HasErrors(issues) {
		t.Errorf("series without version: %v", issues)
	}
}
