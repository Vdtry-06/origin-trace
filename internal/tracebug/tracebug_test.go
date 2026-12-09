package tracebug

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/internal/knownbug"
	"github.com/Vdtry-06/origin-trace/pkg/audit"
	"github.com/Vdtry-06/origin-trace/pkg/coverage"
	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// --- records, built as the CLI would read them ---

// ds is an OpenLineage dataset; version "" means no version facet, a nil
// digest no originTrace_digest facet.
func ds(ns, name, version string, digest map[string]string) openlineage.Dataset {
	d := openlineage.Dataset{Namespace: ns, Name: name, Facets: map[string]json.RawMessage{}}
	if version != "" {
		d.Facets[openlineage.VersionFacet] = json.RawMessage(fmt.Sprintf(`{"datasetVersion":%q}`, version))
	}
	if digest != nil {
		b, _ := json.Marshal(digest)
		d.Facets[openlineage.DigestFacet] = b
	}
	return d
}

// run is one OpenLineage run: a START and its terminal event.
func run(id, end string, in, out []openlineage.Dataset) []openlineage.Event {
	job := &openlineage.Job{Namespace: "jobs", Name: "job-" + id}
	start := openlineage.Event{EventType: openlineage.Start, EventTime: "2026-12-01T00:00:00Z", Run: &openlineage.Run{RunID: id}, Job: job, Inputs: in, Source: "events.jsonl"}
	stop := openlineage.Event{EventType: end, EventTime: "2026-12-01T01:00:00Z", Run: &openlineage.Run{RunID: id}, Job: job, Inputs: in, Outputs: out, Source: "events.jsonl"}
	return []openlineage.Event{start, stop}
}

// importOL imports events as "import openlineage" does (join by URI on).
func importOL(t *testing.T, g *lineage.Graph, events ...[]openlineage.Event) (*lineage.Graph, []lineage.Issue) {
	t.Helper()
	var all []openlineage.Event
	for _, e := range events {
		all = append(all, e...)
	}
	out, issues, _ := openlineage.ToGraphWith(all, g, openlineage.Options{JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatalf("import openlineage: %v", issues)
	}
	return out, issues
}

func rd(name, uri string, digest map[string]string) intoto.ResourceDescriptor {
	return intoto.ResourceDescriptor{Name: name, URI: uri, Digest: digest}
}

// stmt is an unsigned SLSA provenance v1 statement.
func stmt(t *testing.T, source string, subject intoto.ResourceDescriptor, deps ...intoto.ResourceDescriptor) intoto.Statement {
	t.Helper()
	pred, err := json.Marshal(map[string]any{
		"buildDefinition": map[string]any{"buildType": "https://example.com/build", "resolvedDependencies": deps},
		"runDetails":      map[string]any{"builder": map[string]any{"id": "https://example.com/builder"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return intoto.Statement{Type: intoto.StatementType, PredicateType: intoto.SLSAProvenance1, Predicate: pred,
		Subject: []intoto.ResourceDescriptor{subject}, Source: source, SourceFile: source, Verification: lineage.Unverified}
}

// importIntoto imports statements as "import intoto" does (join by URI on,
// subjects of kind kind).
func importIntoto(t *testing.T, g *lineage.Graph, kind string, stmts ...intoto.Statement) (*lineage.Graph, []lineage.Issue) {
	t.Helper()
	out, issues := intoto.ToGraphWith(stmts, g, intoto.Options{SubjectKind: kind, JoinByURI: true})
	if lineage.HasErrors(issues) {
		t.Fatalf("import intoto: %v", issues)
	}
	return out, issues
}

func hex(c string, n int) string { return strings.Repeat(c, n) }

// --- reading the graph, as impact, coverage and audit do ---

type result struct {
	ix     *lineage.Index
	status map[string]impact.Status // finding status by artifact
	audit  *audit.Report
	cov    coverage.Report
}

func analyze(t *testing.T, g *lineage.Graph, ev lineage.Event, p ...lineage.Policy) result {
	t.Helper()
	g.Policies = append(g.Policies, p...)
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("graph: %v", issues)
	}
	imp, err := impact.Analyze(ix, ev, impact.Options{})
	if err != nil {
		t.Fatalf("impact: %v", err)
	}
	cov := coverage.Compute(ix, coverage.Options{})
	r := result{ix: ix, status: map[string]impact.Status{}, cov: cov}
	for _, pr := range imp.Results {
		for _, f := range pr.Findings {
			if s, ok := r.status[f.Artifact]; !ok || f.Status > s {
				r.status[f.Artifact] = f.Status
			}
		}
	}
	r.audit = audit.Build(audit.Input{ToolVersion: "test", GeneratedAt: "2026-12-06T00:00:00Z",
		Graph: audit.File{Path: "graph.json", SHA256: "00"}, Settings: audit.Settings{Mode: impact.ModeEvidence},
		Event: ev, Recorded: g, Impact: imp, Coverage: cov})
	return r
}

// findings lists the findings as "id=status", for messages.
func (r result) findings() string {
	var s []string
	for _, a := range r.ix.Order() {
		if st, ok := r.status[a]; ok {
			s = append(s, a+"="+st.String())
		}
	}
	return strings.Join(s, " ")
}

func (r result) gaps() string {
	var s []string
	for _, g := range r.audit.Coverage.OnPaths {
		s = append(s, g.Metric+":"+g.Item)
	}
	return strings.Join(s, " ")
}

func ids(g *lineage.Graph) string {
	var s []string
	for _, a := range g.Artifacts {
		s = append(s, a.ID)
	}
	return strings.Join(s, " ")
}

func edges(g *lineage.Graph) string {
	var s []string
	for _, e := range g.Edges {
		s = append(s, e.From+"->"+e.To)
	}
	return strings.Join(s, " ")
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// =====================================================================
// 1.1 A table in the graph both with and without a version.
//
// A version and the unversioned table are two artifacts with no edge
// between them. impact's table scope (needs_review for what derives from
// the unversioned table) applies only when a version is a source of the
// event, not when a version is reached on a path.
// =====================================================================

const tbl = "iceberg://lake/sales.orders"

// Forward: s3://raw/orders -> tbl@5 (new, versioned events), tbl -> m (an
// older graph, without versions), as in openlineage's
// TestOldGraphPlusVersionedEvents. m may have used version 5.
func TestTraceBug_1_1_VersionReachedUnversionedTableNotScoped(t *testing.T) {
	old := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: tbl, Kind: lineage.KindDataset}, {ID: "m", Kind: lineage.KindModel}},
		Edges: []lineage.Edge{{From: tbl, To: "m", Relation: "train",
			Evidence: []lineage.Evidence{{Type: lineage.Execution, Ref: "train-run"}}}}}
	g, _ := importOL(t, old, run("r", openlineage.Complete,
		[]openlineage.Dataset{ds("s3://raw", "orders", "", nil)},
		[]openlineage.Dataset{ds("iceberg://lake", "sales.orders", "5", nil)}))
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "s3://raw/orders"})
	t.Logf("artifacts: %s\nedges: %s\nfindings: %s\naudit exit %d, gaps on paths: [%s]",
		ids(g), edges(g), r.findings(), r.audit.ExitCode(), r.gaps())
	if s, ok := r.status["m"]; !ok || s < impact.NeedsReview {
		t.Errorf("m: want needs_review or affected (it may have used %s@5); findings: %s", tbl, r.findings())
	}
	if !strings.Contains(r.gaps(), tbl) {
		t.Errorf("audit gaps on paths do not name %s, the table without a version next to the reached %s@5: [%s]", tbl, tbl, r.gaps())
	}
}

// Reverse: A -> T (unversioned), T@5 -> M. An event on A reaches T; M was
// trained on version 5 of T, which may be what A produced.
func TestTraceBug_1_1_UnversionedTableReachedVersionNotScoped(t *testing.T) {
	g, _ := importOL(t, nil,
		run("r1", openlineage.Complete,
			[]openlineage.Dataset{ds("s3://raw", "a", "", nil)},
			[]openlineage.Dataset{ds("iceberg://lake", "sales.orders", "", nil)}),
		run("r2", openlineage.Complete,
			[]openlineage.Dataset{ds("iceberg://lake", "sales.orders", "5", nil)},
			[]openlineage.Dataset{ds("s3://models", "m", "", nil)}))
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "s3://raw/a"})
	t.Logf("artifacts: %s\nedges: %s\nfindings: %s\naudit exit %d, gaps on paths: [%s]",
		ids(g), edges(g), r.findings(), r.audit.ExitCode(), r.gaps())
	if s, ok := r.status["s3://models/m"]; !ok || s < impact.NeedsReview {
		t.Errorf("s3://models/m: want needs_review or affected (trained on %s@5; the event reaches %s); findings: %s", tbl, tbl, r.findings())
	}
}

// =====================================================================
// 1.2 A resolvedDependencies entry with a uri and no digest, next to one
// with a digest. The entry is skipped with an import warning; nothing in
// the graph, coverage or audit shows that the model had another input.
//
// Fixed in v0.20.0 for a warehouse table (recorded by name, needs review
// at most). Known limitation for a file or object: recording it by uri
// was tried and withdrawn, because the location artifact shares its ID
// with the OpenLineage dataset at that uri and the importers disagreed
// (review of #78). It waits for the format v1 design.
// =====================================================================

func TestKnownBug_1_2_DependencyWithoutDigestLeavesNoTrace(t *testing.T) {
	knownbug.Check(t, "1.2")
	const dropped = "s3://bucket/extra/labels.csv"
	data := rd("train.csv", "s3://bucket/train.csv", map[string]string{"sha256": hex("d", 64)})
	g, issues := importIntoto(t, nil, lineage.KindModel,
		stmt(t, "model.intoto.jsonl", rd("model", "", map[string]string{"sha256": hex("a", 64)}),
			data, rd("labels.csv", dropped, nil)))
	var warned []string
	for _, is := range issues {
		warned = append(warned, is.Message)
	}
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "sha256:" + hex("d", 12)})
	t.Logf("import warnings: %q\nartifacts: %s\nedges: %s\nfindings: %s\naudit exit %d, gaps on paths: [%s]",
		warned, ids(g), edges(g), r.findings(), r.audit.ExitCode(), r.gaps())
	graphJSON, covJSON, auditJSON := mustJSON(t, g), mustJSON(t, r.cov), mustJSON(t, r.audit)
	for name, doc := range map[string]string{"graph.json": graphJSON, "coverage": covJSON, "audit": auditJSON} {
		if !strings.Contains(doc, dropped) && !strings.Contains(doc, "labels.csv") {
			t.Errorf("%s has no trace of the dependency without a digest (%s)", name, dropped)
		}
	}
}

// =====================================================================
// 1.3 One content, several digest algorithms. Before format v1 an
// artifact kept only its first accepted digest (sha256 before sha512), and
// was found only by it: a record that named the same content by sha512
// alone got a second artifact, and the lineage stopped between the two
// (v0.20.0 reported it: digest_algorithm_unmatched).
//
// Format v1 keeps every digest of an artifact: a record that names the
// content by sha512 alone joins it, since another record gave both. The
// warning stays for content no record names in both algorithms.
// =====================================================================

// joinedByEveryDigest checks that the content is one artifact with both
// digests, that the event reaches want, and that nothing warns of a split.
func joinedByEveryDigest(t *testing.T, g *lineage.Graph, issues []lineage.Issue, r result, want string) {
	t.Helper()
	n := 0
	for _, a := range g.Artifacts {
		if a.HasDigest("sha256:"+hex("1", 64)) && a.HasDigest("sha512:"+hex("2", 128)) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d artifacts have both digests: %s", n, ids(g))
	}
	if !has(r, want) {
		t.Errorf("%s not reached: %s", want, r.findings())
	}
	if countCodeIn(issues, lineage.CodeDigestAlgorithmUnmatched) != 0 {
		t.Errorf("warned of a split: %v", issues)
	}
	for _, m := range r.cov.Metrics {
		if m.Name == coverage.DigestAlgorithmUnmatched && len(m.Items) > 0 {
			t.Errorf("coverage lists %v under digest_algorithm_unmatched", m.Items)
		}
	}
}

func TestTraceBug_1_3_Sha512OnlyDependencyJoined(t *testing.T) {
	both := map[string]string{"sha256": hex("1", 64), "sha512": hex("2", 128)}
	only512 := map[string]string{"sha512": hex("2", 128)}
	g, issues := importIntoto(t, nil, lineage.KindModel,
		stmt(t, "model1.intoto.jsonl", rd("model1", "", both), rd("data", "", map[string]string{"sha256": hex("d", 64)})),
		stmt(t, "model2.intoto.jsonl", rd("model2", "", map[string]string{"sha256": hex("3", 64)}), rd("model1", "", only512)))
	t.Logf("artifacts: %s\nedges: %s", ids(g), edges(g))
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "sha256:" + hex("1", 12)})
	joinedByEveryDigest(t, g, issues, r, "sha256:"+hex("3", 12))
}

// The same with the originTrace_digest facet: an OpenLineage dataset that
// names model1 by sha512 alone.
func TestTraceBug_1_3_Sha512OnlyDigestFacetJoined(t *testing.T) {
	both := map[string]string{"sha256": hex("1", 64), "sha512": hex("2", 128)}
	g, _ := importIntoto(t, nil, lineage.KindModel,
		stmt(t, "model1.intoto.jsonl", rd("model1", "", both), rd("data", "", map[string]string{"sha256": hex("d", 64)})))
	g, issues := importOL(t, g, run("r", openlineage.Complete,
		[]openlineage.Dataset{ds("s3://models", "model1", "", map[string]string{"sha512": hex("2", 128)})},
		[]openlineage.Dataset{ds("s3://out", "scores", "", nil)}))
	t.Logf("artifacts: %s\nedges: %s", ids(g), edges(g))
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "sha256:" + hex("1", 12)})
	joinedByEveryDigest(t, g, issues, r, "s3://out/scores")
}

// =====================================================================
// 1.4 Import order: in-toto names content by digest; an OpenLineage run
// then names it ns/T with the digest facet; a later run names ns/T without
// the facet. Before format v1 the first join recorded no name, so the
// second run got a new artifact ns/T, not related to the content, and an
// event on the content did not reach what the second run made.
//
// Format v1: a table without a version changes content, so "ns/T is this
// content" is false (review findings F1, F2). The content is a version of
// ns/T without a label; ns/T itself is a place, an artifact of its own
// that never takes a digest. The event on the content reaches what derives
// from ns/T through table scope (needs_review), in either order.
// =====================================================================

func TestTraceBug_1_4_NameAfterDigestJoin(t *testing.T) {
	d := map[string]string{"sha256": hex("e", 64)}
	g, _ := importIntoto(t, nil, lineage.KindArtifact,
		stmt(t, "t.intoto.jsonl", rd("T", "", d), rd("src", "", map[string]string{"sha256": hex("5", 64)})))
	g, _ = importOL(t, g, run("r1", openlineage.Complete,
		[]openlineage.Dataset{ds("ns", "T", "", d)},
		[]openlineage.Dataset{ds("ns", "out1", "", nil)}))
	g, _ = importOL(t, g, run("r2", openlineage.Complete,
		[]openlineage.Dataset{ds("ns", "T", "", nil)},
		[]openlineage.Dataset{ds("ns", "out2", "", nil)}))
	t.Logf("artifacts: %s\nedges: %s", ids(g), edges(g))
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	digestID := "sha256:" + hex("e", 12)
	place, ok := ix.Artifact("ns/T")
	content, _ := ix.Artifact(digestID)
	if !ok || place.Digest() != "" || !content.InSeries("ns/T") {
		t.Errorf("want place ns/T without a digest, and %s in series ns/T: %+v %+v", digestID, place, content)
	}
	if got := ix.Resolve("ns/T"); !slices.Contains(got, digestID) {
		t.Errorf("Resolve(ns/T) = %q, want %s among them", got, digestID)
	}
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: digestID})
	if r.status["ns/out1"] != impact.Affected || r.status["ns/out2"] != impact.NeedsReview {
		t.Errorf("want ns/out1 affected, ns/out2 needs_review: %s", r.findings())
	}
}

// =====================================================================
// 1.5 A run that ended FAIL, with outputs.
// =====================================================================

// TestFailedRunWithOutputs: before v0.20.0 the failed run gave no edge and
// no artifact; the only signal was the import warning. Now its edge is
// recorded with outcome failed (the run did not complete), the edge
// after it as usual, and an event on the input reaches both outputs as
// needs_review.
func TestFailedRunWithOutputs(t *testing.T) {
	g, issues := importOL(t, nil,
		run("r1", openlineage.Fail,
			[]openlineage.Dataset{ds("s3://raw", "in", "", nil)},
			[]openlineage.Dataset{ds("s3://stage", "partial", "", nil)}),
		run("r2", openlineage.Complete,
			[]openlineage.Dataset{ds("s3://stage", "partial", "", nil)},
			[]openlineage.Dataset{ds("s3://models", "m", "", nil)}))
	var warned []string
	for _, is := range issues {
		warned = append(warned, string(is.Code)+": "+is.Message)
	}
	t.Logf("import warnings: %q\nartifacts: %s\nedges: %s", warned, ids(g), edges(g))
	if e := edges(g); e != "s3://stage/partial->s3://models/m s3://raw/in->s3://stage/partial" {
		t.Errorf("edges %q", e)
	}
	for _, e := range g.Edges {
		want := lineage.Outcome("")
		if e.From == "s3://raw/in" {
			want = lineage.OutcomeFailed
		}
		if len(e.Evidence) != 1 || e.Evidence[0].Outcome != want {
			t.Errorf("edge %s: evidence %+v, want outcome %q", e.Key(), e.Evidence, want)
		}
	}
	r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "s3://raw/in"})
	if got := r.findings(); got != "s3://stage/partial=needs_review s3://models/m=needs_review" {
		t.Errorf("findings %s", got)
	}
}

// TestTraceBug_1_5_FailedRunLeavesNoSignal: after a failed run wrote an
// output that a later run used, nothing in the graph or its coverage said
// that the output's producer is unknown. The principle: missing
// information gives needs_review or a coverage signal, never silence.
func TestTraceBug_1_5_FailedRunLeavesNoSignal(t *testing.T) {
	g, _ := importOL(t, nil,
		run("r1", openlineage.Fail,
			[]openlineage.Dataset{ds("s3://raw", "in", "", nil)},
			[]openlineage.Dataset{ds("s3://stage", "partial", "", nil)}),
		run("r2", openlineage.Complete,
			[]openlineage.Dataset{ds("s3://stage", "partial", "", nil)},
			[]openlineage.Dataset{ds("s3://models", "m", "", nil)}))
	r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "s3://stage/partial"})
	if doc := mustJSON(t, g) + mustJSON(t, r.cov); !strings.Contains(doc, "s3://raw/in") && !strings.Contains(strings.ToLower(doc), "fail") {
		t.Errorf("neither graph.json nor coverage records the failed run that wrote s3://stage/partial")
	}
}

// =====================================================================
// Known over-report: a run with inputs {A, B} and outputs {X, Y} becomes
// every input -> every output, since OpenLineage does not say which input
// made which output. Accepted, and pinned here so a change shows.
// =====================================================================

func TestKnownOverReportInputsTimesOutputs(t *testing.T) {
	g, _ := importOL(t, nil, run("r", openlineage.Complete,
		[]openlineage.Dataset{ds("s3://in", "a", "", nil), ds("s3://in", "b", "", nil)},
		[]openlineage.Dataset{ds("s3://out", "x", "", nil), ds("s3://out", "y", "", nil)}))
	if e := edges(g); e != "s3://in/a->s3://out/x s3://in/a->s3://out/y s3://in/b->s3://out/x s3://in/b->s3://out/y" {
		t.Fatalf("edges %q", e)
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "s3://in/b"}

	// Default policy (use trigger): X is affected, even if only A made it.
	r := analyze(t, cloneGraph(t, g), ev)
	if r.status["s3://out/x"] != impact.Affected || r.status["s3://out/y"] != impact.Affected {
		t.Errorf("default policy: %s", r.findings())
	}

	// require_verified: OpenLineage evidence is unsigned, so needs_review.
	r = analyze(t, cloneGraph(t, g), ev, lineage.Policy{ID: "p", Source: "s3://in/b", Trigger: lineage.TriggerUse, RequireVerified: true})
	if r.status["s3://out/x"] != impact.NeedsReview || r.status["s3://out/y"] != impact.NeedsReview {
		t.Errorf("require_verified: %s", r.findings())
	}
}

func cloneGraph(t *testing.T, g *lineage.Graph) *lineage.Graph {
	t.Helper()
	c, err := g.Clone()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
