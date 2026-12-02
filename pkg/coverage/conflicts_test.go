package coverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// signedEvidence is what import intoto records for one attestation.
func signedEvidence(digest string, v lineage.Verification, signer string) []lineage.Evidence {
	return []lineage.Evidence{
		{Type: lineage.Execution, Verification: v, Signer: signer, Ref: "train.intoto.jsonl", Source: "train.intoto.jsonl", SourceDigest: digest},
		{Type: lineage.Integrity, Verification: v, Signer: signer, Ref: "train.intoto.jsonl", Source: "train.intoto.jsonl", SourceDigest: digest,
			FromDigest: "sha256:" + strings.Repeat("1", 64), ToDigest: "sha256:" + strings.Repeat("9", 64)},
	}
}

func conflictGraph() *lineage.Graph {
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	r1 := "sha256:" + strings.Repeat("a", 64)
	return &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{
			{ID: "X", Kind: "dataset", Digest: d("1")}, {ID: "Y", Kind: "dataset"}, {ID: "Z", Kind: "dataset"},
			{ID: "W", Kind: "dataset"}, {ID: "M", Kind: "model", Digest: d("9")},
		},
		Edges: []lineage.Edge{
			// The signed record R1 says M was built from X.
			{From: "X", To: "M", Relation: "built_from", Evidence: signedEvidence(r1, lineage.SignatureValid, "ci")},
			// OpenLineage also records X -> M: mentioned by R1, no conflict.
			{From: "X", To: "M", Relation: "airflow/train", Evidence: []lineage.Evidence{{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run-1"}}},
			// OpenLineage records Y -> M: R1 does not mention Y.
			{From: "Y", To: "M", Relation: "airflow/train", Evidence: []lineage.Evidence{{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run-1"}}},
			// A declaration also counts as a source.
			{From: "Z", To: "M", Relation: "declared", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
			// Only an influence measurement: no source records this input.
			{From: "W", To: "M", Relation: "measured", Evidence: []lineage.Evidence{{Type: lineage.Influence, Score: new(0.5), Method: "ablation"}}},
		},
	}
}

func conflictsOf(t *testing.T, g *lineage.Graph, opt Options) Report {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return Compute(ix, opt)
}

func metricNamed(r Report, name string) Metric {
	for _, m := range r.Metrics {
		if m.Name == name {
			return m
		}
	}
	return Metric{}
}

func TestProvenanceConflicts(t *testing.T) {
	r := conflictsOf(t, conflictGraph(), Options{})
	var got []string
	for _, c := range r.ProvenanceConflicts {
		var by []string
		for _, s := range c.SupportedBy {
			by = append(by, string(s.Type)+":"+string(s.Verification)+":"+s.Ref)
		}
		got = append(got, c.Edge+" by "+strings.Join(by, ",")+" not "+c.NotMentionedBy[0].SourceDigest[:13])
	}
	want := []string{
		"Y -[airflow/train]-> M by execution:unsigned:run-1 not sha256:aaaaaa",
		"Z -[declared]-> M by declared:: not sha256:aaaaaa",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("conflicts:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	m := metricNamed(r, ProvenanceConflicts)
	if m.N != 2 || m.Total != 5 || strings.Join(m.Items, ",") != "Y -[airflow/train]-> M,Z -[declared]-> M" {
		t.Errorf("metric %+v", m)
	}
	line := r.ProvenanceConflicts[0].Line()
	for _, s := range []string{"Y -[airflow/train]-> M", "execution unsigned ref run-1", "train.intoto.jsonl (sha256:aaaa", "signed by ci"} {
		if !strings.Contains(line, s) {
			t.Errorf("line lacks %q: %s", s, line)
		}
	}
	if len(r.Shown()) != len(r.Metrics) {
		t.Error("a metric with conflicts is hidden from text")
	}
}

// TestProvenanceConflictsNeedValidSignedRecord: an attestation that is not
// valid (unverified, signed by a key the trust root now revokes, ...) defines
// no scope, so it yields no conflict.
func TestProvenanceConflictsNeedValidSignedRecord(t *testing.T) {
	for _, v := range []lineage.Verification{"", lineage.Unverified, lineage.Unsigned, lineage.InvalidSignature, lineage.UnknownKey, lineage.RevokedKey} {
		g := conflictGraph()
		g.Edges[0].Evidence = signedEvidence("sha256:"+strings.Repeat("a", 64), v, "ci")
		r := conflictsOf(t, g, Options{})
		if len(r.ProvenanceConflicts) != 0 || metricNamed(r, ProvenanceConflicts).Total != 0 {
			t.Errorf("verification %q: %+v", v, r.ProvenanceConflicts)
		}
		if len(r.Shown()) != len(r.Metrics)-1 {
			t.Errorf("verification %q: provenance_conflicts with N=0 shown in text", v)
		}
	}
}

// TestProvenanceConflictsTwoSignedRecords: two signed records for the same
// output that list different inputs are each reported as not mentioning the
// other's input.
func TestProvenanceConflictsTwoSignedRecords(t *testing.T) {
	g := conflictGraph()
	g.Edges = g.Edges[:1]
	g.Artifacts[1].Digest = "sha256:" + strings.Repeat("2", 64)
	ev := signedEvidence("sha256:"+strings.Repeat("b", 64), lineage.SignatureValid, "ci")
	ev[1].FromDigest = g.Artifacts[1].Digest
	g.Edges = append(g.Edges, lineage.Edge{From: "Y", To: "M", Relation: "built_from", Evidence: ev})
	r := conflictsOf(t, g, Options{})
	if len(r.ProvenanceConflicts) != 2 {
		t.Fatalf("%d conflicts, want 2: %+v", len(r.ProvenanceConflicts), r.ProvenanceConflicts)
	}
	for _, c := range r.ProvenanceConflicts {
		if len(c.NotMentionedBy) != 1 || len(c.SupportedBy) != 2 {
			t.Errorf("%s: %+v", c.Edge, c)
		}
	}
}

// TestProvenanceConflictsJoinedByName marks a conflict whose output was
// joined by URI only, and JSON always carries the field.
func TestProvenanceConflictsJoinedByName(t *testing.T) {
	g := conflictGraph()
	g.Artifacts[4].URI = "s3://b/m"
	g.Artifacts[4].NameJoins = []lineage.NameJoin{{Source: "openlineage", Dataset: "s3://b/m", URI: "s3://b/m"}}
	r := conflictsOf(t, g, Options{})
	if !r.ProvenanceConflicts[0].JoinedByName || !strings.Contains(r.ProvenanceConflicts[0].Line(), "joined by URI") {
		t.Errorf("%+v", r.ProvenanceConflicts[0])
	}

	empty := conflictsOf(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: "A"}}}, Options{})
	b, _ := json.Marshal(empty)
	if !strings.Contains(string(b), `"provenance_conflicts":[]`) {
		t.Errorf("JSON lacks an empty provenance_conflicts: %s", b)
	}
}
