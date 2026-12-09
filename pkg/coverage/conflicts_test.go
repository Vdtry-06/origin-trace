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
			{ID: "X", Kind: "dataset", Digests: lineage.DigestSet(d("1"))}, {ID: "Y", Kind: "dataset"}, {ID: "Z", Kind: "dataset"},
			{ID: "W", Kind: "dataset"}, {ID: "M", Kind: "model", Digests: lineage.DigestSet(d("9"))},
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
	if len(r.Shown()) != len(r.Metrics)-6 {
		t.Error("a metric with conflicts is hidden from text, or the empty unchecked metric shown")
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
		if len(r.Shown()) != len(r.Metrics)-7 {
			t.Errorf("verification %q: an empty provenance metric shown in text", v)
		}
	}
}

// TestProvenanceConflictsTwoSignedRecords: two signed records for the same
// output that list different inputs are each reported as not mentioning the
// other's input.
func TestProvenanceConflictsTwoSignedRecords(t *testing.T) {
	g := conflictGraph()
	g.Edges = g.Edges[:1]
	g.Artifacts[1].SetDigest("sha256:" + strings.Repeat("2", 64))
	ev := signedEvidence("sha256:"+strings.Repeat("b", 64), lineage.SignatureValid, "ci")
	ev[1].FromDigest = g.Artifacts[1].Digest()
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

// edgesOf lists the edges of conflicts, in order.
func edgesOf(cs []ProvenanceConflict) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Edge)
	}
	return strings.Join(out, ",")
}

// TestProvenanceNameJoinOnlyIsUnchecked: when the output has a name_join
// from OpenLineage, an input recorded only by OpenLineage is not compared
// with the signed record: it is unchecked, not a conflict. A declaration on
// such an output is unchecked too. JSON always has both lists.
func TestProvenanceNameJoinOnlyIsUnchecked(t *testing.T) {
	g := conflictGraph()
	g.Artifacts[4].URI = "s3://b/m"
	g.Artifacts[4].Names = []lineage.Name{{Name: "s3://b/m", Basis: lineage.BasisURI, Source: lineage.SourceOpenLineage, URI: "s3://b/m"}}
	r := conflictsOf(t, g, Options{})
	if got := edgesOf(r.ProvenanceConflicts); got != "" {
		t.Errorf("conflicts %s, want none", got)
	}
	if got := edgesOf(r.ProvenanceUnchecked); got != "Y -[airflow/train]-> M,Z -[declared]-> M" {
		t.Errorf("unchecked %s", got)
	}
	if m := metricNamed(r, ProvenanceUnchecked); m.N != 2 || m.Total != 5 {
		t.Errorf("metric %+v", m)
	}
	ol := r.ProvenanceUnchecked[0].SupportedBy[0]
	if ol.Inferred != SourceOpenLineage || ol.ByDigest || !strings.Contains(r.ProvenanceUnchecked[0].Line(), "(openlineage, by name only)") {
		t.Errorf("%+v: %s", ol, r.ProvenanceUnchecked[0].Line())
	}
	if len(r.Shown()) != len(r.Metrics)-6 {
		t.Error("text shows the empty provenance_conflicts, or hides provenance_unchecked_name_joins")
	}

	empty := conflictsOf(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: "A"}}}, Options{})
	b, _ := json.Marshal(empty)
	for _, f := range []string{`"provenance_conflicts":[]`, `"provenance_unchecked_name_joins":[]`} {
		if !strings.Contains(string(b), f) {
			t.Errorf("JSON lacks %s: %s", f, b)
		}
	}
	if len(empty.Shown()) != len(empty.Metrics)-7 {
		t.Error("text shows an empty provenance metric")
	}
}

// TestProvenanceTwoAttestationsDespiteNameJoin: the output has a name_join
// from OpenLineage, but two in-toto attestations for the same digest list
// different inputs: both identify the output by digest, so each input is a
// conflict with the other attestation. The OpenLineage-only edge stays
// unchecked.
func TestProvenanceTwoAttestationsDespiteNameJoin(t *testing.T) {
	g := conflictGraph()
	g.Artifacts[4].URI = "s3://b/m"
	g.Artifacts[4].Names = []lineage.Name{{Name: "s3://b/m", Basis: lineage.BasisURI, Source: lineage.SourceOpenLineage, URI: "s3://b/m"}}
	g.Artifacts[1].SetDigest("sha256:" + strings.Repeat("2", 64))
	ev := signedEvidence("sha256:"+strings.Repeat("b", 64), lineage.SignatureValid, "ci2")
	ev[1].FromDigest = g.Artifacts[1].Digest()
	g.Edges = append(g.Edges, lineage.Edge{From: "Y", To: "M", Relation: "built_from", Evidence: ev})
	r := conflictsOf(t, g, Options{})
	if got := edgesOf(r.ProvenanceConflicts); got != "X -[built_from]-> M,Y -[built_from]-> M" {
		t.Errorf("conflicts %s", got)
	}
	for _, c := range r.ProvenanceConflicts {
		if len(c.NotMentionedBy) != 1 || c.SupportedBy[0].Inferred != SourceInToto || !c.SupportedBy[0].ByDigest {
			t.Errorf("%s: %+v", c.Edge, c)
		}
	}
	if got := edgesOf(r.ProvenanceUnchecked); !strings.Contains(got, "Y -[airflow/train]-> M") {
		t.Errorf("unchecked %s", got)
	}
}

// TestProvenanceDeclaredIsConflict: a declaration of an input of an output
// that has a digest and no name_joins, which the signed record does not
// mention, is a conflict, marked as an unsigned statement.
func TestProvenanceDeclaredIsConflict(t *testing.T) {
	r := conflictsOf(t, conflictGraph(), Options{})
	var decl *ProvenanceConflict
	for i, c := range r.ProvenanceConflicts {
		if c.Edge == "Z -[declared]-> M" {
			decl = &r.ProvenanceConflicts[i]
		}
	}
	if decl == nil {
		t.Fatalf("declared edge not a conflict: %s", edgesOf(r.ProvenanceConflicts))
	}
	if s := decl.SupportedBy[0]; s.Type != lineage.Declared || s.Inferred != SourceDeclared || !s.ByDigest {
		t.Errorf("%+v", s)
	}
	if !strings.Contains(decl.Line(), "declared (unsigned statement)") {
		t.Errorf("line: %s", decl.Line())
	}
	// Without a digest on the output, the same declaration is unchecked.
	g := conflictGraph()
	g.Artifacts[4].SetDigest("")
	g.Edges[0].Evidence = g.Edges[0].Evidence[:1] // integrity evidence needs the digest
	if r := conflictsOf(t, g, Options{}); strings.Contains(edgesOf(r.ProvenanceConflicts), "declared") || !strings.Contains(edgesOf(r.ProvenanceUnchecked), "Z -[declared]-> M") {
		t.Errorf("no digest: conflicts %s, unchecked %s", edgesOf(r.ProvenanceConflicts), edgesOf(r.ProvenanceUnchecked))
	}
}

func TestInferredSource(t *testing.T) {
	out := lineage.Artifact{ID: "M", Digests: lineage.DigestSet("sha256:" + strings.Repeat("9", 64))}
	joined := out
	joined.URI = "s3://b/m"
	joined.Names = []lineage.Name{{Name: "d", Basis: lineage.BasisURI, Source: lineage.SourceOpenLineage, URI: "s3://b/m"}}
	// A join carried over from format v0, which only wrote openlineage.
	fromV0 := joined
	fromV0.Names = []lineage.Name{{Name: "d", Basis: lineage.BasisURI, Source: lineage.SourceGraphV0, URI: "s3://b/m"}}
	// A table an in-toto build names: not an OpenLineage join.
	tableName := joined
	tableName.Names = []lineage.Name{{Name: "d", Basis: lineage.BasisURI, Source: lineage.SourceInToto, URI: "s3://b/m"}}
	for _, c := range []struct {
		ev     lineage.Evidence
		out    lineage.Artifact
		kind   string
		digest bool
	}{
		{lineage.Evidence{Type: lineage.Execution, SourceDigest: "sha256:x", Verification: lineage.Unsigned}, joined, SourceInToto, true},
		{lineage.Evidence{Type: lineage.Integrity, SourceDigest: "sha256:x"}, out, SourceInToto, true},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run"}, out, SourceOpenLineage, true},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run"}, joined, SourceOpenLineage, false},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run"}, fromV0, SourceOpenLineage, false},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.Unsigned, Ref: "run"}, tableName, SourceOpenLineage, true},
		{lineage.Evidence{Type: lineage.Declared}, out, SourceDeclared, true},
		{lineage.Evidence{Type: lineage.Declared}, joined, SourceDeclared, false},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.SignatureValid, Ref: "old.intoto.jsonl", Signer: "k"}, out, SourceUnknown, false},
		{lineage.Evidence{Type: lineage.Execution, Verification: lineage.Unsigned, Source: "f.json"}, out, SourceUnknown, false},
	} {
		if k, d := InferredSource(c.ev, c.out); k != c.kind || d != c.digest {
			t.Errorf("%+v on %d joins: %s %v, want %s %v", c.ev, len(c.out.NameJoins()), k, d, c.kind, c.digest)
		}
	}
}
