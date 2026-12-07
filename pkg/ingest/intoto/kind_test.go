package intoto

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// The model as import openlineage records it from an event whose output has
// the digest facet: kind dataset, assumed (#56).
func olModel(assumed bool) lineage.Artifact {
	return lineage.Artifact{ID: "file:///work/model.bin", Kind: lineage.KindDataset, KindAssumed: assumed, Digests: lineage.DigestSet("sha256:" + strings.Repeat("a", 64))}
}

func importKinds(t *testing.T, g *lineage.Graph, opt Options) (*lineage.Graph, string) {
	t.Helper()
	opt.JoinByURI = true
	out, issues := ToGraphWith(trainStatement(t, `{"name":"data.csv","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`), g, opt)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return out, messages(issues)
}

// TestDeclaredKindReplacesAssumed: -subject-kind model makes the assumed
// dataset a model, with a warning; the artifact keeps its ID.
func TestDeclaredKindReplacesAssumed(t *testing.T) {
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{olModel(true)}}, Options{SubjectKind: "model"})
	a := find(g, "file:///work/model.bin")
	if a == nil || a.Kind != lineage.KindModel || a.KindAssumed {
		t.Fatalf("model %+v", a)
	}
	if !strings.Contains(msgs, `artifact file:///work/model.bin: kind "dataset", assumed on import, changed to declared kind "model"`) {
		t.Errorf("no warning for the change:\n%s", msgs)
	}
}

// TestDefaultKindKeepsAssumed: without -subject-kind, nothing changes.
func TestDefaultKindKeepsAssumed(t *testing.T) {
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{olModel(true)}}, Options{})
	if a := find(g, "file:///work/model.bin"); a.Kind != lineage.KindDataset || !a.KindAssumed {
		t.Fatalf("model %+v", a)
	}
	if strings.Contains(msgs, "kind") {
		t.Errorf("warned about the kind:\n%s", msgs)
	}
}

// TestDeclaringTheAssumedKind: -subject-kind dataset declares the kind as
// it is, without a warning.
func TestDeclaringTheAssumedKind(t *testing.T) {
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{olModel(true)}}, Options{SubjectKind: "dataset"})
	if a := find(g, "file:///work/model.bin"); a.Kind != lineage.KindDataset || a.KindAssumed {
		t.Fatalf("model %+v", a)
	}
	if strings.Contains(msgs, "kind") {
		t.Errorf("warned about the kind:\n%s", msgs)
	}
}

// TestOldGraphDatasetIsDeclared: a graph written before kind_assumed has
// no flag, so its dataset counts as declared: kept, with a warning that
// says how to let the declared kind apply.
func TestOldGraphDatasetIsDeclared(t *testing.T) {
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{olModel(false)}}, Options{SubjectKind: "model"})
	if a := find(g, "file:///work/model.bin"); a.Kind != lineage.KindDataset || a.KindAssumed {
		t.Fatalf("model %+v", a)
	}
	if !strings.Contains(msgs, `is already of declared kind "dataset"; kept, not changed to "model"; a graph written before kind_assumed existed`) {
		t.Errorf("no warning with the hint:\n%s", msgs)
	}
}

// TestDeclaredKindsConflict: two declared kinds that differ: the first is
// kept, with a warning and no error.
func TestDeclaredKindsConflict(t *testing.T) {
	m := olModel(false)
	m.Kind = "code"
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{m}}, Options{SubjectKind: "model"})
	if a := find(g, "file:///work/model.bin"); a.Kind != "code" {
		t.Fatalf("model %+v", a)
	}
	if !strings.Contains(msgs, `is already of declared kind "code"; kept, not changed to "model"`) || strings.Contains(msgs, "kind_assumed") {
		t.Errorf("warning:\n%s", msgs)
	}
}

// TestURIJoinReplacesAssumedKind: a dataset joined by URI takes the
// declared kind the same way.
func TestURIJoinReplacesAssumedKind(t *testing.T) {
	ds := lineage.Artifact{ID: "s3://bucket/data.csv", Kind: lineage.KindDataset, KindAssumed: true, URI: "s3://bucket/data.csv"}
	stmts := trainStatement(t, `{"uri":"s3://bucket/data.csv","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`)
	g, issues := ToGraphWith(stmts, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{ds}}, Options{JoinByURI: true, DependencyKind: "code"})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if a := find(g, "s3://bucket/data.csv"); a.Kind != "code" || a.KindAssumed {
		t.Fatalf("dataset %+v", a)
	}
}

// TestTableKindAssumedUnlessDeclared: a table import intoto creates is a
// dataset; the kind is declared only with -dependency-kind dataset, and
// that also declares a table OpenLineage created.
func TestTableKindAssumedUnlessDeclared(t *testing.T) {
	dep := `{"uri":"` + pgTable + `"}`
	for _, c := range []struct {
		kind    string
		assumed bool
	}{{"", true}, {"dataset", false}, {"model", true}} {
		g, issues := ToGraphWith(trainStatement(t, dep), nil, Options{JoinByURI: true, DependencyKind: c.kind})
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		if a := find(g, pgTable); a.Kind != lineage.KindDataset || a.KindAssumed != c.assumed {
			t.Errorf("-dependency-kind %q: table %+v", c.kind, a)
		}
	}
	ol := &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{{ID: pgTable, Kind: lineage.KindDataset, KindAssumed: true}}}
	g, issues := ToGraphWith(trainStatement(t, dep), ol, Options{JoinByURI: true, DependencyKind: "dataset"})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if a := find(g, pgTable); a.KindAssumed {
		t.Errorf("OpenLineage's table not declared: %+v", a)
	}
}
