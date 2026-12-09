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
// no flag, so its dataset counts as declared. Two declared kinds: model
// goes before dataset, whichever came first, with a warning.
func TestOldGraphDatasetIsDeclared(t *testing.T) {
	g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{olModel(false)}}, Options{SubjectKind: "model"})
	if a := find(g, "file:///work/model.bin"); a.Kind != lineage.KindModel || a.KindAssumed {
		t.Fatalf("model %+v", a)
	}
	if !strings.Contains(msgs, `records declare kinds "model", "dataset" for one artifact; kept "model"`) {
		t.Errorf("no warning:\n%s", msgs)
	}
}

// TestDeclaredKindsConflict: two declared kinds that differ: model, then
// dataset, then byte order, whichever came first; a warning, no error.
func TestDeclaredKindsConflict(t *testing.T) {
	for _, c := range []struct{ old, declared, want string }{
		{"code", "model", "model"},
		{"model", "code", "model"},
		{"code", "weights", "code"},
		{"weights", "code", "code"},
	} {
		m := olModel(false)
		m.Kind = c.old
		g, msgs := importKinds(t, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{m}}, Options{SubjectKind: c.declared})
		if a := find(g, "file:///work/model.bin"); a.Kind != c.want {
			t.Errorf("%s then %s: %+v", c.old, c.declared, a)
		}
		if !strings.Contains(msgs, `kept "`+c.want+`"`) {
			t.Errorf("%s then %s: warning:\n%s", c.old, c.declared, msgs)
		}
	}
}

// TestURIJoinReplacesAssumedKind: a dependency with a digest at the uri of
// a dataset is content in that dataset's series; it has the declared kind,
// and the dataset (a place) keeps its assumed kind.
func TestURIJoinReplacesAssumedKind(t *testing.T) {
	ds := lineage.Artifact{ID: "s3://bucket/data.csv", Kind: lineage.KindDataset, KindAssumed: true, URI: "s3://bucket/data.csv"}
	stmts := trainStatement(t, `{"uri":"s3://bucket/data.csv","digest":{"sha256":"`+strings.Repeat("c", 64)+`"}}`)
	g, issues := ToGraphWith(stmts, &lineage.Graph{Version: lineage.Version, Artifacts: []lineage.Artifact{ds}}, Options{JoinByURI: true, DependencyKind: "code"})
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	if a := find(g, "s3://bucket/data.csv"); a.Kind != lineage.KindDataset || !a.KindAssumed {
		t.Fatalf("dataset %+v", a)
	}
	if a := find(g, "sha256:cccccccccccc"); a == nil || a.Kind != "code" || a.KindAssumed || !a.InSeries("s3://bucket/data.csv") {
		t.Fatalf("content %+v", a)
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
