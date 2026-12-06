package tracebug

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/ingest/intoto"
	"github.com/Vdtry-06/origin-trace/pkg/ingest/openlineage"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Review of PR #78, round 2, findings F1 and F2: the 1.4 fix recorded the
// OpenLineage name of a dataset joined by digest as an alias of that
// content. A name without a version does not name one content, and the
// alias broke later imports. The fix was withdrawn; these tests run the
// reviewer's scenarios, each without and with a version, and must pass.

var (
	digE = map[string]string{"sha256": hex("e", 64)}
	digF = map[string]string{"sha256": hex("f", 64)}
)

// subjectT: in-toto names T by digest e, built from src.
func subjectT(t *testing.T) *lineage.Graph {
	g, _ := importIntoto(t, nil, lineage.KindArtifact,
		stmt(t, "t.intoto.jsonl", rd("T", "", digE), rd("src", "", map[string]string{"sha256": hex("5", 64)})))
	return g
}

func readsT(id, ns, name, version string) []openlineage.Event {
	return run(id, openlineage.Complete,
		[]openlineage.Dataset{ds(ns, name, version, digE)}, []openlineage.Dataset{ds("s3://o", "x-"+id, "", nil)})
}

func has(r result, id string) bool { _, ok := r.status[id]; return ok }

// F1: a later run writes ns/T with another digest; a build reads that
// digest. The event on Y must reach M2, and no digest may be dropped.
func TestReviewF1DigestNotSwallowed(t *testing.T) {
	for _, version := range []string{"", "5"} {
		t.Run("version="+version, func(t *testing.T) {
			g := subjectT(t)
			g, _ = importOL(t, g, readsT("r1", "ns", "T", version))
			out, issues, _ := openlineage.ToGraphWith(run("r2", openlineage.Complete,
				[]openlineage.Dataset{ds("ns", "Y", "", nil)}, []openlineage.Dataset{ds("ns", "T", version, digF)}), g, openlineage.Options{JoinByURI: true})
			if lineage.HasErrors(issues) {
				// A version names one content: the same version with another
				// digest may be refused, never silently merged.
				if version == "" || !strings.Contains(issuesText(issues), "digest") {
					t.Fatalf("import: %v", issues)
				}
				return
			}
			g = out
			g, _ = importIntoto(t, g, lineage.KindModel, stmt(t, "m2.intoto.jsonl", rd("M2", "", map[string]string{"sha256": hex("2", 64)}), rd("T", "", digF)))
			r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "ns/Y"})
			if !has(r, "sha256:"+hex("2", 12)) {
				t.Errorf("M2 not reached from ns/Y: %s\nartifacts %s\nedges %s", r.findings(), ids(g), edges(g))
			}
		})
	}
}

// F1, a version alias from before 1.4: T@2 has the content of T@1; a
// later run writes T@2 with another digest. Refused, not merged into T@1.
func TestReviewF1VersionAliasDigestChecked(t *testing.T) {
	g, _ := importOL(t, nil,
		run("r1", openlineage.Complete, []openlineage.Dataset{ds("ns", "S", "", nil)}, []openlineage.Dataset{ds("ns", "T", "1", digE)}),
		run("r2", openlineage.Complete, []openlineage.Dataset{ds("ns", "S", "", nil)}, []openlineage.Dataset{ds("ns", "T", "2", digE)}))
	_, issues, _ := openlineage.ToGraphWith(run("r3", openlineage.Complete,
		[]openlineage.Dataset{ds("ns", "Y", "", nil)}, []openlineage.Dataset{ds("ns", "T", "2", digF)}), g, openlineage.Options{JoinByURI: true})
	if !lineage.HasErrors(issues) || !strings.Contains(issuesText(issues), "sha256:"+hex("f", 64)) {
		t.Errorf("ns/T@2 with another digest was not refused: %v", issues)
	}
}

// F2(a): OpenLineage later records versions of the table, in another
// import and in the same one. The import works and the lineage stays.
func TestReviewF2aVersionsAfterDigestJoin(t *testing.T) {
	for _, version := range []string{"", "5"} {
		for _, same := range []bool{false, true} {
			later := run("r2", openlineage.Complete, []openlineage.Dataset{ds("ns", "T", "6", nil)}, []openlineage.Dataset{ds("s3://o", "z", "", nil)})
			g := subjectT(t)
			if same {
				g, _ = importOL(t, g, readsT("r1", "ns", "T", version), later)
			} else {
				g, _ = importOL(t, g, readsT("r1", "ns", "T", version))
				g, _ = importOL(t, g, later)
			}
			if !strings.Contains(edges(g), "ns/T@6->s3://o/z") {
				t.Errorf("version=%q same=%v: edges %s", version, same, edges(g))
			}
			r := analyze(t, g, lineage.Event{Type: lineage.ArtifactRevoked, Target: "sha256:" + hex("e", 12)})
			if !has(r, "s3://o/x-r1") {
				t.Errorf("version=%q same=%v: the run on T not reached: %s", version, same, r.findings())
			}
		}
	}
}

// F2(b): a build later names the same location by uri without a digest.
func TestReviewF2bLocationAfterDigestJoin(t *testing.T) {
	for _, version := range []string{"", "5"} {
		g := subjectT(t)
		g, _ = importOL(t, g, readsT("r1", "s3://b", "T", version))
		g, _ = importIntoto(t, g, lineage.KindModel,
			stmt(t, "m.intoto.jsonl", rd("M", "", map[string]string{"sha256": hex("3", 64)}), rd("T", "s3://b/T", nil)))
		if !strings.Contains(edges(g), "s3://b/T->sha256:"+hex("3", 12)) {
			t.Errorf("version=%q: the dependency is lost: edges %s", version, edges(g))
		}
	}
}

// F2(c): a build later names the warehouse table without a digest, with
// and without the version.
func TestReviewF2cTableAfterDigestJoin(t *testing.T) {
	const ns, name = "postgres://db.example.com:5432", "shop.public.t"
	for _, version := range []string{"", "5"} {
		g := subjectT(t)
		g, _ = importOL(t, g, readsT("r1", ns, name, version))
		dep := rd("t", ns+"/"+name, nil)
		if version != "" {
			dep.Annotations = map[string]json.RawMessage{intoto.DatasetVersionAnnotation: json.RawMessage(`"5"`)}
		}
		g, _ = importIntoto(t, g, lineage.KindModel, stmt(t, "m.intoto.jsonl", rd("M", "", map[string]string{"sha256": hex("3", 64)}), dep))
		if !strings.Contains(edges(g), "->sha256:"+hex("3", 12)) {
			t.Errorf("version=%q: the model lost its input: artifacts %s edges %s", version, ids(g), edges(g))
		}
	}
}

func issuesText(issues []lineage.Issue) string {
	var s []string
	for _, is := range issues {
		s = append(s, is.Message)
	}
	return strings.Join(s, "; ")
}
