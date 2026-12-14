package tracebug

import (
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// TestV0VersionInTwoArtifacts (independent review of #84, finding 2): a
// graph v0.21 wrote holds version 5 of ns/T twice, as the in-toto content
// (joined by its digest facet) and as an artifact of its own (a run
// without the facet). v0.21 resolved ns/T@5 to the artifact with that ID.
// Read as format v1, an event on ns/T@5 reaches what derives from both:
// Resolve gives every artifact that is the version, not the first.
func TestV0VersionInTwoArtifacts(t *testing.T) {
	e := "sha256:" + hex("e", 64)
	g, err := lineage.Parse([]byte(`{"version":"origin-trace/v0","artifacts":[
	{"id":"ns/T@5","kind":"dataset","kind_assumed":true,"version":"5","series":"ns/T"},
	{"id":"s3://o/x-r1","kind":"dataset","kind_assumed":true,"uri":"s3://o/x-r1"},
	{"id":"s3://o/y","kind":"dataset","kind_assumed":true,"uri":"s3://o/y"},
	{"id":"sha256:eeeeeeeeeeee","kind":"artifact","digest":"` + e + `","version":"5","series":"ns/T"}],
	"edges":[
	{"from":"ns/T@5","to":"s3://o/y","relation":"jobs/job-r2","evidence":[{"type":"execution","ref":"r2","verification":"unsigned"}]},
	{"from":"sha256:eeeeeeeeeeee","to":"s3://o/x-r1","relation":"jobs/job-r1","evidence":[{"type":"execution","ref":"r1","verification":"unsigned"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := analyze(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "ns/T@5"})
	if !has(r, "s3://o/x-r1") || !has(r, "s3://o/y") {
		t.Errorf("event on ns/T@5: %s; want s3://o/x-r1 and s3://o/y", r.findings())
	}
}
