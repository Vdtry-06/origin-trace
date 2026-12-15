package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// RFC 0002 gaps, end to end: for each kind, a small graph built by real
// imports with that gap; the prediction comes from the audit report; the
// fill is the record the gap's action asks for, imported as a user would
// (an OpenLineage event, a signed in-toto attestation, an influence
// report); impact then says which needs_review findings changed. Nothing
// here uses the analysis's own model of a fill (fillEdge,
// applyVersionFill): the property tests in pkg/impact check the counting
// against that model, these check the model against import.

const (
	e2eS = "1111111111111111111111111111111111111111111111111111111111111111"
	e2eX = "2222222222222222222222222222222222222222222222222222222222222222"
	e2eY = "3333333333333333333333333333333333333333333333333333333333333333"
)

// e2eDataset is an OpenLineage dataset; sha, when set, is its
// originTrace_digest facet.
type e2eDataset struct{ ns, name, sha string }

func (d e2eDataset) json() string {
	facets := ""
	if d.sha != "" {
		facets = `,"facets":{"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest.json#/$defs/OriginTraceDigestDatasetFacet","sha256":"` + d.sha + `"}}`
	}
	return fmt.Sprintf(`{"namespace":%q,"name":%q%s}`, d.ns, d.name, facets)
}

var (
	e2eDS   = e2eDataset{"s3://raw", "s", e2eS}
	e2eDX   = e2eDataset{"s3://lake", "x", e2eX}
	e2eDY   = e2eDataset{"s3://lake", "y", e2eY}
	e2eDXAt = e2eDataset{"s3://lake", "x", ""} // the place, no digest
)

const e2eJobNS = "airflow://scheduler.example.com"

// e2eOLEvent is one run event of job (in namespace e2eJobNS).
func e2eOLEvent(typ, run, job string, ins, outs []e2eDataset) string {
	ds := func(xs []e2eDataset) string {
		var parts []string
		for _, x := range xs {
			parts = append(parts, x.json())
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	return fmt.Sprintf(`{"eventType":%q,"eventTime":"2026-11-20T00:00:00Z","producer":"https://example.com","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":%q},"job":{"namespace":%q,"name":%q},"inputs":%s,"outputs":%s}`,
		typ, run, e2eJobNS, job, ds(ins), ds(outs))
}

func e2eRun(n int) string { return fmt.Sprintf("0190a000-0000-7000-8000-%012d", n) }

// e2e is one case's directory, key and graph.
type e2e struct {
	t     *testing.T
	dir   string
	graph string
	priv  ed25519.PrivateKey
	root  string
	n     int
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &e2e{t: t, dir: t.TempDir(), priv: priv}
	c.graph = filepath.Join(c.dir, "graph.json")
	der, _ := x509.MarshalPKIXPublicKey(pub)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"keyid": "ci", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "status": "trusted"}}})
	c.root = filepath.Join(c.dir, "trust.json")
	write(t, c.root, b)
	return c
}

func (c *e2e) file(name, content string) string {
	c.n++
	p := filepath.Join(c.dir, fmt.Sprintf("%02d-%s", c.n, name))
	write(c.t, p, []byte(content))
	return p
}

// events imports OpenLineage run events.
func (c *e2e) events(lines ...string) {
	c.t.Helper()
	runOK(c.t, 0, "import", "openlineage", c.file("events.jsonl", strings.Join(lines, "\n")+"\n"), "-into", c.graph)
}

// attestation writes a signed SLSA statement of a build of subject from
// deps (resolvedDependencies entries, as JSON) at path; tamper alters the
// payload after signing, so the signature does not verify.
func (c *e2e) attestation(path, subject string, deps []string, tamper bool) string {
	c.t.Helper()
	st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[%s],"predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/b/v1","externalParameters":{},"resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`, subject, strings.Join(deps, ","))
	sig := ed25519.Sign(c.priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
	if tamper {
		st = strings.Replace(st, "https://example.com/b/v1", "https://example.com/b/v2", 1)
	}
	env, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString([]byte(st)),
		"signatures": []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	write(c.t, path, env)
	return path
}

// intoto imports an attestation file with the trust root.
func (c *e2e) intoto(path string) {
	c.t.Helper()
	runOK(c.t, 0, "import", "intoto", path, "-into", c.graph, "-trust", c.root, "-subject-kind", "dataset", "-dependency-kind", "dataset")
}

// influence imports an unsigned influence report with one result.
func (c *e2e) influence(path, from, to, relation string, score float64, stderr *float64, ref string) {
	c.t.Helper()
	r := map[string]any{"from": from, "to": to, "relation": relation, "score": score}
	if stderr != nil {
		r["stderr"] = *stderr
	}
	if ref != "" {
		r["ref"] = ref
	}
	b, _ := json.Marshal(map[string]any{"version": "origin-trace/influence-report/v0", "method": "ablation-retrain",
		"measured_at": "2026-11-20T09:00:00Z", "results": []any{r}})
	write(c.t, path, b)
	runOK(c.t, 0, "import", "influence", path, "-into", c.graph)
}

// policy adds p to the graph.
func (c *e2e) policy(p lineage.Policy) {
	c.t.Helper()
	b, err := os.ReadFile(c.graph)
	if err != nil {
		c.t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		c.t.Fatal(err)
	}
	g.Policies = append(g.Policies, p)
	out, err := json.Marshal(g)
	if err != nil {
		c.t.Fatal(err)
	}
	write(c.t, c.graph, out)
}

// e2eGap is a gap as the audit's JSON report gives it.
type e2eGap struct {
	Gap               string            `json:"gap"`
	At                map[string]string `json:"at"`
	Action            string            `json:"action"`
	IfConfirmed       *int              `json:"settles_if_confirmed"`
	IfRefuted         *int              `json:"settles_if_refuted"`
	EitherWay         *int              `json:"settles_either_way"`
	Findings          []string          `json:"findings"`
	FindingsIfRefuted []string          `json:"findings_if_refuted"`
}

// gaps returns the ranked gaps of the policy, by audit.
func (c *e2e) gaps(event, policy string) []e2eGap {
	c.t.Helper()
	var out, errb bytes.Buffer
	if code := run([]string{"audit", "-g", c.graph, "-e", event, "-format", "json"}, &out, &errb); code != 3 && code != 0 {
		c.t.Fatalf("audit exit %d: %s", code, errb.String())
	}
	var r struct {
		Policies []struct {
			Policy struct {
				ID string `json:"id"`
			} `json:"policy"`
			Gaps *struct {
				Ranked []e2eGap `json:"ranked"`
			} `json:"gaps"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		c.t.Fatal(err)
	}
	for _, p := range r.Policies {
		if p.Policy.ID == policy && p.Gaps != nil {
			return p.Gaps.Ranked
		}
	}
	return nil
}

// statuses returns the status of every finding of the policy, by impact.
func (c *e2e) statuses(event, policy string) map[string]string {
	c.t.Helper()
	var out, errb bytes.Buffer
	if code := run([]string{"impact", "-g", c.graph, "-e", event, "-format", "json"}, &out, &errb); code != 0 && code != 3 {
		c.t.Fatalf("impact exit %d: %s", code, errb.String())
	}
	var r struct {
		Results []struct {
			Policy struct {
				ID string `json:"id"`
			} `json:"policy"`
			Findings []struct {
				Artifact string `json:"artifact"`
				Status   string `json:"status"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		c.t.Fatal(err)
	}
	st := map[string]string{}
	for _, res := range r.Results {
		if res.Policy.ID == policy {
			for _, f := range res.Findings {
				st[f.Artifact] = f.Status
			}
		}
	}
	return st
}

// e2eCase builds a graph with a gap of kind, and fills it as its action
// says. build returns the event and the policy ID; pick chooses the gap;
// confirm and refute (nil when the kind cannot refute) import the fill.
//
// differs, when set, says why import gives something else than the
// prediction: a known disagreement, reported and not fixed yet. The test
// then checks that import still settles what it did when it was found
// (gotConfirmed, gotRefuted), so that a fix shows up as a failure here.
type e2eCase struct {
	name    string
	kind    string
	build   func(c *e2e) (event, policy string)
	pick    func(g e2eGap) bool
	confirm func(c *e2e, g e2eGap)
	refute  func(c *e2e, g e2eGap)

	differs                  string
	gotConfirmed, gotRefuted []string
}

// settledAfter: the findings needs_review before that are not after.
func settledAfter(before, after map[string]string) []string {
	var out []string
	for f, s := range before {
		if s == "needs_review" && after[f] != "needs_review" {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

func e2eSorted(xs []string) []string {
	ys := slices.Clone(xs)
	slices.Sort(ys)
	return ys
}

// runE2E builds the case, takes the gap's prediction, fills it, and
// returns what changed, for confirm and refute.
func runE2E(t *testing.T, k e2eCase) (pred e2eGap, confirmed, refuted []string) {
	t.Helper()
	find := func(c *e2e, event, policy string) e2eGap {
		for _, g := range c.gaps(event, policy) {
			if g.Gap == k.kind && (k.pick == nil || k.pick(g)) {
				return g
			}
		}
		t.Fatalf("no %s gap ranked: %+v", k.kind, c.gaps(event, policy))
		return e2eGap{}
	}
	c := newE2E(t)
	event, policy := k.build(c)
	pred = find(c, event, policy)
	before := c.statuses(event, policy)
	k.confirm(c, pred)
	confirmed = settledAfter(before, c.statuses(event, policy))
	if k.refute != nil {
		c := newE2E(t)
		event, policy := k.build(c)
		g := find(c, event, policy)
		before := c.statuses(event, policy)
		k.refute(c, g)
		refuted = settledAfter(before, c.statuses(event, policy))
	}
	return pred, confirmed, refuted
}

func e2eF64(x float64) *float64 { return &x }

// The pipeline of most cases: S → X (run 1, job etl.export) → Y (run 2,
// job etl.clean), recorded by OpenLineage with digests, unsigned.
func e2ePipeline(c *e2e) {
	c.events(
		e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}),
		e2eOLEvent("COMPLETE", e2eRun(2), "etl.clean", []e2eDataset{e2eDX}, []e2eDataset{e2eDY}),
	)
}

const (
	relExport = e2eJobNS + "/etl.export"
	relClean  = e2eJobNS + "/etl.clean"
	e2eEvent  = "dataset_right_revoked:sha256:" + e2eS
)

func e2eDep(uri, sha string) string {
	if uri == "" {
		return fmt.Sprintf(`{"digest":{"sha256":%q}}`, sha)
	}
	return fmt.Sprintf(`{"uri":%q,"digest":{"sha256":%q}}`, uri, sha)
}

func e2eSubject(name, sha string) string {
	return fmt.Sprintf(`{"name":%q,"digest":{"sha256":%q}}`, name, sha)
}

var e2eCases = []e2eCase{
	{
		name: "unverified: unsigned OpenLineage run, signed attestation of it",
		kind: "unverified",
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "verified", Source: "sha256:" + e2eS, Trigger: lineage.TriggerUse, RequireVerified: true})
			return e2eEvent, "verified"
		},
		pick: func(g e2eGap) bool { return g.At["run"] == e2eRun(1) },
		confirm: func(c *e2e, g e2eGap) {
			c.intoto(c.attestation(filepath.Join(c.dir, "export.intoto.jsonl"), e2eSubject("x", e2eX), []string{e2eDep("", e2eS)}, false))
		},
	},
	{
		name: "incomplete_run: failed run, completed run of the same job",
		kind: "incomplete_run",
		build: func(c *e2e) (string, string) {
			c.events(
				e2eOLEvent("FAIL", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}),
				e2eOLEvent("COMPLETE", e2eRun(2), "etl.clean", []e2eDataset{e2eDX}, []e2eDataset{e2eDY}),
			)
			return e2eEvent, "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(3), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
		},
	},
	{
		name: "not_accepted: execution only, policy accepts integrity; attestation",
		kind: "not_accepted",
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "integrity", Source: "sha256:" + e2eS, Trigger: lineage.TriggerUse,
				AcceptEvidence: []lineage.EvidenceType{lineage.Integrity}})
			return e2eEvent, "integrity"
		},
		pick: func(g e2eGap) bool { return strings.HasPrefix(g.At["edge"], "sha256:"+e2eS[:12]+" ") },
		confirm: func(c *e2e, g e2eGap) {
			c.intoto(c.attestation(filepath.Join(c.dir, "export.intoto.jsonl"), e2eSubject("x", e2eX), []string{e2eDep("", e2eS)}, false))
		},
	},
	{
		name: "by_name: attestation names its input by uri; again with the digest",
		kind: "by_name",
		differs: "the attestation that lists X's digest adds a new artifact, that digest, a version of the place s3://lake/x, " +
			"and an edge from it; the edge from the place keeps its record by name. The version is reached only by table " +
			"scope (needs_review), since no record says run 1 wrote it, so Y stays needs_review. The prediction modelled the " +
			"fill as the same edge's record binding X by digest",
		gotConfirmed: nil,
		build: func(c *e2e) (string, string) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
			return e2eEvent, "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
		},
	},
	{
		name: "version_unknown, written: run without the digest facet, the event again with it",
		kind: "version_unknown",
		build: func(c *e2e) (string, string) {
			b, err := os.ReadFile("../../examples/uri-join/graph.json")
			if err != nil {
				c.t.Fatal(err)
			}
			write(c.t, c.graph, b)
			return "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads", "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) {
			runOK(c.t, 0, "import", "openlineage", "../../examples/openlineage/events.jsonl", "-into", c.graph)
		},
	},
	{
		name: "version_unknown, read: attestation reads a table without a version, again with the version",
		kind: "version_unknown",
		build: func(c *e2e) (string, string) {
			c.events(
				e2eOLEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{{"postgres://db.example.com:5432", "shop.public.orders", e2eX}}),
			)
			c.intoto(c.attestation(filepath.Join(c.dir, "train.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"postgres://db.example.com:5432/shop.public.orders"}`}, false))
			return e2eEvent, "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) {
			c.intoto(c.attestation(filepath.Join(c.dir, "train.intoto.jsonl"), e2eSubject("y", e2eY),
				[]string{e2eDep("postgres://db.example.com:5432/shop.public.orders", e2eX)}, false))
		},
	},
	{
		name: "influence_missing: no measurement; a report above, or below, the threshold",
		kind: "influence_missing",
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
			return e2eEvent, "influence"
		},
		pick: func(g e2eGap) bool { return strings.HasPrefix(g.At["edge"], "sha256:"+e2eS[:12]+" ") },
		confirm: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.9, nil, "")
		},
		refute: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.1, nil, "")
		},
	},
	{
		name: "influence_close: a measurement within the margin; measured again, in a new report",
		kind: "influence_close",
		differs: "the new report's measurement (its own ref, the new file) is added next to the old one; decide takes the " +
			"largest score plus margin over all measurements, so the old 0.45 + 0.1 still keeps the edge from clearing. " +
			"Confirming works: the largest score, 0.9, is above the threshold",
		gotConfirmed: []string{"sha256:222222222222"},
		gotRefuted:   nil,
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
			c.influence(filepath.Join(c.dir, "m1.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.05), "")
			return e2eEvent, "influence"
		},
		confirm: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m2.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.9, e2eF64(0.01), "")
		},
		refute: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m2.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "")
		},
	},
	{
		name: "invalid_by_name: invalid record by uri next to a low measurement; a valid one by digest",
		kind: "invalid_by_name",
		differs: "as for by_name: the valid record by digest adds an edge from a new version of the place, reached by scope " +
			"only, and the invalid record stays on the edge from the place. A valid record still by uri, from the same file, " +
			"does replace the invalid one, but it names the input by name too, which also keeps the edge from clearing",
		gotRefuted: nil,
		build: func(c *e2e) (string, string) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, true))
			c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
			c.influence(filepath.Join(c.dir, "m1.json"), "sha256:"+e2eS, "s3://lake/x", relExport, 0.9, nil, "")
			c.influence(filepath.Join(c.dir, "m2.json"), "s3://lake/x", "sha256:"+e2eY, "built_from", 0.1, nil, "")
			return e2eEvent, "influence"
		},
		confirm: func(c *e2e, g e2eGap) {},
		refute: func(c *e2e, g e2eGap) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
		},
	},
	{
		name: "invalid_by_name: a valid record still by uri, from the same file",
		kind: "invalid_by_name",
		differs: "the valid record replaces the invalid one (same file, same edge), but it names the input by uri, " +
			"so the edge is capped at needs_review all the same",
		gotRefuted: nil,
	},
	// How the two kinds above can be filled by import today.
	{
		name: "by_name: the attestation with the digest and the upstream event with the facet",
		kind: "by_name",
	},
	{
		name: "influence_close: measured again into the same report file, which replaces the measurement",
		kind: "influence_close",
	},
}

// e2eNamed returns the case whose name starts with prefix.
func e2eNamed(prefix string) *e2eCase {
	for i := range e2eCases {
		if strings.HasPrefix(e2eCases[i].name, prefix) {
			return &e2eCases[i]
		}
	}
	panic("no case " + prefix)
}

// The cases that reuse another case's graph.
func init() {
	byName := *e2eNamed("by_name: attestation names its input by uri")
	closeK := *e2eNamed("influence_close: a measurement within the margin")
	invalid := *e2eNamed("invalid_by_name: invalid record by uri")
	viaURI := e2eNamed("invalid_by_name: a valid record still by uri")
	viaURI.build, viaURI.confirm = invalid.build, invalid.confirm
	viaURI.refute = func(c *e2e, g e2eGap) {
		c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
	}
	both := e2eNamed("by_name: the attestation with the digest and the upstream event")
	both.build = byName.build
	both.confirm = func(c *e2e, g e2eGap) {
		byName.confirm(c, g)
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
	}
	same := e2eNamed("influence_close: measured again into the same report file")
	same.build, same.confirm = closeK.build, closeK.confirm
	same.refute = func(c *e2e, g e2eGap) {
		c.influence(filepath.Join(c.dir, "m1.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "")
	}
}

func TestGapsEndToEnd(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	for _, k := range e2eCases {
		t.Run(k.name, func(t *testing.T) {
			pred, confirmed, refuted := runE2E(t, k)
			num := func(p *int) string {
				if p == nil {
					return "n/a"
				}
				return fmt.Sprint(*p)
			}
			t.Logf("at %v\n  action: %s\n  predicted: if confirmed %s %v; if refuted %s %v\n  import:    confirmed %d %v; refuted %d %v",
				pred.At, pred.Action, num(pred.IfConfirmed), e2eSorted(pred.Findings), num(pred.IfRefuted), e2eSorted(pred.FindingsIfRefuted),
				len(confirmed), confirmed, len(refuted), refuted)
			agreeC := pred.IfConfirmed == nil || (*pred.IfConfirmed == len(confirmed) && slices.Equal(e2eSorted(pred.Findings), confirmed))
			agreeR := k.refute == nil || pred.IfRefuted == nil || (*pred.IfRefuted == len(refuted) && slices.Equal(e2eSorted(pred.FindingsIfRefuted), refuted))
			if k.differs == "" {
				if !agreeC {
					t.Errorf("confirm: predicted %d %v, import settled %d %v", *pred.IfConfirmed, e2eSorted(pred.Findings), len(confirmed), confirmed)
				}
				if !agreeR {
					t.Errorf("refute: predicted %d %v, import settled %d %v", *pred.IfRefuted, e2eSorted(pred.FindingsIfRefuted), len(refuted), refuted)
				}
				return
			}
			t.Logf("known disagreement: %s", k.differs)
			if agreeC && agreeR {
				t.Errorf("import now gives the prediction: remove the known disagreement")
			}
			if !slices.Equal(confirmed, k.gotConfirmed) || !slices.Equal(refuted, k.gotRefuted) {
				t.Errorf("import settled %v / %v, not %v / %v as when the disagreement was found", confirmed, refuted, k.gotConfirmed, k.gotRefuted)
			}
		})
	}
}

// The same, on generated pipelines: OpenLineage runs between datasets
// known by digest, some failed, some also attested and signed, under a
// policy that requires verified evidence, one that accepts integrity only,
// or an influence trigger with some measurements already imported. Each
// ranked gap of a kind import agrees on (above) is filled by import as its
// action says, on a fresh copy, and impact must settle exactly what the
// gap predicted, confirmed and, for influence_missing, refuted. by_name,
// influence_close and invalid_by_name are left out: their known
// disagreements are above; version_unknown is covered by the examples.

type genRun struct {
	ins            []int
	out            int
	failed, signed bool
	score          float64 // influence measured on the run's edges; 0: none
}

type genPipeline struct {
	n      int
	runs   []genRun
	policy int // 0 require_verified, 1 integrity only, 2 influence
}

func genDigest(i int) string { return strings.Repeat(fmt.Sprintf("%02x", i+1), 32) }

func genDS(i int) e2eDataset { return e2eDataset{"s3://lake", fmt.Sprintf("d%d", i), genDigest(i)} }

func genJob(j int) string { return fmt.Sprintf("job%d", j) }

func genPipe(r *mrand.Rand) genPipeline {
	p := genPipeline{n: 3 + r.IntN(4), policy: r.IntN(3)}
	for j := 1; j < p.n; j++ {
		ins := []int{r.IntN(j)}
		if j > 1 && r.IntN(3) == 0 {
			if k := r.IntN(j); k != ins[0] {
				ins = append(ins, k)
			}
		}
		run := genRun{ins: ins, out: j, failed: r.IntN(3) == 0, signed: r.IntN(4) == 0}
		if p.policy == 2 && r.IntN(3) == 0 {
			run.score = []float64{0.1, 0.9}[r.IntN(2)]
		}
		p.runs = append(p.runs, run)
	}
	return p
}

func (p genPipeline) ds(xs []int) []e2eDataset {
	var out []e2eDataset
	for _, x := range xs {
		out = append(out, genDS(x))
	}
	return out
}

func (p genPipeline) attest(c *e2e, j int, name string) {
	run := p.runs[j-1]
	var deps []string
	for _, i := range run.ins {
		deps = append(deps, e2eDep("", genDigest(i)))
	}
	c.intoto(c.attestation(filepath.Join(c.dir, name), e2eSubject(fmt.Sprintf("d%d", j), genDigest(j)), deps, false))
}

var genPolicies = []lineage.Policy{
	{ID: "verified", Trigger: lineage.TriggerUse, RequireVerified: true},
	{ID: "integrity", Trigger: lineage.TriggerUse, AcceptEvidence: []lineage.EvidenceType{lineage.Integrity}},
	{ID: "influence", Trigger: lineage.TriggerInfluence, Threshold: 0.5},
}

func (p genPipeline) build(c *e2e) (event, policy string) {
	var lines []string
	for j, run := range p.runs {
		typ := "COMPLETE"
		if run.failed {
			typ = "FAIL"
		}
		lines = append(lines, e2eOLEvent(typ, e2eRun(j+1), genJob(j+1), p.ds(run.ins), p.ds([]int{run.out})))
	}
	c.events(lines...)
	for j, run := range p.runs {
		if run.signed {
			p.attest(c, j+1, fmt.Sprintf("run%d.intoto.jsonl", j+1))
		}
	}
	pol := genPolicies[p.policy]
	pol.Source = "sha256:" + genDigest(0)
	c.policy(pol)
	for j, run := range p.runs {
		if run.score == 0 {
			continue
		}
		for _, i := range run.ins {
			c.influence(filepath.Join(c.dir, fmt.Sprintf("m%d-%d.json", j+1, i)), "sha256:"+genDigest(i), "sha256:"+genDigest(run.out),
				e2eJobNS+"/"+genJob(j+1), run.score, nil, "")
		}
	}
	return "dataset_right_revoked:sha256:" + genDigest(0), pol.ID
}

var edgeRe = regexp.MustCompile(`^(\S+) -\[(.*)\]-> (\S+)$`)

// genEdge parses a gap's edge into dataset indices and relation.
func (p genPipeline) edge(t *testing.T, s string) (from, to int, rel string) {
	t.Helper()
	m := edgeRe.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("edge %q", s)
	}
	idx := func(id string) int {
		for i := 0; i < p.n; i++ {
			if id == "sha256:"+genDigest(i)[:12] {
				return i
			}
		}
		t.Fatalf("artifact %q", id)
		return -1
	}
	return idx(m[1]), idx(m[3]), m[2]
}

func (p genPipeline) runOf(t *testing.T, id string) int {
	t.Helper()
	for j := range p.runs {
		if e2eRun(j+1) == id {
			return j + 1
		}
	}
	t.Fatalf("run %q", id)
	return -1
}

// fill imports the record g's action asks for; refute: the record that
// says the opposite (influence_missing only).
func (p genPipeline) fill(t *testing.T, c *e2e, g e2eGap, refute bool) {
	t.Helper()
	switch g.Gap {
	case "unverified":
		p.attest(c, p.runOf(t, g.At["run"]), "fill.intoto.jsonl")
	case "incomplete_run":
		j := p.runOf(t, g.At["run"])
		c.events(e2eOLEvent("COMPLETE", e2eRun(900+j), genJob(j), p.ds(p.runs[j-1].ins), p.ds([]int{j})))
	case "not_accepted":
		from, to, _ := p.edge(t, g.At["edge"])
		c.intoto(c.attestation(filepath.Join(c.dir, "fill.intoto.jsonl"), e2eSubject(fmt.Sprintf("d%d", to), genDigest(to)),
			[]string{e2eDep("", genDigest(from))}, false))
	case "influence_missing":
		from, to, rel := p.edge(t, g.At["edge"])
		score := 0.9
		if refute {
			score = 0.1
		}
		c.influence(filepath.Join(c.dir, "fill.json"), "sha256:"+genDigest(from), "sha256:"+genDigest(to), rel, score, nil, "")
	default:
		t.Fatalf("no fill for %s", g.Gap)
	}
}

func TestPropertyGapsByImport(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	cases := 120
	if testing.Short() {
		cases = 30
	}
	kinds := map[string]bool{"unverified": true, "incomplete_run": true, "not_accepted": true, "influence_missing": true}
	seen := map[string]int{}
	for seed := uint64(1); seed <= uint64(cases); seed++ {
		r := mrand.New(mrand.NewPCG(seed, 0x6761707369))
		p := genPipe(r)
		c := newE2E(t)
		event, policy := p.build(c)
		for _, g := range c.gaps(event, policy) {
			if !kinds[g.Gap] {
				continue
			}
			seen[g.Gap]++
			check := func(refute bool, want []string, n *int) {
				c := newE2E(t)
				p.build(c)
				before := c.statuses(event, policy)
				p.fill(t, c, g, refute)
				got := settledAfter(before, c.statuses(event, policy))
				if *n != len(got) || !slices.Equal(e2eSorted(want), got) {
					t.Fatalf("seed %d, %+v, refute %t: predicted %d %v, import settled %v\npipeline %+v", seed, g, refute, *n, e2eSorted(want), got, p)
				}
			}
			if g.IfConfirmed != nil {
				check(false, g.Findings, g.IfConfirmed)
			}
			if g.IfRefuted != nil {
				check(true, g.FindingsIfRefuted, g.IfRefuted)
			}
		}
	}
	t.Logf("gaps filled by import: %v", seen)
	for k := range kinds {
		if seen[k] == 0 {
			t.Errorf("no %s gap in %d pipelines", k, cases)
		}
	}
}
