package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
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
	// gpu is a trusted key whose scope covers builder
	// https://gpu.example.com only: what it signs here is out_of_scope.
	gpu  ed25519.PrivateKey
	root string
	n    int
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gpuPub, gpu, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &e2e{t: t, dir: t.TempDir(), priv: priv, gpu: gpu}
	c.graph = filepath.Join(c.dir, "graph.json")
	pemOf := func(pub ed25519.PublicKey) string {
		der, _ := x509.MarshalPKIXPublicKey(pub)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	b, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": []map[string]any{
		{"keyid": "ci", "algorithm": "ed25519", "public_key_pem": pemOf(pub), "status": "trusted"},
		{"keyid": "gpu", "algorithm": "ed25519", "public_key_pem": pemOf(gpuPub), "status": "trusted",
			"scope": map[string]any{"builders": []string{"https://gpu.example.com"}}}}})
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
	return c.attestationBy("ci", path, subject, deps, tamper)
}

// attestationBy is attestation signed by key "ci" or "gpu" (whose scope
// does not cover the statement).
func (c *e2e) attestationBy(key, path, subject string, deps []string, tamper bool) string {
	c.t.Helper()
	priv := c.priv
	if key == "gpu" {
		priv = c.gpu
	}
	st := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[%s],"predicateType":"https://slsa.dev/provenance/v1",
	 "predicate":{"buildDefinition":{"buildType":"https://example.com/b/v1","externalParameters":{},"resolvedDependencies":[%s]},
	  "runDetails":{"builder":{"id":"https://ci.example.com"},"metadata":{"finishedOn":"2026-12-01T00:00:00Z"}}}}`, subject, strings.Join(deps, ","))
	sig := ed25519.Sign(priv, trust.PAE("application/vnd.in-toto+json", []byte(st)))
	if tamper {
		st = strings.Replace(st, "https://example.com/b/v1", "https://example.com/b/v2", 1)
	}
	env, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString([]byte(st)),
		"signatures": []map[string]string{{"keyid": key, "sig": base64.StdEncoding.EncodeToString(sig)}}})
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

// e2eNotRanked is a gap the audit does not rank.
type e2eNotRanked struct {
	Gap    string            `json:"gap"`
	At     map[string]string `json:"at"`
	Reason string            `json:"reason"`
}

// report returns the ranked and the not ranked gaps of the policy, by audit.
func (c *e2e) report(event, policy string) ([]e2eGap, []e2eNotRanked) {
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
				Ranked    []e2eGap       `json:"ranked"`
				NotRanked []e2eNotRanked `json:"not_ranked"`
			} `json:"gaps"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		c.t.Fatal(err)
	}
	for _, p := range r.Policies {
		if p.Policy.ID == policy && p.Gaps != nil {
			return p.Gaps.Ranked, p.Gaps.NotRanked
		}
	}
	return nil, nil
}

// e2eSuggestion is the audit's suggestion: indices into the ranked gaps.
type e2eSuggestion struct {
	Gaps    []int  `json:"gaps"`
	Settles int    `json:"settles"`
	Method  string `json:"method"`
}

// suggestion returns the suggestion of the policy, by audit; nil if none.
func (c *e2e) suggestion(event, policy string) *e2eSuggestion {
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
				Suggestion *e2eSuggestion `json:"suggestion"`
			} `json:"gaps"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		c.t.Fatal(err)
	}
	for _, p := range r.Policies {
		if p.Policy.ID == policy && p.Gaps != nil {
			return p.Gaps.Suggestion
		}
	}
	return nil
}

// noLeverage returns the gaps the audit only counts, because it predicts
// that they settle nothing on their own.
func (c *e2e) noLeverage(target, policy string) []e2eGap {
	c.t.Helper()
	b, err := os.ReadFile(c.graph)
	if err != nil {
		c.t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		c.t.Fatal(err)
	}
	ix, _ := lineage.Build(g)
	opt := impact.Options{ListNoLeverage: true}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: target}, opt)
	if err != nil {
		c.t.Fatal(err)
	}
	var out []e2eGap
	for i, r := range impact.RankGaps(ix, rep, opt, 0) {
		if r == nil || rep.Results[i].Policy.ID != policy {
			continue
		}
		b, err := json.Marshal(r.NoLeverageGaps)
		if err != nil {
			c.t.Fatal(err)
		}
		if err := json.Unmarshal(b, &out); err != nil {
			c.t.Fatal(err)
		}
	}
	return out
}

// gaps returns the ranked gaps of the policy, by audit.
func (c *e2e) gaps(event, policy string) []e2eGap {
	c.t.Helper()
	g, _ := c.report(event, policy)
	return g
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
type e2eCase struct {
	name    string
	kind    string
	build   func(c *e2e) (event, policy string)
	pick    func(g e2eGap) bool
	confirm func(c *e2e, g e2eGap)
	refute  func(c *e2e, g e2eGap)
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
		name: "by_name: attestation names its input by uri; the attestation again with the digest, and the upstream event with it",
		kind: "by_name",
		build: func(c *e2e) (string, string) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
			return e2eEvent, "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) {
			for _, f := range e2eByNameFill {
				f(c)
			}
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
		name: "influence_close: a measurement within the margin; measured again, same method and ref",
		kind: "influence_close",
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
			c.influence(filepath.Join(c.dir, "m1.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.05), "m1")
			return e2eEvent, "influence"
		},
		confirm: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m2.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.9, e2eF64(0.01), "m1")
		},
		refute: func(c *e2e, g e2eGap) {
			c.influence(filepath.Join(c.dir, "m2.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "m1")
		},
	},
}

// e2eByNameFill: the two records the by_name gap above asks for.
var e2eByNameFill = []func(c *e2e){
	func(c *e2e) {
		c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
	},
	func(c *e2e) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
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
			if pred.IfConfirmed != nil && (*pred.IfConfirmed != len(confirmed) || !slices.Equal(e2eSorted(pred.Findings), confirmed)) {
				t.Errorf("confirm: predicted %d %v, import settled %d %v", *pred.IfConfirmed, e2eSorted(pred.Findings), len(confirmed), confirmed)
			}
			if k.refute != nil && pred.IfRefuted != nil && (*pred.IfRefuted != len(refuted) || !slices.Equal(e2eSorted(pred.FindingsIfRefuted), refuted)) {
				t.Errorf("refute: predicted %d %v, import settled %d %v", *pred.IfRefuted, e2eSorted(pred.FindingsIfRefuted), len(refuted), refuted)
			}
		})
	}
}

// settles builds k's graph, imports fill, and returns what impact settles.
func (k e2eCase) settles(t *testing.T, fill func(c *e2e)) []string {
	t.Helper()
	c := newE2E(t)
	event, policy := k.build(c)
	before := c.statuses(event, policy)
	fill(c)
	return settledAfter(before, c.statuses(event, policy))
}

// The by_name action asks for two records; either alone settles nothing.
func TestGapsByNameEitherRecordAlone(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	k := *e2eNamed("by_name:")
	c := newE2E(t)
	event, policy := k.build(c)
	g := c.gaps(event, policy)
	if len(g) != 1 || g[0].Gap != "by_name" || g[0].At["written_by"] != e2eRun(1) ||
		!strings.Contains(g[0].Action, "originTrace_digest") || !strings.Contains(g[0].Action, "Both records are needed") {
		t.Fatalf("gaps %+v", g)
	}
	for i, fill := range e2eByNameFill {
		if got := k.settles(t, fill); len(got) != 0 {
			t.Errorf("record %d alone settled %v", i, got)
		}
	}
}

// influence_close: a report with another ref is added next to the old
// measurement, which still keeps the edge from clearing; the action asks
// for the same method and ref.
func TestGapsInfluenceCloseOtherRef(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	k := *e2eNamed("influence_close:")
	c := newE2E(t)
	event, policy := k.build(c)
	g := c.gaps(event, policy)
	if len(g) == 0 || !strings.Contains(g[0].Action, "same method and ref") || !strings.Contains(g[0].Action, "ref m1") ||
		strings.Contains(g[0].Action, "sign it") {
		t.Fatalf("gaps %+v", g)
	}
	got := k.settles(t, func(c *e2e) {
		c.influence(filepath.Join(c.dir, "m2.json"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "m2")
	})
	if len(got) != 0 {
		t.Errorf("a measurement with another ref settled %v", got)
	}
}

// signedInfluence writes a signed influence report with one result.
func (c *e2e) signedInfluence(path, from, to, relation string, score float64, stderr *float64, ref string) string {
	c.t.Helper()
	r := map[string]any{"from": from, "to": to, "relation": relation, "score": score, "ref": ref}
	if stderr != nil {
		r["stderr"] = *stderr
	}
	rep, _ := json.Marshal(map[string]any{"version": "origin-trace/influence-report/v0", "method": "ablation-retrain",
		"measured_at": "2026-11-20T09:00:00Z", "results": []any{r}})
	_, hexTo, _ := strings.Cut(to, ":")
	st, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"digest": map[string]string{"sha256": hexTo}}},
		"predicateType": "https://github.com/Vdtry-06/origin-trace/influence-report/v0", "predicate": json.RawMessage(rep)})
	sig := ed25519.Sign(c.priv, trust.PAE("application/vnd.in-toto+json", st))
	env, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString(st),
		"signatures": []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	write(c.t, path, env)
	return path
}

// influence_close on a signed measurement: an unsigned report with the
// same method and ref does not replace it, so it settles nothing, and the
// action says to sign; a signed one does, and settles what was predicted.
func TestGapsInfluenceCloseSigned(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	k := e2eCase{kind: "influence_close",
		build: func(c *e2e) (string, string) {
			e2ePipeline(c)
			c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
			runOK(c.t, 0, "import", "influence", c.signedInfluence(filepath.Join(c.dir, "m1.intoto.jsonl"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.05), "m1"),
				"-into", c.graph, "-trust", c.root)
			return e2eEvent, "influence"
		},
		refute: func(c *e2e, g e2eGap) {
			runOK(c.t, 0, "import", "influence", c.signedInfluence(filepath.Join(c.dir, "m2.intoto.jsonl"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "m1"),
				"-into", c.graph, "-trust", c.root)
		},
		confirm: func(c *e2e, g e2eGap) {},
	}
	pred, _, refuted := runE2E(t, k)
	if !strings.Contains(pred.Action, "sign it with a key in the trust root") {
		t.Errorf("action %q does not ask for a signed report", pred.Action)
	}
	if pred.IfRefuted == nil || *pred.IfRefuted != len(refuted) || len(refuted) != 2 || !slices.Equal(e2eSorted(pred.FindingsIfRefuted), refuted) {
		t.Errorf("signed: predicted %v %v, import settled %v", pred.IfRefuted, pred.FindingsIfRefuted, refuted)
	}
	unsigned := func(tamper bool) func(c *e2e) {
		return func(c *e2e) {
			path := filepath.Join(c.dir, "m2.json")
			if tamper {
				path = c.signedInfluence(filepath.Join(c.dir, "m2.intoto.jsonl"), "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "m1")
				b, _ := os.ReadFile(path)
				var env map[string]any
				json.Unmarshal(b, &env)
				env["signatures"] = []map[string]string{{"keyid": "ci", "sig": base64.StdEncoding.EncodeToString(make([]byte, 64))}}
				b, _ = json.Marshal(env)
				write(c.t, path, b)
				runOK(c.t, 0, "import", "influence", path, "-into", c.graph, "-trust", c.root)
				return
			}
			c.influence(path, "sha256:"+e2eS, "sha256:"+e2eX, relExport, 0.45, e2eF64(0.001), "m1")
		}
	}
	for _, tamper := range []bool{false, true} {
		if got := k.settles(t, unsigned(tamper)); len(got) != 0 {
			t.Errorf("a report (invalid signature: %t) replaced the signed measurement and settled %v", tamper, got)
		}
	}
}

// Gaps that are not ranked, and why: invalid_by_name, which no import
// refutes (not even both records, as for by_name), and by_name gaps whose
// fill cannot be named.
func TestGapsNotRanked(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	type nr struct {
		name   string
		build  func(c *e2e) (string, string)
		kind   string
		reason string
	}
	invalid := func(c *e2e) (string, string) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
		c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, true))
		c.policy(lineage.Policy{ID: "influence", Source: "sha256:" + e2eS, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
		c.influence(filepath.Join(c.dir, "m1.json"), "sha256:"+e2eS, "s3://lake/x", relExport, 0.9, nil, "")
		c.influence(filepath.Join(c.dir, "m2.json"), "s3://lake/x", "sha256:"+e2eY, "built_from", 0.1, nil, "")
		return e2eEvent, "influence"
	}
	cases := []nr{
		{"invalid_by_name", invalid, "invalid_by_name", "no import refutes it today"},
		{"by_name, no run wrote the input", func(c *e2e) (string, string) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
			return "dataset_right_revoked:s3://lake/x", "builtin:default-use"
		}, "by_name", "no run in the graph wrote the input, by name or with a digest"},
		{"by_name, a run wrote a version of the input, by digest", func(c *e2e) (string, string) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
			return e2eEvent, "builtin:default-use"
		}, "by_name", "no run in the graph wrote the input by name, only versions of it"},
		{"by_name, two runs wrote the input", func(c *e2e) (string, string) {
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}),
				e2eOLEvent("COMPLETE", e2eRun(2), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
			return e2eEvent, "builtin:default-use"
		}, "by_name", "several runs wrote the input"},
	}
	for _, k := range cases {
		t.Run(k.name, func(t *testing.T) {
			c := newE2E(t)
			event, policy := k.build(c)
			ranked, not := c.report(event, policy)
			for _, g := range ranked {
				if g.Gap == k.kind {
					t.Errorf("%s ranked: %+v", k.kind, g)
				}
			}
			if !slices.ContainsFunc(not, func(n e2eNotRanked) bool { return n.Gap == k.kind && strings.HasPrefix(n.Reason, k.reason) }) {
				t.Errorf("not ranked %+v, want %s: %s", not, k.kind, k.reason)
			}
			var out, errb bytes.Buffer
			run([]string{"audit", "-g", c.graph, "-e", event}, &out, &errb)
			if !strings.Contains(out.String(), "Not ranked:") || !strings.Contains(out.String(), k.reason) {
				t.Errorf("Markdown report does not list it:\n%s", out.String())
			}
		})
	}
	// The fill the RFC first proposed, and the two records as for by_name:
	// neither clears Y.
	k := e2eCase{build: invalid}
	for i, fill := range []func(c *e2e){
		func(c *e2e) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
		},
		func(c *e2e) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
			c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
		},
		func(c *e2e) {
			c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
		},
	} {
		if got := k.settles(t, fill); len(got) != 0 {
			t.Errorf("invalid_by_name fill %d settled %v", i, got)
		}
	}
}

// The same, on generated pipelines: OpenLineage runs between datasets,
// most known by digest, some only as a place (no digest facet); some runs
// failed; some also attested and signed, naming some inputs by uri only;
// under a policy that requires verified evidence, one that accepts
// integrity only, or an influence trigger with some measurements already
// imported, some of them too close to the threshold to clear. Each ranked
// gap is filled by import as its action says, on a fresh copy, and impact
// must settle exactly what the gap predicted, confirmed and refuted.

type genRun struct {
	ins            []int
	out            int
	failed, signed bool
	scoped         bool         // signed: by key gpu, outside its scope
	uriOnly        map[int]bool // signed: inputs the attestation names by uri
	versioned      map[int]bool // signed: places it names by digest, with their uri
	alt            map[int]bool // versioned: by the place's other version, genAltDigest
	score          float64      // influence measured on the run's edges; 0: none
	close          bool         // the measurement is 0.45 ± 0.05: too close
	// twoOut: a second event of the run names its output with another
	// digest (genAltDigest); twoIn: one names that input so, when > 0
	// (dataset 0 is never one). The run then names two versions of one
	// dataset (#126).
	twoOut bool
	twoIn  int
}

type genPipeline struct {
	src    int // the event is on the version of this place; 0: on dataset 0
	n      int
	place  []bool // dataset recorded as a place, without a digest
	runs   []genRun
	policy int // index in genPolicies
	// read: while a suggestion is filled, the version of each place that
	// its version_unknown fill says the runs reading it by name read; a
	// record the other fills sign then names that version by digest.
	read map[int]string
}

func genDigest(i int) string { return strings.Repeat(fmt.Sprintf("%02x", i+1), 32) }

// genAltDigest is the digest of a second version of place i, which some
// run read instead of the first (genPipeline.versions).
func genAltDigest(i int) string { return strings.Repeat(fmt.Sprintf("%02x", 0x80+i+1), 32) }

func genURI(i int) string { return fmt.Sprintf("s3://lake/d%d", i) }

// id is dataset i's artifact ID.
func (p genPipeline) id(i int) string {
	if p.place[i] {
		return genURI(i)
	}
	return "sha256:" + genDigest(i)
}

// ds is dataset i in an event; faceted gives it its digest facet even if
// it is a place.
func (p genPipeline) ds(i int, faceted bool) e2eDataset {
	d := e2eDataset{"s3://lake", fmt.Sprintf("d%d", i), genDigest(i)}
	if p.place[i] && !faceted {
		d.sha = ""
	}
	return d
}

func genJob(j int) string { return fmt.Sprintf("job%d", j) }

func genPipe(r *mrand.Rand) genPipeline {
	p := genPipeline{n: 3 + r.IntN(4), policy: r.IntN(len(genPolicies))}
	p.place = make([]bool, p.n)
	for i := 1; i < p.n; i++ {
		p.place[i] = r.IntN(4) == 0
	}
	for j := 1; j < p.n; j++ {
		ins := []int{r.IntN(j)}
		if j > 1 && r.IntN(3) == 0 {
			if k := r.IntN(j); k != ins[0] {
				ins = append(ins, k)
			}
		}
		readsPlace := slices.ContainsFunc(ins, func(i int) bool { return p.place[i] })
		run := genRun{ins: ins, out: j, failed: r.IntN(3) == 0, uriOnly: map[int]bool{}, versioned: map[int]bool{},
			signed: !p.place[j] && (r.IntN(3) == 0 || readsPlace && r.IntN(3) != 0)}
		for _, i := range ins {
			switch {
			case p.place[i] && r.IntN(3) == 0:
				run.versioned[i] = true // the place gets a version
			case p.place[i] || r.IntN(3) == 0:
				run.uriOnly[i] = true
			}
		}
		if p.policy == 2 && r.IntN(2) == 0 {
			switch r.IntN(3) {
			case 0:
				run.score = 0.1
			case 1:
				run.score = 0.9
			default:
				run.score, run.close = 0.45, true
			}
		}
		p.runs = append(p.runs, run)
	}
	// Sometimes the event is on a version of a place, which the runs that
	// read the place by name do not name.
	var vs []int
	for _, run := range p.runs {
		for i := range run.versioned {
			if run.signed {
				vs = append(vs, i)
			}
		}
	}
	if slices.Sort(vs); len(vs) > 0 && r.IntN(2) == 0 {
		p.src = vs[r.IntN(len(vs))]
	}
	return p
}

// source is the artifact the event is on.
func (p genPipeline) source() string {
	if p.src == 0 {
		return p.id(0)
	}
	return "sha256:" + genDigest(p.src)
}

// event is run j's event; faceted: its output with the digest facet; read:
// inputs it now names with the facet too.
func (p genPipeline) event(j int, faceted bool, read ...int) string {
	out := ""
	if faceted {
		out = genDigest(p.runs[j-1].out)
	}
	in := map[int]string{}
	for _, i := range read {
		in[i] = genDigest(i)
	}
	return p.eventAs(j, out, in)
}

// eventAs is run j's event with these digest facets: out on its output,
// in on those inputs; "" leaves a place without one.
func (p genPipeline) eventAs(j int, out string, in map[int]string) string {
	run := p.runs[j-1]
	typ := "COMPLETE"
	if run.failed {
		typ = "FAIL"
	}
	var ins []e2eDataset
	for _, i := range run.ins {
		d := p.ds(i, false)
		switch {
		case in[i] != "":
			d.sha = in[i]
		case run.alt[i]: // its event names the version its attestation names
			d.sha = genAltDigest(i)
		}
		ins = append(ins, d)
	}
	o := p.ds(run.out, false)
	if out != "" {
		o.sha = out
	}
	return e2eOLEvent(typ, e2eRun(j), genJob(j), ins, []e2eDataset{o})
}

func genAttestation(j int) string { return fmt.Sprintf("run%d.intoto.jsonl", j) }

// attest writes and imports the signed attestation of run j; byDigest:
// inputs it now lists with that digest, and their uri.
func (p genPipeline) attest(c *e2e, j int, byDigest map[int]string) {
	key := "ci"
	if p.runs[j-1].scoped {
		key = "gpu"
	}
	p.attestAs(c, j, byDigest, key, genAttestation(j))
}

// attestAs is attest, signed by key, written to file name.
func (p genPipeline) attestAs(c *e2e, j int, byDigest map[int]string, key, name string) {
	run := p.runs[j-1]
	var deps []string
	for _, i := range run.ins {
		switch {
		case byDigest[i] != "":
			deps = append(deps, e2eDep(genURI(i), byDigest[i]))
		case run.alt[i]:
			deps = append(deps, e2eDep(genURI(i), genAltDigest(i)))
		case run.versioned[i]:
			deps = append(deps, e2eDep(genURI(i), genDigest(i)))
		case run.uriOnly[i]:
			deps = append(deps, fmt.Sprintf(`{"uri":%q}`, genURI(i)))
		default:
			deps = append(deps, e2eDep("", genDigest(i)))
		}
	}
	c.intoto(c.attestationBy(key, filepath.Join(c.dir, name), e2eSubject(fmt.Sprintf("d%d", j), genDigest(j)), deps, false))
}

// versions gives, now and then, a place two versions: a signed run that
// reads it names it by digest (one of those that read it, or a new run),
// and a new signed run names it by the digest of another version, in its
// attestation and its event alike. Its writer completed, so which version
// it wrote has an answer. Which one it wrote, or a run that read the place
// by name read, then has two answers, of which one is true: the gaps of the
// two versions are alternatives. Drawn from r, a stream of its own.
func (p *genPipeline) versions(r *mrand.Rand) {
	reader := func(i int, alt bool) {
		run := genRun{ins: []int{i}, out: p.n, signed: true, uriOnly: map[int]bool{}, versioned: map[int]bool{i: true}}
		if alt {
			run.alt = map[int]bool{i: true}
		}
		p.n++
		p.place = append(p.place, false)
		p.runs = append(p.runs, run)
	}
	for i, n := 1, p.n; i < n; i++ {
		if !p.place[i] || r.IntN(2) == 0 {
			continue
		}
		first := slices.IndexFunc(p.runs, func(run genRun) bool { return run.signed && slices.Contains(run.ins, i) })
		if first < 0 {
			reader(i, false)
		} else {
			delete(p.runs[first].uriOnly, i)
			p.runs[first].versioned[i] = true
		}
		reader(i, true)
		p.runs[i-1].failed = false
	}
}

// twoVersions gives, now and then, one run a second event that names its
// output, or one of its inputs, by another digest: the run names two
// versions of that dataset, and its records of each are needs_review at
// most. Only datasets that are not places: a place's version is a
// version_unknown question. Drawn from r, a stream of its own.
func (p *genPipeline) twoVersions(r *mrand.Rand) {
	if r.IntN(2) == 0 {
		return
	}
	j := r.IntN(len(p.runs))
	run := &p.runs[j]
	if run.alt != nil || len(run.versioned) > 0 {
		return
	}
	if r.IntN(2) == 0 {
		if !p.place[run.out] {
			run.twoOut = true
		}
		return
	}
	if i := run.ins[r.IntN(len(run.ins))]; i > 0 && !p.place[i] {
		run.twoIn = i
	}
}

// alts counts the places with two versions.
func (p genPipeline) alts() (n int) {
	for i := range p.n {
		if slices.ContainsFunc(p.runs, func(run genRun) bool { return run.alt[i] }) {
			n++
		}
	}
	return n
}

// scope has a third of the signed runs signed by key gpu, outside its
// scope (out_of_scope), drawn from r: a stream of its own, so that the
// pipelines themselves are what genPipe draws.
func (p genPipeline) scope(r *mrand.Rand) {
	for j := range p.runs {
		if p.runs[j].signed && r.IntN(3) == 0 {
			p.runs[j].scoped = true
		}
	}
}

var genPolicies = []lineage.Policy{
	{ID: "verified", Trigger: lineage.TriggerUse, RequireVerified: true},
	{ID: "integrity", Trigger: lineage.TriggerUse, AcceptEvidence: []lineage.EvidenceType{lineage.Integrity}},
	{ID: "influence", Trigger: lineage.TriggerInfluence, Threshold: 0.5},
	{ID: "use", Trigger: lineage.TriggerUse},
}

func genMeasurement(j, i int) string { return fmt.Sprintf("m%d-%d.json", j, i) }

func (p genPipeline) build(c *e2e) (event, policy string) {
	var lines []string
	for j, run := range p.runs {
		lines = append(lines, p.event(j+1, false))
		switch {
		case run.twoOut:
			lines = append(lines, p.eventAs(j+1, genAltDigest(run.out), nil))
		case run.twoIn > 0:
			lines = append(lines, p.eventAs(j+1, "", map[int]string{run.twoIn: genAltDigest(run.twoIn)}))
		}
	}
	c.events(lines...)
	for j, run := range p.runs {
		if run.signed {
			p.attest(c, j+1, nil)
		}
	}
	pol := genPolicies[p.policy]
	pol.Source = p.source()
	c.policy(pol)
	for j, run := range p.runs {
		if run.score == 0 {
			continue
		}
		var se *float64
		if run.close {
			se = e2eF64(0.05)
		}
		for _, i := range run.ins {
			c.influence(filepath.Join(c.dir, genMeasurement(j+1, i)), p.id(i), p.id(run.out), e2eJobNS+"/"+genJob(j+1), run.score, se, "")
		}
	}
	return "dataset_right_revoked:" + p.source(), pol.ID
}

var edgeRe = regexp.MustCompile(`^(\S+) -\[(.*)\]-> (\S+)$`)

// index is the dataset an artifact ID (digests shortened as reports
// write them) names.
func (p genPipeline) index(t *testing.T, id string) int {
	t.Helper()
	for i := 0; i < p.n; i++ {
		for _, d := range []string{genDigest(i), genAltDigest(i)} {
			if id == genURI(i) || id == "sha256:"+d[:12] || id == "sha256:"+d {
				return i
			}
		}
	}
	t.Fatalf("artifact %q", id)
	return -1
}

// versionDigest is the digest of the version id, of either version of a place.
func versionDigest(t *testing.T, id string) string {
	t.Helper()
	d, ok := strings.CutPrefix(id, "sha256:")
	if !ok || len(d) < 12 {
		t.Fatalf("version %q", id)
	}
	return strings.Repeat(d[:2], 32)
}

func edgeIDs(t *testing.T, s string) (from, rel, to string) {
	t.Helper()
	m := edgeRe.FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("edge %q", s)
	}
	return m[1], m[2], m[3]
}

func (p genPipeline) edge(t *testing.T, s string) (from, to int, rel string) {
	t.Helper()
	f, rel, d := edgeIDs(t, s)
	return p.index(t, f), p.index(t, d), rel
}

var attRe = regexp.MustCompile(`run(\d+)\.intoto\.jsonl$`)

// runOf is the run a gap's run names: an OpenLineage run ID, or the file
// of an attestation.
func (p genPipeline) runOf(t *testing.T, id string) int {
	t.Helper()
	if m := attRe.FindStringSubmatch(id); m != nil {
		var j int
		fmt.Sscan(m[1], &j)
		return j
	}
	for j := range p.runs {
		if e2eRun(j+1) == id {
			return j + 1
		}
	}
	t.Fatalf("run %q", id)
	return -1
}

// fill imports the record g's action asks for; refute: the record that
// says the opposite (the influence kinds).
func (p genPipeline) fill(t *testing.T, c *e2e, g e2eGap, refute bool) {
	t.Helper()
	switch g.Gap {
	case "unverified":
		j := p.runOf(t, g.At["run"])
		if attRe.MatchString(g.At["run"]) {
			// "sign the attestations in <file>": the same statement,
			// signed by a key whose scope covers it.
			byDigest := map[int]string{}
			for i, d := range p.read {
				if p.runs[j-1].uriOnly[i] {
					byDigest[i] = d
				}
			}
			p.attestAs(c, j, byDigest, "ci", "fill.intoto.jsonl")
			break
		}
		// Its inputs and outputs as its records name them: both versions,
		// for a run that named two of a dataset.
		subject, deps := e2eSubject(fmt.Sprintf("d%d", j), genDigest(j)), p.depsByDigest(j)
		if run := p.runs[j-1]; run.twoOut {
			subject += "," + e2eSubject(fmt.Sprintf("d%d", j), genAltDigest(j))
		} else if run.twoIn > 0 {
			deps = append(deps, e2eDep("", genAltDigest(run.twoIn)))
		}
		c.intoto(c.attestation(filepath.Join(c.dir, "fill.intoto.jsonl"), subject, deps, false))
	case "incomplete_run":
		j := p.runOf(t, g.At["run"])
		run := p.runs[j-1]
		var ins []e2eDataset
		for _, i := range run.ins {
			ins = append(ins, p.ds(i, false))
		}
		lines := []string{e2eOLEvent("COMPLETE", e2eRun(900+j), genJob(j), ins, []e2eDataset{p.ds(j, false)})}
		// A run that named two versions of a dataset: the completed run
		// names both too, as the gap model's copies of the run's records
		// do; which of them a completed run would write is not known.
		if run.twoOut {
			o := p.ds(j, false)
			o.sha = genAltDigest(j)
			lines = append(lines, e2eOLEvent("COMPLETE", e2eRun(900+j), genJob(j), ins, []e2eDataset{o}))
		}
		if run.twoIn > 0 {
			alt := slices.Clone(ins)
			for k, i := range run.ins {
				if i == run.twoIn {
					alt[k].sha = genAltDigest(i)
				}
			}
			lines = append(lines, e2eOLEvent("COMPLETE", e2eRun(900+j), genJob(j), alt, []e2eDataset{p.ds(j, false)}))
		}
		c.events(lines...)
	case "not_accepted":
		// An attestation of the edge: the input by digest when it has one,
		// else by uri, which is all a record can say of a place.
		// The digests of the edge's own ends: either version of a
		// dataset a run names two of.
		fromID, _, toID := edgeIDs(t, g.At["edge"])
		from, to, _ := p.edge(t, g.At["edge"])
		dep := fmt.Sprintf(`{"uri":%q}`, genURI(from))
		if !strings.Contains(fromID, "://") {
			dep = e2eDep("", versionDigest(t, fromID))
		}
		subject := genDigest(to) // into a place: the version the action names
		if !strings.Contains(toID, "://") {
			subject = versionDigest(t, toID)
		}
		c.intoto(c.attestation(filepath.Join(c.dir, "fill.intoto.jsonl"), e2eSubject(fmt.Sprintf("d%d", to), subject), []string{dep}, false))
	case "influence_missing":
		// The IDs of the edge itself: a place and its version are two
		// artifacts, each with its own edges.
		fromID, rel, toID := edgeIDs(t, g.At["edge"])
		score := 0.9
		if refute {
			score = 0.1
		}
		c.influence(filepath.Join(c.dir, "fill.json"), fromID, toID, rel, score, nil, "")
	case "influence_close":
		// The same method and ref: the measurement's own file.
		fromID, rel, toID := edgeIDs(t, g.At["edge"])
		from := p.index(t, fromID)
		j := p.runOf(t, e2eRun(p.index(t, toID)))
		score, se := 0.9, 0.01
		if refute {
			score, se = 0.45, 0.001
		}
		c.influence(filepath.Join(c.dir, genMeasurement(j, from)), fromID, toID, rel, score, e2eF64(se), "")
	case "by_name":
		// Both records: the attestation with the input's digest, and the
		// event of the run that wrote it, with the digest facet.
		j, i := p.runOf(t, g.At["run"]), p.index(t, g.At["input"])
		if w := p.runOf(t, g.At["written_by"]); w != i {
			t.Fatalf("by_name: written by run %d, the input is d%d", w, i)
		}
		p.attest(c, j, map[int]string{i: genDigest(i)})
		c.events(p.event(i, true))
	case "version_unknown":
		// Written: the writer's event again, with the digest facet. Read:
		// the event of every run that read the table again, with the
		// facet on that input, and every attestation that names the table
		// by uri again, listing the version's digest.
		i := p.index(t, g.At["artifact"])
		if p.index(t, g.At["version"]) != i {
			t.Fatalf("version %s of %s", g.At["version"], g.At["artifact"])
		}
		d := versionDigest(t, g.At["version"])
		if strings.Contains(g.Action, " wrote:") {
			c.events(p.eventAs(i, d, nil))
		}
		if strings.Contains(g.Action, " read:") {
			for j, run := range p.runs {
				// The runs whose event names the place by name: one that
				// names another version of it (alt) has its answer.
				if slices.Contains(run.ins, i) && !run.alt[i] {
					c.events(p.eventAs(j+1, "", map[int]string{i: d}))
				}
				if run.signed && run.uriOnly[i] {
					p.attest(c, j+1, map[int]string{i: d})
				}
			}
		}
	case "two_versions":
		// A signed attestation of the run that lists the version, with the
		// other end of each of the run's edges at it, by digest only: its
		// inputs with a digest when it wrote the version, its output when
		// it read it. Nothing else, so that it adds no other edge.
		j := p.runOf(t, g.At["run"])
		run := p.runs[j-1]
		if p.index(t, g.At["version"]) != p.index(t, g.At["artifact"]) {
			t.Fatalf("version %s of %s", g.At["version"], g.At["artifact"])
		}
		d := versionDigest(t, g.At["version"])
		subject, deps := e2eSubject(fmt.Sprintf("d%d", run.out), genDigest(run.out)), []string{e2eDep("", d)}
		if strings.Contains(g.Action, "as its output") {
			subject, deps = e2eSubject(fmt.Sprintf("d%d", run.out), d), nil
			for _, i := range run.ins {
				if !p.place[i] {
					deps = append(deps, e2eDep("", genDigest(i)))
				}
				if run.twoIn == i {
					deps = append(deps, e2eDep("", genAltDigest(i)))
				}
			}
		}
		c.intoto(c.attestation(filepath.Join(c.dir, "fill.intoto.jsonl"), subject, deps, false))
	default:
		t.Fatalf("no fill for %s", g.Gap)
	}
}

// depsByDigest: run j's inputs, by digest when they have one.
func (p genPipeline) depsByDigest(j int) []string {
	var deps []string
	for _, i := range p.runs[j-1].ins {
		if d := p.read[i]; d != "" && !p.runs[j-1].alt[i] {
			deps = append(deps, e2eDep(genURI(i), d))
		} else if p.place[i] {
			deps = append(deps, fmt.Sprintf(`{"uri":%q}`, genURI(i)))
		} else {
			deps = append(deps, e2eDep("", genDigest(i)))
		}
	}
	return deps
}

var (
	genCases = flag.Int("gap-pipelines", 120, "TestPropertyGapsByImport: number of generated pipelines")
	genFirst = flag.Uint64("gap-first", 1, "TestPropertyGapsByImport: seed of the first pipeline")
)

func TestPropertyGapsByImport(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	cases := *genCases
	if testing.Short() {
		cases = 20
	}
	seen, zero := map[string]int{}, map[string]int{} // ranked; predicted to settle nothing
	notRanked := map[string]int{}
	reached := 0 // unverified, not_accepted gaps whose record names a version of a place
	scoped := 0  // unverified gaps of a record signed outside its signer's scope
	combos := 0  // suggestions of more than one gap
	alts := 0    // places with two versions
	altGaps := 0 // suggestions that could have taken two versions of one place
	var seeds []uint64
	for seed := *genFirst; seed < *genFirst+uint64(cases); seed++ {
		seeds = append(seeds, seed)
	}
	// Pinned, when the range leaves them out: the first pipelines whose
	// suggestion, greedy (279) and all_gaps (473), took two versions of one
	// place before versions became alternatives.
	for _, seed := range []uint64{279, 473} {
		if !slices.Contains(seeds, seed) {
			seeds = append(seeds, seed)
		}
	}
	for _, seed := range seeds {
		r := mrand.New(mrand.NewPCG(seed, 0x6761707369))
		p := genPipe(r)
		p.scope(mrand.New(mrand.NewPCG(seed, 0x73636f7065)))
		p.versions(mrand.New(mrand.NewPCG(seed, 0x76657273)))
		p.twoVersions(mrand.New(mrand.NewPCG(seed, 0x74776f76)))
		alts += p.alts()
		c := newE2E(t)
		event, policy := p.build(c)
		ranked, not := c.report(event, policy)
		for _, n := range not {
			notRanked[n.Gap+": "+n.Reason[:min(len(n.Reason), 40)]]++
		}
		for i, g := range append(slices.Clip(ranked), c.noLeverage(p.source(), policy)...) {
			if i < len(ranked) {
				seen[g.Gap]++
			} else {
				zero[g.Gap]++
			}
			if strings.Contains(g.Action, "its version in the graph") {
				reached++
			}
			if strings.Contains(g.Action, "trusts for it") {
				scoped++
			}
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
		versionsOf := map[string]int{}
		for _, g := range ranked {
			if g.Gap == "version_unknown" {
				if versionsOf[g.At["artifact"]]++; versionsOf[g.At["artifact"]] == 2 {
					altGaps++
				}
			}
		}
		// The suggestion: every gap of it filled as its action says, in
		// one graph, settles what the suggestion reports, and takes at most
		// one version of a place.
		if sug := c.suggestion(event, policy); sug != nil && len(sug.Gaps) > 1 {
			combos++
			c := newE2E(t)
			p.build(c)
			before := c.statuses(event, policy)
			p.read = map[int]string{}
			for _, i := range sug.Gaps {
				if g := ranked[i]; g.Gap == "version_unknown" && strings.Contains(g.Action, " read:") {
					p.read[p.index(t, g.At["artifact"])] = versionDigest(t, g.At["version"])
				}
			}
			var kinds []string
			tables := map[string]bool{} // versions of one table are alternatives
			for _, i := range sug.Gaps {
				g := ranked[i]
				if g.Gap == "version_unknown" {
					if tables[g.At["artifact"]] {
						t.Fatalf("seed %d: suggestion %s fills two versions of %s, which one run cannot both have written or read\npipeline %+v", seed, sug.Method, g.At["artifact"], p)
					}
					tables[g.At["artifact"]] = true
				}
				p.fill(t, c, g, false)
				kinds = append(kinds, g.Gap)
			}
			p.read = nil
			got := settledAfter(before, c.statuses(event, policy))
			if len(got) != sug.Settles {
				t.Fatalf("seed %d: suggestion %s of %v settles %d, import of all of them settled %d %v\npipeline %+v",
					seed, sug.Method, kinds, sug.Settles, len(got), got, p)
			}
		}
	}
	t.Logf("gaps filled by import: ranked %v; settling nothing %v; reaching a version: %d; out of scope: %d; not ranked: %v; suggestions of several gaps: %d; places with two versions: %d, both ranked: %d", seen, zero, reached, scoped, notRanked, combos, alts, altGaps)
	if cases >= 100 && *genFirst == 1 {
		for _, k := range []string{"unverified", "incomplete_run", "not_accepted", "by_name", "version_unknown", "influence_missing", "influence_close", "two_versions"} {
			if seen[k] == 0 {
				t.Errorf("no ranked %s gap in %d pipelines", k, cases)
			}
		}
		if reached == 0 {
			t.Errorf("no gap whose record names a version of a place in %d pipelines", cases)
		}
		if altGaps == 0 {
			t.Errorf("no place with two versions ranked in %d pipelines", cases)
		}
		if scoped == 0 {
			t.Errorf("no unverified gap of an out_of_scope record in %d pipelines", cases)
		}
	}
}

var (
	e2eTable   = e2eDataset{"postgres://db.example.com:5432", "shop.public.orders", ""}
	e2eVersion = e2eDataset{"postgres://db.example.com:5432", "shop.public.orders", strings.Repeat("7", 64)}
)

// TestVersionFillClosesCycleByImport: extract reads a version of a table and
// merge writes the table from its output. That merge wrote the same version
// closes a cycle, and import refuses the whole event, so no action may ask
// for it: only for the version train read. Seen in v0.25.0.
func TestVersionFillClosesCycleByImport(t *testing.T) {
	merge := func(out e2eDataset) string {
		return e2eOLEvent("COMPLETE", e2eRun(2), "merge", []e2eDataset{e2eDX, e2eDS}, []e2eDataset{out})
	}
	train := func(in e2eDataset) string {
		return e2eOLEvent("COMPLETE", e2eRun(3), "train", []e2eDataset{in}, []e2eDataset{e2eDY})
	}
	extract := e2eOLEvent("COMPLETE", e2eRun(1), "extract", []e2eDataset{e2eVersion}, []e2eDataset{e2eDX})
	c := newE2E(t)
	c.events(extract, merge(e2eTable), train(e2eTable))
	ranked, _ := c.report(e2eEvent, "builtin:default-use")
	gaps := append(ranked, c.noLeverage(strings.TrimPrefix(e2eEvent, "dataset_right_revoked:"), "builtin:default-use")...)
	i := slices.IndexFunc(gaps, func(g e2eGap) bool { return g.Gap == "version_unknown" })
	if i < 0 {
		t.Fatalf("no version_unknown gap: %+v", gaps)
	}
	if strings.Contains(gaps[i].Action, e2eRun(2)) || !strings.Contains(gaps[i].Action, e2eRun(3)) || *gaps[i].IfConfirmed != 0 {
		t.Errorf("gap %+v", gaps[i])
	}
	before := c.statuses(e2eEvent, "builtin:default-use")
	c.events(train(e2eVersion))
	if got := settledAfter(before, c.statuses(e2eEvent, "builtin:default-use")); len(got) != 0 {
		t.Errorf("import settled %v", got)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"import", "openlineage", c.file("merge.jsonl", merge(e2eVersion)+"\n"), "-into", c.graph}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "cycle") {
		t.Errorf("merge with the version: exit %d, %s", code, errb.String())
	}

	// Without train, no run is left to record: the gap is not ranked.
	c = newE2E(t)
	c.events(extract, merge(e2eTable))
	c.intoto(c.attestation(filepath.Join(c.dir, "y.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("", e2eX)}, false))
	c.policy(lineage.Policy{ID: "verified", Source: "sha256:" + e2eS, Trigger: lineage.TriggerUse, RequireVerified: true})
	ranked, not := c.report(e2eEvent, "verified")
	for _, g := range ranked {
		if g.Gap == "version_unknown" {
			t.Errorf("ranked %+v", g)
		}
	}
	if !slices.ContainsFunc(not, func(n e2eNotRanked) bool {
		return n.Gap == "version_unknown" && strings.Contains(n.Reason, "would close a cycle")
	}) {
		t.Errorf("not ranked %+v", not)
	}
}

// TestVersionFillCopiesNoMeasurement: the measurement is of the table's edge.
// Importing the run again with the version adds an edge without one.
func TestVersionFillCopiesNoMeasurement(t *testing.T) {
	train := func(in e2eDataset) string {
		return e2eOLEvent("COMPLETE", e2eRun(3), "train", []e2eDataset{in}, []e2eDataset{e2eDY})
	}
	c := newE2E(t)
	c.events(e2eOLEvent("COMPLETE", e2eRun(1), "load", []e2eDataset{e2eDS}, []e2eDataset{e2eVersion}), train(e2eTable))
	c.influence(filepath.Join(c.dir, "m.json"), e2eTable.ns+"/"+e2eTable.name, "sha256:"+e2eY, e2eJobNS+"/train", 0.9, nil, "")
	source := "sha256:" + e2eVersion.sha
	c.policy(lineage.Policy{ID: "influence", Source: source, Trigger: lineage.TriggerInfluence, Threshold: 0.5})
	event := "dataset_right_revoked:" + source
	ranked, _ := c.report(event, "influence")
	for _, g := range ranked {
		if g.Gap == "version_unknown" {
			t.Errorf("ranked %+v", g)
		}
	}
	before := c.statuses(event, "influence")
	c.events(train(e2eVersion))
	if got := settledAfter(before, c.statuses(event, "influence")); len(before) == 0 || len(got) != 0 {
		t.Errorf("before %v, import settled %v", before, got)
	}
}

// TestVersionFillLowersByImport: importing a record can take a finding from
// affected back to needs_review. A declared edge is affected under a policy
// that accepts declared evidence; the event of a failed run on the same edge
// says that the output may hold none of the input, and declared evidence
// does not lift that.
func TestVersionFillLowersByImport(t *testing.T) {
	c := newE2E(t)
	c.events(e2eOLEvent("COMPLETE", e2eRun(1), "load", []e2eDataset{e2eDS}, []e2eDataset{e2eVersion}),
		e2eOLEvent("FAIL", e2eRun(3), "train", []e2eDataset{e2eTable}, []e2eDataset{e2eDY}))
	b, err := os.ReadFile(c.graph)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	source := "sha256:" + e2eVersion.sha
	g.Edges = append(g.Edges, lineage.Edge{From: source[:19], To: "sha256:" + e2eY[:12], Relation: e2eJobNS + "/train",
		Evidence: []lineage.Evidence{{Type: lineage.Declared, Verification: lineage.Unsigned}}})
	g.Policies = append(g.Policies, lineage.Policy{ID: "declared", Source: source, Trigger: lineage.TriggerUse,
		AcceptEvidence: []lineage.EvidenceType{lineage.Declared}})
	out, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	write(t, c.graph, out)
	event := "dataset_right_revoked:" + source
	before := c.statuses(event, "declared")
	c.events(e2eOLEvent("FAIL", e2eRun(3), "train", []e2eDataset{e2eVersion}, []e2eDataset{e2eDY}))
	after := c.statuses(event, "declared")
	if y := "sha256:" + e2eY[:12]; before[y] != "affected" || after[y] != "needs_review" {
		t.Errorf("before %v, after %v", before, after)
	}
}

// An unsigned run writes a place, an output without a digest. An
// attestation names its output by digest, so no signed record reaches the
// place. Without a version of the place in the graph, the unverified gap
// is not ranked. With one, which a signed reader of the place names by
// digest, the action names that version: the attestation reaches it, and
// what derives from it is settled, as import shows; the place stays a
// finding.
func TestGapsIntoPlace(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	writer := func(c *e2e) (string, string) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}))
		c.policy(lineage.Policy{ID: "verified", Source: "sha256:" + e2eS, Trigger: lineage.TriggerUse, RequireVerified: true})
		return e2eEvent, "verified"
	}
	t.Run("no version: not ranked", func(t *testing.T) {
		c := newE2E(t)
		event, policy := writer(c)
		ranked, not := c.report(event, policy)
		if len(ranked) != 0 || len(not) != 1 || not[0].Gap != "unverified" || !strings.Contains(not[0].Reason, "originTrace_digest") {
			t.Fatalf("ranked %+v, not ranked %+v", ranked, not)
		}
		// The attestation the action would have asked for settles nothing.
		k := e2eCase{build: writer}
		if got := k.settles(t, func(c *e2e) {
			c.intoto(c.attestation(filepath.Join(c.dir, "export.intoto.jsonl"), e2eSubject("x", e2eX), []string{e2eDep("", e2eS)}, false))
		}); len(got) != 0 {
			t.Errorf("settled %v", got)
		}
	})
	t.Run("one version: what derives from it", func(t *testing.T) {
		k := e2eCase{kind: "unverified",
			build: func(c *e2e) (string, string) {
				event, policy := writer(c)
				c.intoto(c.attestation(filepath.Join(c.dir, "clean.intoto.jsonl"), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
				return event, policy
			},
			confirm: func(c *e2e, g e2eGap) {
				c.intoto(c.attestation(filepath.Join(c.dir, "export.intoto.jsonl"), e2eSubject("x", e2eX), []string{e2eDep("", e2eS)}, false))
			},
		}
		pred, confirmed, _ := runE2E(t, k)
		t.Logf("action: %s\npredicted %v, import settled %v", pred.Action, pred.Findings, confirmed)
		if !strings.Contains(pred.Action, "s3://lake/x as sha256:"+e2eX[:12]) || !strings.Contains(pred.Action, "stays a finding") {
			t.Errorf("action %q does not name the version", pred.Action)
		}
		if pred.IfConfirmed == nil || *pred.IfConfirmed != len(confirmed) || !slices.Equal(confirmed, []string{"sha256:" + e2eY[:12]}) || !slices.Equal(e2eSorted(pred.Findings), confirmed) {
			t.Errorf("predicted %v %v, import settled %v", pred.IfConfirmed, pred.Findings, confirmed)
		}
		if slices.Contains(confirmed, "s3://lake/x") {
			t.Error("the place was settled")
		}
	})
}

// e2eVersionEvent is an event whose output is e2eTable with the dataset
// version facet v, and the digest facet when sha is set.
func e2eVersionEvent(typ, run, job string, ins []e2eDataset, v, sha string) string {
	ev := e2eOLEvent(typ, run, job, ins, []e2eDataset{{e2eTable.ns, e2eTable.name, sha}})
	facet := `"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet","datasetVersion":"` + v + `"}`
	if sha == "" {
		return strings.Replace(ev, `"name":"shop.public.orders"}`, `"name":"shop.public.orders","facets":{`+facet+`}}`, 1)
	}
	// The output is the last dataset: the facet goes into its facets, next
	// to its digest (an input may have a digest facet too).
	at := strings.LastIndex(ev, `"facets":{`) + len(`"facets":{`)
	return ev[:at] + facet + "," + ev[at:]
}

// A version without a digest, read by an attestation that names the table
// by uri: an attestation names inputs by digest only, so no single import
// records that it read this version, and the version_unknown gap is not
// ranked. The two records its reason names settle it together; neither
// does alone.
func TestVersionNoDigestReadByAttestation(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	tableURI := e2eTable.ns + "/" + e2eTable.name
	load := func(sha string) string {
		return e2eVersionEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, "v1", sha)
	}
	train := func(c *e2e, dep string) {
		c.intoto(c.attestation(filepath.Join(c.dir, "train.intoto.jsonl"), e2eSubject("y", e2eY), []string{dep}, false))
	}
	k := e2eCase{build: func(c *e2e) (string, string) {
		c.events(load(""))
		train(c, fmt.Sprintf(`{"uri":%q}`, tableURI))
		return e2eEvent, "builtin:default-use"
	}}
	c := newE2E(t)
	event, policy := k.build(c)
	ranked, not := c.report(event, policy)
	if slices.ContainsFunc(ranked, func(g e2eGap) bool { return g.Gap == "version_unknown" }) ||
		!slices.ContainsFunc(not, func(n e2eNotRanked) bool {
			return n.Gap == "version_unknown" && strings.HasPrefix(n.Reason, "the version has no digest, and the record that read the table is an attestation")
		}) {
		t.Fatalf("ranked %+v\nnot ranked %+v", ranked, not)
	}
	y := []string{"sha256:" + e2eY[:12]}
	for name, fill := range map[string]func(c *e2e){
		"the attestation again, with the digest": func(c *e2e) { train(c, e2eDep(tableURI, e2eX)) },
		"the event again, with the digest":       func(c *e2e) { c.events(load(e2eX)) },
	} {
		if got := k.settles(t, fill); len(got) != 0 {
			t.Errorf("%s alone settled %v", name, got)
		}
	}
	if got := k.settles(t, func(c *e2e) { c.events(load(e2eX)); train(c, e2eDep(tableURI, e2eX)) }); !slices.Equal(got, y) {
		t.Errorf("both records settled %v, want %v", got, y)
	}
}

// The same version read by an OpenLineage run: the gap is ranked, and its
// action asks for the version facet on the input, which import shows
// settles what it predicts.
func TestVersionNoDigestReadByEvent(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	trainEv := func(in string) string {
		ev := e2eOLEvent("COMPLETE", e2eRun(2), "shop.train", []e2eDataset{e2eTable}, []e2eDataset{e2eDY})
		if in == "" {
			return ev
		}
		return strings.Replace(ev, `"name":"shop.public.orders"}`, `"name":"shop.public.orders","facets":{"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet","datasetVersion":"`+in+`"}}}`, 1)
	}
	k := e2eCase{kind: "version_unknown",
		build: func(c *e2e) (string, string) {
			c.events(e2eVersionEvent("COMPLETE", e2eRun(1), "shop.load", []e2eDataset{e2eDS}, "v1", ""), trainEv(""))
			return e2eEvent, "builtin:default-use"
		},
		confirm: func(c *e2e, g e2eGap) { c.events(trainEv("v1")) },
	}
	pred, confirmed, _ := runE2E(t, k)
	if !strings.Contains(pred.Action, "the dataset version facet of "+e2eTable.ns+"/"+e2eTable.name+"@v1") || strings.Contains(pred.Action, "attestation") {
		t.Errorf("action %q", pred.Action)
	}
	if pred.IfConfirmed == nil || *pred.IfConfirmed != len(confirmed) || len(confirmed) == 0 {
		t.Errorf("predicted %v %v, import settled %v", pred.IfConfirmed, pred.Findings, confirmed)
	}
}

// Two gaps of one run that did not complete and wrote a table without its
// version: incomplete_run asks for the event of a completed run, which
// names the table as before, and version_unknown for the run's own event
// again, with the digest, which still did not complete. Each is a separate
// import: together they settle the table only, not what derives from the
// version. The model once gave both changes to one copy of the run's
// record and promised 2.
func TestGapsOfOneRunByImport(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	loadEv := func(typ string, run int, out e2eDataset) string {
		return e2eOLEvent(typ, e2eRun(run), "shop.load", []e2eDataset{e2eDS}, []e2eDataset{out})
	}
	k := e2eCase{build: func(c *e2e) (string, string) {
		c.events(loadEv("FAIL", 1, e2eTable),
			e2eOLEvent("COMPLETE", e2eRun(2), "shop.train", []e2eDataset{e2eVersion}, []e2eDataset{e2eDY}))
		return e2eEvent, "builtin:default-use"
	}}
	c := newE2E(t)
	event, policy := k.build(c)
	ranked, _ := c.report(event, policy)
	if sug := c.suggestion(event, policy); sug != nil {
		var kinds []string
		for _, i := range sug.Gaps {
			kinds = append(kinds, ranked[i].Gap)
		}
		got := k.settles(t, func(c *e2e) {
			for _, i := range sug.Gaps {
				switch ranked[i].Gap {
				case "incomplete_run":
					c.events(loadEv("COMPLETE", 3, e2eTable))
				case "version_unknown":
					c.events(loadEv("FAIL", 1, e2eVersion))
				}
			}
		})
		if len(got) != sug.Settles {
			t.Errorf("suggestion %v settles %d, import settled %v", kinds, sug.Settles, got)
		}
	}
	both := k.settles(t, func(c *e2e) {
		c.events(loadEv("COMPLETE", 3, e2eTable))
		c.events(loadEv("FAIL", 1, e2eVersion))
	})
	if want := []string{e2eTable.ns + "/" + e2eTable.name}; !slices.Equal(both, want) {
		t.Errorf("both records settled %v, want %v", both, want)
	}
	// What each gap promises alone is what its record settles alone.
	for _, g := range ranked {
		var fill func(c *e2e)
		switch g.Gap {
		case "incomplete_run":
			fill = func(c *e2e) { c.events(loadEv("COMPLETE", 3, e2eTable)) }
		case "version_unknown":
			fill = func(c *e2e) { c.events(loadEv("FAIL", 1, e2eVersion)) }
		default:
			continue
		}
		if got := k.settles(t, fill); len(got) != *g.IfConfirmed {
			t.Errorf("%s predicts %d, import settled %v", g.Gap, *g.IfConfirmed, got)
		}
	}
}

// #142: run 1 writes the place s3://lake/x by name, run 2 writes its one
// version X with a digest, and an attestation reads s3://lake/x by uri.
// "Did the attestation read X?" is one question: the version_unknown gap
// of X is raised and the by_name gap, whose group would sit on X, is not.
// Importing what the version_unknown action asks for settles what it
// predicts; the attestation listing X's digest alone does too.
func TestGapsByNameRepeatsVersionUnknown(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "0")
	att := func(c *e2e) string { return filepath.Join(c.dir, "clean.intoto.jsonl") }
	k := e2eCase{build: func(c *e2e) (string, string) {
		c.events(
			e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDXAt}),
			e2eOLEvent("COMPLETE", e2eRun(2), "etl.snap", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}),
		)
		c.intoto(c.attestation(att(c), e2eSubject("y", e2eY), []string{`{"uri":"s3://lake/x"}`}, false))
		return e2eEvent, "builtin:default-use"
	}}
	c := newE2E(t)
	event, policy := k.build(c)
	ranked, notRanked := c.report(event, policy)
	for _, g := range notRanked {
		if g.Gap == "by_name" {
			t.Errorf("by_name gap not ranked: %+v", g)
		}
	}
	var vu *e2eGap
	for i, g := range ranked {
		switch g.Gap {
		case "by_name":
			t.Errorf("by_name gap ranked: %v", g.At)
		case "version_unknown":
			vu = &ranked[i]
		}
	}
	if vu == nil || vu.IfConfirmed == nil || *vu.IfConfirmed != 1 || vu.At["version"] != "sha256:"+e2eX[:12] {
		t.Fatalf("version_unknown gap %+v in %+v", vu, ranked)
	}
	readAgain := func(c *e2e) {
		c.intoto(c.attestation(att(c), e2eSubject("y", e2eY), []string{e2eDep("s3://lake/x", e2eX)}, false))
	}
	// The action: the writer's event again with the digest facet, and the
	// attestation again listing X's digest.
	got := k.settles(t, func(c *e2e) {
		c.events(e2eOLEvent("COMPLETE", e2eRun(1), "etl.export", []e2eDataset{e2eDS}, []e2eDataset{e2eDX}))
		readAgain(c)
	})
	if !slices.Equal(got, e2eSorted(vu.Findings)) {
		t.Errorf("the action settled %v, predicted %v", got, vu.Findings)
	}
	if got := k.settles(t, readAgain); !slices.Equal(got, e2eSorted(vu.Findings)) {
		t.Errorf("the attestation alone settled %v, want %v", got, vu.Findings)
	}
}
