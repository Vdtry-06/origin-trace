package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A record that names one artifact by two digests, a version and a digest,
// or a name another artifact has, only adds findings or caution: whatever
// it says, and whoever signed it, an event keeps its exit code and every
// artifact that needs review.

// joinSHA is a sha256 digest, and joinSHA5 a sha512 one, of content c.
func joinSHA(c string) string  { return "sha256:" + strings.Repeat(c, 64) }
func joinSHA5(c string) string { return "sha512:" + strings.Repeat(c, 128) }

func joinDigests(ds []string) string {
	var parts []string
	for _, d := range ds {
		alg, hex, _ := strings.Cut(d, ":")
		parts = append(parts, fmt.Sprintf("%q:%q", alg, hex))
	}
	return strings.Join(parts, ",")
}

// joinDesc is a resource descriptor with the digests ds.
func joinDesc(name, uri string, ds ...string) string {
	return fmt.Sprintf(`{"name":%q,"uri":%q,"digest":{%s}}`, name, uri, joinDigests(ds))
}

// joinDS is OpenLineage dataset ns/name, with a version and digests if any.
func joinDS(name, version string, ds ...string) string {
	var facets []string
	if version != "" {
		facets = append(facets, fmt.Sprintf(`"version":{"_producer":"https://example.com","_schemaURL":"https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json","datasetVersion":%q}`, version))
	}
	if len(ds) > 0 {
		facets = append(facets, `"originTrace_digest":{"_producer":"https://example.com","_schemaURL":"https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest.json#/$defs/OriginTraceDigestDatasetFacet",`+joinDigests(ds)+`}`)
	}
	return fmt.Sprintf(`{"namespace":"ns","name":%q,"facets":{%s}}`, name, strings.Join(facets, ","))
}

// joinRun writes run n of its own job, from in to out, and returns the
// import that reads it.
func (c *e2e) joinRun(n int, end, in, out string) []string {
	return []string{"import", "openlineage", c.file("run.jsonl", fmt.Sprintf(
		`{"eventType":%q,"eventTime":"2026-11-20T00:00:00Z","producer":"https://example.com","schemaURL":"https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent","run":{"runId":%q},"job":{"namespace":"jobs","name":"j%d"},"inputs":[%s],"outputs":[%s]}`+"\n",
		end, e2eRun(n), n, in, out))}
}

// joinAtt writes an attestation, signed (or altered after signing), and
// returns the import that reads it, with the trust root.
func (c *e2e) joinAtt(subject, dep string, tamper bool) []string {
	c.n++
	p := c.attestation(filepath.Join(c.dir, fmt.Sprintf("%02d-att.jsonl", c.n)), subject, []string{dep}, tamper)
	return []string{"import", "intoto", p, "-trust", c.root}
}

// joinUnsigned is joinAtt for a statement without an envelope.
func (c *e2e) joinUnsigned(subject, dep string) []string {
	return []string{"import", "intoto", c.file("st.json", fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","subject":[%s],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"https://example.com/b/v1","externalParameters":{},"resolvedDependencies":[%s]},"runDetails":{"builder":{"id":"https://ci.example.com"}}}}`, subject, dep))}
}

type joinScore struct {
	from, to string
	score    float64
}

// joinInfluence writes a report of the measurements ms.
func (c *e2e) joinInfluence(ms ...joinScore) []string {
	var rs []map[string]any
	for _, m := range ms {
		rs = append(rs, map[string]any{"from": m.from, "to": m.to, "score": m.score, "stderr": 0.0001})
	}
	b, _ := json.Marshal(map[string]any{"version": "origin-trace/influence-report/v0", "method": "ablation-retrain",
		"measured_at": "2026-11-20T09:00:00Z", "results": rs})
	return []string{"import", "influence", c.file("inf.json", string(b))}
}

// joinBuild runs the imports into graph name, and returns its path; ok is
// false when one refuses.
func (c *e2e) joinBuild(name string, steps ...[]string) (path string, ok bool) {
	path = filepath.Join(c.dir, name)
	os.Remove(path)
	for _, s := range steps {
		var out, errb bytes.Buffer
		if run(append(slices.Clone(s), "-into", path), &out, &errb) != 0 {
			return path, false
		}
	}
	return path, true
}

func joinPolicies(t *testing.T, path string, ps []lineage.Policy) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	g.Policies = ps
	out, _ := json.Marshal(g)
	write(t, path, out)
}

// joinImpact returns impact's exit code and, by every key of each artifact
// it lists, the highest status over the policies.
func (c *e2e) joinImpact(graph, event string, extra ...string) (int, map[string]lineageStatus) {
	c.t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"impact", "-g", graph, "-e", event, "-format", "json"}, extra...), &out, &errb)
	if code != 0 && code != 3 {
		return code, nil
	}
	return code, joinStatuses(c.t, graph, out.Bytes())
}

// lineageStatus: 0 not listed, 1 cleared, 2 needs_review, 3 affected.
type lineageStatus int

// joinKeys returns, for each digest (in full and as an ID), series@version
// and ID (an earlier one too) in the graph, the ID of its artifact.
func joinKeys(t *testing.T, graph string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(graph)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range g.Artifacts {
		out[a.ID] = a.ID
		for alg, hex := range a.Digests {
			out[alg+":"+hex], out[lineage.DigestID(alg+":"+hex)] = a.ID, a.ID
		}
		for _, m := range a.Series {
			if m.Version != "" {
				out[m.Series+"@"+m.Version] = a.ID
			}
		}
		for _, n := range a.Names {
			if n.Source == lineage.SourceID {
				out[n.Name] = a.ID
			}
		}
	}
	return out
}

var joinLow = lineage.Policy{ID: "consent", Trigger: lineage.TriggerInfluence, Threshold: 0.05, ClearMargin: 0.01}

func joinPolicy(source string) lineage.Policy {
	p := joinLow
	p.Source = source
	return p
}

// joinCase is a graph of some records, and an extra record that gives two
// artifacts, or two uses of a name, one key.
type joinCase struct {
	name  string
	base  func(c *e2e) [][]string
	extra func(c *e2e, kind string) []string
	kinds []string // "tampered", "unsigned", "signed", "openlineage"
	last  func(c *e2e) [][]string
	pol   []lineage.Policy
	event string
	flags func(c *e2e) []string
	want  string // a key of the artifact that must stay needs_review at least
	// orders: the graph may differ with the order of import, and when
	// everything is imported again, though not what
	// impact says (docs/properties.md).
	orders bool
}

var joinAll = []string{"tampered", "unsigned", "signed"}

// joinTwo is a record of one artifact with both digests a and b.
func joinTwo(a, b string) func(c *e2e, kind string) []string {
	return func(c *e2e, kind string) []string {
		sub, dep := joinDesc("both", "", a, b), joinDesc("other", "", joinSHA("7"))
		if kind == "unsigned" {
			return c.joinUnsigned(sub, dep)
		}
		return c.joinAtt(sub, dep, kind == "tampered")
	}
}

// joinVersion is an event that gives version v of ns/t digest d.
func joinVersion(v, d string) func(c *e2e, kind string) []string {
	return func(c *e2e, _ string) []string { return c.joinRun(99, "COMPLETE", joinDS("zz", ""), joinDS("t", v, d)) }
}

// joinSubjects is an extra record about the descriptors ds, all subjects.
func joinSubjects(ds ...string) func(c *e2e, kind string) []string {
	return func(c *e2e, kind string) []string {
		dep := joinDesc("f", "", joinSHA("7"))
		if kind == "unsigned" {
			return c.joinUnsigned(strings.Join(ds, ","), dep)
		}
		return c.joinAtt(strings.Join(ds, ","), dep, kind == "tampered")
	}
}

func joinCases() []joinCase {
	d, m, x, y := joinSHA5("d"), joinSHA("b"), joinSHA("c"), joinSHA("e")
	desc := func(k string) string { return joinDesc("f", "", k) }
	revoked := func(c *e2e) []string {
		b, _ := os.ReadFile(c.root)
		p := c.file("revoked.json", strings.Replace(string(b), `"status":"trusted"`, `"status":"revoked","revoked_at":"2026-01-01T00:00:00Z"`, 1))
		return []string{"-trust", p}
	}
	const uri = "s3://b/train.csv"
	return []joinCase{
		{name: "source and output", event: "dataset_right_revoked:" + d, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string { return [][]string{c.joinAtt(desc(m), desc(d), false)} }},
		{name: "source and output, measured", event: "dataset_right_revoked:" + d, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string { return [][]string{c.joinAtt(desc(m), desc(d), false)} },
			last: func(c *e2e) [][]string { return [][]string{c.joinInfluence(joinScore{d, m, 0.9})} }, pol: []lineage.Policy{joinPolicy(d)}},
		{name: "source and output, run not complete", event: "dataset_right_revoked:" + d, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "FAIL", joinDS("in", "", d), joinDS("out", "", m))}
			}},
		{name: "source and output, one step between", event: "dataset_right_revoked:" + d, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(x), desc(d), false), c.joinRun(1, "FAIL", joinDS("in", "", x), joinDS("out", "", m))}
			}},
		{name: "key of the only step", event: "key_revoked:ci", want: m, kinds: joinAll, extra: joinTwo(d, m), flags: revoked,
			base: func(c *e2e) [][]string { return [][]string{c.joinAtt(desc(m), desc(d), false)} }},
		{name: "two outputs, one measured", event: "dataset_right_revoked:" + x, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(d), desc(x), false), c.joinAtt(desc(m), desc(x), false), c.joinInfluence(joinScore{x, d, 0.001})}
			}, pol: []lineage.Policy{joinPolicy(x)}},
		{name: "two outputs, measured after", event: "dataset_right_revoked:" + x, want: m, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(d), desc(x), false), c.joinAtt(desc(m), desc(x), false)}
			},
			last: func(c *e2e) [][]string { return [][]string{c.joinInfluence(joinScore{x, d, 0.001})} },
			pol:  []lineage.Policy{joinPolicy(x)}},
		{name: "version and output of its table", event: "dataset_right_revoked:ns/t@v1", want: m, kinds: []string{"openlineage"}, extra: joinVersion("v1", m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("raw", ""), joinDS("t", "v1")), c.joinRun(2, "COMPLETE", joinDS("t", ""), joinDS("m", "", m))}
			}},
		{name: "table and output of a version", event: "dataset_right_revoked:ns/t", want: m, kinds: []string{"openlineage"}, extra: joinVersion("v2", m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("raw", ""), joinDS("t", "v2")), c.joinRun(2, "COMPLETE", joinDS("t", "v1"), joinDS("m", "", m))}
			}},
		{name: "uri of the source", event: "dataset_right_revoked:" + uri, want: m, kinds: joinAll,
			extra: func(c *e2e, kind string) []string {
				if kind == "unsigned" {
					return c.joinUnsigned(joinDesc("train.csv", uri, m), desc(y))
				}
				return c.joinAtt(joinDesc("train.csv", uri, m), desc(y), kind == "tampered")
			},
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(joinDesc("model", "", m), joinDesc("train.csv", uri, d), false)}
			}},
		{name: "name of the source", event: "dataset_right_revoked:train.csv", want: m, kinds: joinAll,
			extra: func(c *e2e, kind string) []string {
				if kind == "unsigned" {
					return c.joinUnsigned(joinDesc("train.csv", "", m), desc(y))
				}
				return c.joinAtt(joinDesc("train.csv", "", m), desc(y), kind == "tampered")
			},
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(joinDesc("model", "", m), joinDesc("train.csv", uri, d), false)}
			}},
		{name: "name of the source, which has another too", event: "dataset_right_revoked:data/train.csv", want: m, kinds: joinAll,
			extra: joinSubjects(joinDesc("a", "", d), joinDesc("data/train.csv", "", y)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(joinDesc("model", "", m), joinDesc("", "data/train.csv", d), false)}
			}},
		{name: "earlier ID of the source", event: "dataset_right_revoked:" + lineage.DigestID(d), want: m, kinds: joinAll,
			extra: joinSubjects(joinDesc("a", "", d, joinSHA("a")), joinDesc(lineage.DigestID(d), "", y)),
			base:  func(c *e2e) [][]string { return [][]string{c.joinAtt(desc(m), desc(d), false)} }},
		{name: "policy of the other artifact", event: "dataset_right_revoked:" + d, want: y, kinds: joinAll, extra: joinTwo(d, m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(x), desc(d), false), c.joinAtt(desc(y), desc(x), false), c.joinAtt(desc(joinSHA("9")), desc(m), false), c.joinInfluence(joinScore{x, y, 0.001})}
			}, pol: []lineage.Policy{joinPolicy(lineage.DigestID(m))}},
		{name: "policy of the other artifact, another version", event: "dataset_right_revoked:ns/t", want: x, kinds: []string{"openlineage"}, extra: joinVersion("v2", m),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("x", "", x)), c.joinRun(2, "COMPLETE", joinDS("raw", ""), joinDS("t", "v2")), c.joinAtt(desc(m), desc(y), false)}
			}, pol: []lineage.Policy{joinPolicy(lineage.DigestID(m))}},
		{name: "policy of the uri", event: "dataset_right_revoked:" + m, want: x, kinds: joinAll,
			extra: func(c *e2e, kind string) []string {
				if kind == "unsigned" {
					return c.joinUnsigned(joinDesc("t", uri, m), desc(y))
				}
				return c.joinAtt(joinDesc("t", uri, m), desc(y), kind == "tampered")
			},
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(x), desc(m), false), c.joinAtt(desc(joinSHA("9")), joinDesc("t", uri, d), false), c.joinInfluence(joinScore{m, x, 0.001})}
			}, pol: []lineage.Policy{joinPolicy(uri)}},
		{name: "policy on a version that gets a digest", event: "dataset_right_revoked:ns/t", want: m, kinds: []string{"openlineage"}, extra: joinVersion("v1", joinSHA("a")),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("m", "", m)), c.joinRun(2, "COMPLETE", joinDS("t", "v2"), joinDS("z", "", x)), c.joinInfluence(joinScore{"ns/t@v2", x, 0.001})}
			}, pol: []lineage.Policy{{ID: "licence", Source: "ns/t@v1", Trigger: lineage.TriggerUse}, joinPolicy("ns/t@v2")}},
		{name: "name of the version with a policy", event: "dataset_right_revoked:ns/t", want: "ns/t@v2", kinds: joinAll, extra: joinSubjects(joinDesc("ns/t@v2", "", x)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1", x), joinDS("t", "v2"))}
			}, pol: []lineage.Policy{joinPolicy("ns/t@v2")}},
		{name: "name of the version with a policy, before the other", event: "dataset_right_revoked:ns/t", want: x, kinds: joinAll, extra: joinSubjects(joinDesc("ns/t@v1", "", x)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("t", "v2", x))}
			}, pol: []lineage.Policy{{ID: "licence", Source: "ns/t@v1", Trigger: lineage.TriggerUse}}},
		{name: "table by the text of a typed target", event: "dataset_right_revoked:postgres://H:5432/db.s.t", want: m, kinds: joinAll,
			extra: joinSubjects(joinDesc("postgres://H:5432/db.s.t", "", y)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinIn("postgres://h:5432", "db.s.t", ""), joinDS("m", "", m))}
			}},
		{name: "uri that is the ID a digest gives", event: "dataset_right_revoked:n", want: m, kinds: joinAll, extra: joinTwo(d, joinSHA("9")),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(joinDesc("q", "", y), joinDesc("n", "", d), false), c.joinAtt(desc(m), joinDesc("", lineage.DigestID(d), x), false)}
			}},
		// The uri is dropped when it is the artifact's ID, and kept when a
		// record gave the artifact another ID first: it may then be the ID of
		// a table with other content (the case after this one).
		{name: "uri that is the ID of its own digest", event: "dataset_right_revoked:" + d, want: m, kinds: joinAll, extra: joinTwo(d, joinSHA("9")), orders: true,
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(m), joinDesc("n", lineage.DigestID(d), d), false)}
			}},
		// x is content of the table whose ID is the first 12 digits of d. The
		// extra record gives x a digest with the same 12 digits.
		{name: "digest that starts as the ID of its table", event: "dataset_right_revoked:" + x, want: m, kinds: joinAll,
			extra: joinTwo(x, "sha512:"+strings.Repeat("d", 12)+strings.Repeat("f", 116)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinAtt(desc(m), desc(d), false), c.joinAtt(joinDesc("x", lineage.DigestID(d), x), desc(y), false)}
			}},
		// The event is on t@v1, and x read t without a version. The extra
		// record makes x a source by name: what derives from it stays in scope.
		{name: "name of the version, on what derives from its table", event: "dataset_right_revoked:ns/t@v1", want: m, kinds: joinAll, extra: joinSubjects(joinDesc("ns/t@v1", "", x)),
			base: func(c *e2e) [][]string {
				return [][]string{c.joinRun(1, "COMPLETE", joinDS("q", ""), joinDS("t", "v1")), c.joinRun(2, "COMPLETE", joinDS("t", ""), joinDS("x", "", x)), c.joinAtt(desc(m), desc(x), false), c.joinInfluence(joinScore{x, m, 0.001})}
			}, pol: []lineage.Policy{joinPolicy("ns/t@v1")}},
	}
}

// joinIn is joinDS in namespace ns.
func joinIn(ns, name, version string) string {
	return strings.Replace(joinDS(name, version), `"namespace":"ns"`, fmt.Sprintf(`"namespace":%q`, ns), 1)
}

// TestInfluenceNameOfAnotherObject: S3 keys "k", "/k", "k/" and "%6B" are
// four objects. An event that names one of the last three is imported as a
// name of the first; a report on it is refused with the event as without it,
// never put on the first.
func TestInfluenceNameOfAnotherObject(t *testing.T) {
	m := joinSHA("b")
	for _, v := range []string{"", "v1"} {
		c := newE2E(t)
		at := ""
		if v != "" {
			at = "@" + v
		}
		base := c.joinRun(1, "COMPLETE", joinIn("s3://b", "k", v), joinDS("m", "", m))
		all := [][][]string{{base}}
		for i, key := range []string{"/k", "k/", "%6B"} {
			extra := c.joinRun(2+i, "COMPLETE", joinDS("q", ""), joinIn("s3://b", key, v))
			report := c.joinInfluence(joinScore{"s3://b/" + key + at, m, 0.001})
			all = append(all, [][]string{base, extra}, [][]string{extra, base})
			for _, steps := range [][][]string{{base}, {base, extra}, {extra, base}} {
				if _, ok := c.joinBuild("g.json", append(slices.Clone(steps), report)...); ok {
					t.Errorf("%d records: the report on s3://b/%s%s is accepted", len(steps), key, at)
				}
			}
		}
		for _, steps := range all {
			g, ok := c.joinBuild("g.json", append(slices.Clone(steps), c.joinInfluence(joinScore{"s3://b/k" + at, m, 0.001}))...)
			if !ok {
				t.Fatal("the report on the object itself is refused")
			}
			joinPolicies(t, g, []lineage.Policy{joinPolicy("s3://b/k" + at)})
			if code, st := c.joinImpact(g, "dataset_right_revoked:s3://b/k"+at); code != 0 || st[m] != 1 {
				t.Errorf("exit %d, %v: want the measured edge cleared", code, st)
			}
		}
	}
}

// TestJoinKeepsVersionsOfEarlierID: a table keeps its versions, and a
// version its table, when a record joins the table to another artifact and
// its ID changes.
func TestJoinKeepsVersionsOfEarlierID(t *testing.T) {
	d, s := joinSHA("d"), joinSHA5("c")
	art := func(id, extra string) string { return fmt.Sprintf(`{"id":%q,"kind":"dataset"%s}`, id, extra) }
	edge := func(from string) string {
		return fmt.Sprintf(`{"from":%q,"to":"M","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]}`, from)
	}
	for _, k := range []struct{ from, event string }{
		{"T@v1", "train"}, {"T@v1", "T"}, {"T", "T@v1"}, // from a table to its versions, and back
		{"R", "R"}, // R -> T, and M is derived from T@v1
	} {
		c := newE2E(t)
		edges := edge(k.from)
		if k.from == "R" {
			edges = `{"from":"R","to":"T","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]},` + edge("T@v1")
		}
		write(t, c.graph, []byte(`{"version":"origin-trace/v1","artifacts":[`+strings.Join([]string{
			art("T", `,"name":"train","digests":{`+joinDigests([]string{d})+`}`), art("S", `,"digests":{`+joinDigests([]string{s})+`}`),
			art("T@v1", `,"series":[{"series":"T","version":"v1","basis":"name","source":"hand"}]`), art("M", ""), art("R", ""),
		}, ",")+`],"edges":[`+edges+`]}`))
		for _, when := range []string{"before", "after"} {
			if code, st := c.joinImpact(c.graph, "dataset_right_revoked:"+k.event); code != 3 || st["M"] < 2 {
				t.Errorf("event on %s, edge from %s, %s the join: exit %d, %v", k.event, k.from, when, code, st)
			}
			if when == "before" {
				runOK(t, 0, append(joinTwo(d, s)(c, "tampered"), "-into", c.graph)...)
				if id := joinKeys(t, c.graph)["T"]; id != "S" {
					t.Fatalf("T is now %q, want S", id)
				}
				runOK(t, 0, "validate", c.graph)
			}
		}
	}
}

// TestJoinedTableKeepsScope: the event is on D, which T was built from, and M
// was built from a version of T. A record that joins D and T makes T a
// source; the event still reaches it without a version.
func TestJoinedTableKeepsScope(t *testing.T) {
	d, x, m := joinSHA("d"), joinSHA5("c"), "M"
	c := newE2E(t)
	write(t, c.graph, []byte(`{"version":"origin-trace/v1","artifacts":[{"id":"D","kind":"dataset","digests":{`+joinDigests([]string{d})+`}},
	 {"id":"T","kind":"dataset","digests":{`+joinDigests([]string{x})+`}},{"id":"M","kind":"model"},
	 {"id":"T@v1","kind":"dataset","series":[{"series":"T","version":"v1","basis":"name","source":"hand"}]}],"edges":[
	 {"from":"D","to":"T","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]},
	 {"from":"T@v1","to":"M","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]}]}`))
	for _, when := range []string{"before", "after"} {
		for _, target := range []string{"D", d} {
			if code, st := c.joinImpact(c.graph, "dataset_right_revoked:"+target); code != 3 || st[m] < 2 {
				t.Errorf("event on %s, %s the join: exit %d, %v", target, when, code, st)
			}
		}
		if when == "before" {
			runOK(t, 0, append(joinTwo(d, x)(c, "tampered"), "-into", c.graph)...)
		}
	}
}

// TestTwoSpellingsOfTable: an event on a Postgres table typed in upper case
// is on the table in lower case and on what a record named as typed. One of
// them that derives from the other stays a finding, and a policy on the
// table is not one on the other.
func TestTwoSpellingsOfTable(t *testing.T) {
	const typed, table = "postgres://H:5432/db.s.t", "postgres://h:5432/db.s.t"
	d, m, y := joinSHA("d"), joinSHA("b"), joinSHA("e")
	for _, signed := range []bool{true, false} {
		c := newE2E(t)
		name := c.joinUnsigned(joinDesc(typed, "", d), joinDesc("y", "", y))
		if signed {
			name = c.joinAtt(joinDesc(typed, "", d), joinDesc("y", "", y), false)
		}
		load := c.joinRun(1, "COMPLETE", joinDS("snap", "", d), joinIn("postgres://h:5432", "db.s.t", ""))
		model := c.joinAtt(joinDesc("m", "", m), joinDesc("d", "", d), false)
		for _, steps := range [][][]string{{name, load}, {load, name}} {
			g, ok := c.joinBuild("g.json", steps...)
			if !ok {
				t.Fatal("import refused")
			}
			if code, st := c.joinImpact(g, "dataset_right_revoked:"+typed); code != 3 || st[table] != 2 {
				t.Errorf("signed %v: exit %d, %v, want the table needs_review", signed, code, st)
			}
		}
		// What the text names is also a version of the table, and wrote it.
		wrote := c.joinRun(2, "COMPLETE", joinDS("snap", ""), strings.Replace(joinDS("db.s.t", "v1", d), `"ns"`, `"postgres://h:5432"`, 1))
		g, ok := c.joinBuild("v.json", name, wrote, load)
		if !ok {
			t.Fatal("import refused")
		}
		if code, st := c.joinImpact(g, "dataset_right_revoked:"+typed); code != 3 || st[table] != 2 {
			t.Errorf("signed %v, a version of the table: exit %d, %v, want the table needs_review", signed, code, st)
		}
		g, ok = c.joinBuild("p.json", name, load, model, c.joinInfluence(joinScore{d, m, 0.001}))
		if !ok {
			t.Fatal("import refused")
		}
		joinPolicies(t, g, []lineage.Policy{joinPolicy(table)})
		if code, st := c.joinImpact(g, "dataset_right_revoked:"+typed); code != 3 || st[m] != 3 {
			t.Errorf("signed %v: exit %d, %v: the policy on the table clears what derives from the other", signed, code, st)
		}
	}
}

// TestTablePolicyStartsFromEverySource: the event names two contents, and one
// is a version of a table with a policy. That a record put this one in the
// table does not take the policy from the other, whose own policy is laxer.
func TestTablePolicyStartsFromEverySource(t *testing.T) {
	a, b, m := joinSHA("a"), joinSHA5("b"), joinSHA("c")
	c := newE2E(t)
	g, ok := c.joinBuild("g.json", c.joinUnsigned(joinDesc("m", "", m), joinDesc("shared.csv", "", a)),
		c.joinUnsigned(joinDesc("shared.csv", "", b), joinDesc("y", "", joinSHA("e"))), c.joinRun(1, "COMPLETE", joinDS("zz", ""), joinDS("t", "v1", b)),
		c.joinInfluence(joinScore{a, m, 0.001}))
	if !ok {
		t.Fatal("import refused")
	}
	strict := joinPolicy("ns/t")
	strict.ID, strict.RequireVerified = "table", true
	joinPolicies(t, g, []lineage.Policy{joinPolicy("shared.csv"), strict})
	if code, st := c.joinImpact(g, "dataset_right_revoked:shared.csv"); code != 3 || st[m] < 2 {
		t.Errorf("exit %d, %v: want the output of the other content needs_review under the table's policy", code, st)
	}
}

// TestVersionStaysBesideItsTable: a finding on a source counts for the
// versions of that source. The event is on T by a name, and T was written
// from its version v1, so both need review. A record that also names T as
// that version puts the two in one run of a policy, and both stay.
func TestVersionStaysBesideItsTable(t *testing.T) {
	d := joinSHA("d")
	c := newE2E(t)
	write(t, c.graph, []byte(`{"version":"origin-trace/v1","artifacts":[{"id":"T","kind":"dataset","name":"train","digests":{`+joinDigests([]string{d})+`}},
	 {"id":"T@v1","kind":"dataset","series":[{"series":"T","version":"v1","basis":"name","source":"hand"}]}],"edges":[
	 {"from":"T@v1","to":"T","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]}],
	 "policies":[{"id":"a","source":"T@v1","trigger":"use"},{"id":"b","source":"`+d+`","trigger":"use"}]}`))
	for _, when := range []string{"before", "after"} {
		if code, st := c.joinImpact(c.graph, "dataset_right_revoked:train"); code != 3 || st["T"] < 2 || st["T@v1"] < 2 {
			t.Errorf("%s the record: exit %d, %v", when, code, st)
		}
		if when == "before" {
			runOK(t, 0, append(joinSubjects(joinDesc("T@v1", "", d))(c, "tampered"), "-into", c.graph)...)
		}
	}
}

// TestJoiningRecordKeepsFindings: with an extra record that joins two
// artifacts or repeats a name, impact still exits 3 and still lists the
// artifact, not cleared; and the graph is the same in every import order,
// and when everything is imported again.
func TestJoiningRecordKeepsFindings(t *testing.T) {
	for _, k := range joinCases() {
		for _, kind := range k.kinds {
			t.Run(k.name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				c := newE2E(t)
				base, extra := k.base(c), k.extra(c, kind)
				var last [][]string
				if k.last != nil {
					last = k.last(c)
				}
				var flags []string
				if k.flags != nil {
					flags = k.flags(c)
				}
				check := func(what, graph string) {
					t.Helper()
					if len(k.pol) > 0 {
						joinPolicies(t, graph, k.pol)
					}
					runOK(t, 0, "validate", graph)
					code, st := c.joinImpact(graph, k.event, flags...)
					if code != 3 || st[k.want] < 2 {
						t.Errorf("%s: exit %d, %s has status %d (2 needs_review, 3 affected): %v", what, code, k.want, st[k.want], st)
					}
				}
				g, ok := c.joinBuild("base.json", slices.Concat(base, last)...)
				if !ok {
					t.Fatal("the records without the extra one are refused")
				}
				check("without the extra record", g)
				all := slices.Concat(base, [][]string{extra}, last)
				if g, ok = c.joinBuild("all.json", all...); !ok {
					t.Fatal("the extra record is refused")
				}
				want, _ := os.ReadFile(g)
				check("with the extra record", g)
				// The report needs its edges first; every other order is free.
				free, reports := [][]string{}, [][]string{}
				for _, s := range all {
					if s[1] == "influence" {
						reports = append(reports, s)
					} else {
						free = append(free, s)
					}
				}
				for i := range free {
					order := slices.Concat(free[i:], free[:i])
					if i%2 == 1 {
						slices.Reverse(order)
					}
					g, ok := c.joinBuild("order.json", slices.Concat(order, reports)...)
					if k.orders && ok {
						check(fmt.Sprintf("order %d", i), g)
						continue
					}
					if got, _ := os.ReadFile(g); !ok || !bytes.Equal(got, want) {
						t.Errorf("order %d (ok %v) gives another graph:\n%s\nwant\n%s", i, ok, got, want)
					}
				}
				if len(reports) > 0 {
					g, ok := c.joinBuild("order.json", slices.Concat(base, last, [][]string{extra})...)
					if got, _ := os.ReadFile(g); !ok || !bytes.Equal(got, want) {
						t.Errorf("the extra record last (ok %v) gives another graph:\n%s\nwant\n%s", ok, got, want)
					}
				}
				g, ok = c.joinBuild("again.json", slices.Concat(all, all)...)
				if got, _ := os.ReadFile(g); !ok || !k.orders && !bytes.Equal(got, want) {
					t.Errorf("importing everything again (ok %v) changes the graph", ok)
				} else if k.orders {
					check("everything imported again", g)
				}
			})
		}
	}
}

// TestJoinOfHandWrittenArtifacts: a hand-written graph can hold one content
// twice, under two IDs; an import joins them, and what was measured on one
// still does not clear the other.
func TestJoinOfHandWrittenArtifacts(t *testing.T) {
	c := newE2E(t)
	hex := strings.Repeat("b", 64)
	write(t, c.graph, []byte(`{"version":"origin-trace/v1","artifacts":[{"id":"A","kind":"dataset"},
	 {"id":"M1","kind":"model","digests":{"sha256":"`+hex+`"}},{"id":"M2","kind":"model","digests":{"sha256":"`+hex+`"}}],
	 "edges":[{"from":"A","to":"M1","relation":"built_from","evidence":[{"type":"execution","ref":"r"},{"type":"influence","score":0.001,"stderr":0.0001,"method":"m","ref":"i"}]},
	  {"from":"A","to":"M2","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]}],
	 "policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.05,"clear_margin":0.01}]}`))
	if code, st := c.joinImpact(c.graph, "dataset_right_revoked:A"); code != 3 || st["M1"] != 1 || st["M2"] != 2 {
		t.Fatalf("before: exit %d, %v", code, st)
	}
	s := c.joinAtt(joinDesc("x", "", joinSHA("5")), joinDesc("y", "", joinSHA("6")), false)
	runOK(t, 0, append(s, "-into", c.graph)...)
	if code, st := c.joinImpact(c.graph, "dataset_right_revoked:A"); code != 3 || st["M2"] != 2 {
		t.Errorf("after an unrelated import: exit %d, %v", code, st)
	}
}

// TestJoinOfHandWrittenAndDerivedID is TestJoinOfHandWrittenArtifacts when
// one of the two IDs is the one the digest gives: over an edge between them,
// and with one of them measured.
func TestJoinOfHandWrittenAndDerivedID(t *testing.T) {
	const short = "sha256:bbbbbbbbbbbb"
	digests := `"digests":{"sha256":"` + strings.Repeat("b", 64) + `"}`
	head := `{"version":"origin-trace/v1","artifacts":[{"id":"A","kind":"dataset"},{"id":"M1","kind":"model",` + digests + `},{"id":"` + short + `","kind":"model",` + digests + `}],"edges":[`
	edge := func(from, to, more string) string {
		return fmt.Sprintf(`{"from":%q,"to":%q,"relation":"built_from","evidence":[{"type":"execution","ref":"r"}%s]}`, from, to, more)
	}
	const low = `,{"type":"influence","score":0.001,"stderr":0.0001,"method":"m","ref":"i"}`
	const policy = `,"policies":[{"id":"p","source":"A","trigger":"influence","threshold":0.05,"clear_margin":0.01}]`
	for _, k := range []struct{ graph, event, want string }{
		{head + edge("M1", short, "") + "]}", "M1", short},
		{head + edge(short, "M1", "") + "]}", short, "M1"},
		{head + edge("A", "M1", low) + "," + edge("A", short, "") + "]" + policy + "}", "A", short},
		{head + edge("A", short, low) + "," + edge("A", "M1", "") + "]" + policy + "}", "A", "M1"},
	} {
		c := newE2E(t)
		write(t, c.graph, []byte(k.graph))
		event := "dataset_right_revoked:" + k.event
		if code, st := c.joinImpact(c.graph, event); code != 3 || st[k.want] < 2 {
			t.Fatalf("%s before: exit %d, %v", k.event, code, st)
		}
		s := c.joinAtt(joinDesc("x", "", joinSHA("5")), joinDesc("y", "", joinSHA("6")), false)
		runOK(t, 0, append(s, "-into", c.graph)...)
		if code, st := c.joinImpact(c.graph, event); code != 3 || st[k.want] < 2 {
			t.Errorf("%s after an unrelated import: exit %d, %v", k.event, code, st)
		}
	}
}

// TestPolicyStartsFromEverySourceItNames: with -policy, a place that has the
// name a policy uses as its ID does not take the policy from the artifact
// that a record gave this name.
func TestPolicyStartsFromEverySourceItNames(t *testing.T) {
	c := newE2E(t)
	d, m, o := joinSHA("d"), joinSHA("b"), joinSHA("9")
	const uri = "s3://b/n"
	base := c.joinAtt(joinDesc("m", "", m), joinDesc(uri, "", d), false)
	extra := c.joinAtt(joinDesc("o", "", o), fmt.Sprintf(`{"name":"x","uri":%q}`, uri), true)
	for _, steps := range [][][]string{{base}, {base, extra}, {extra, base}} {
		path, ok := c.joinBuild("p.json", steps...)
		if !ok {
			t.Fatal("import refused")
		}
		joinPolicies(t, path, []lineage.Policy{joinPolicy(uri)})
		for _, flags := range [][]string{nil, {"-policy", joinPolicy(uri).ID}} {
			if code, st := c.joinImpact(path, "dataset_right_revoked:"+uri, flags...); code != 3 || st[m] < 2 {
				t.Errorf("%d imports, %v: exit %d, %v", len(steps), flags, code, st)
			}
		}
	}
}

// TestVersionThatIsANameOfItsTable: the event is on version v1 of a table,
// v1 was written from the table, and a record also gives the table the name
// "<table>@v1". A policy on the table starts from both; that v1 is a source
// too does not take it out of the list.
func TestVersionThatIsANameOfItsTable(t *testing.T) {
	const table, v1 = "s3://b/k", "s3://b/k@v1"
	event := "dataset_right_revoked:" + v1
	check := func(what string, c *e2e, g string) {
		t.Helper()
		for _, p := range []lineage.Policy{joinPolicy(table), {ID: "use", Source: table, Trigger: lineage.TriggerUse}} {
			joinPolicies(t, g, []lineage.Policy{p})
			for _, mode := range []string{"evidence", "ancestry"} {
				if code, st := c.joinImpact(g, event, "-mode", mode); code != 3 || st[v1] < 2 {
					t.Errorf("%s, trigger %s, mode %s: exit %d, %v: want %s needs_review", what, p.Trigger, mode, code, st, v1)
				}
			}
		}
	}
	c := newE2E(t)
	run := c.joinRun(1, "COMPLETE", joinIn("s3://b", "k", ""), joinIn("s3://b", "k", "v1"))
	for _, tampered := range []bool{false, true} {
		name := c.joinAtt(joinDesc("m", "", joinSHA("9")), fmt.Sprintf(`{"name":%q,"uri":%q}`, v1, table), tampered)
		for i, steps := range [][][]string{{run, name}, {name, run}} {
			g, ok := c.joinBuild("g.json", steps...)
			if !ok {
				t.Fatal("import refused")
			}
			check(fmt.Sprintf("tampered %v, order %d", tampered, i), c, g)
		}
	}
	write(t, c.graph, []byte(`{"version":"origin-trace/v1","artifacts":[{"id":"`+table+`","kind":"dataset","names":[{"name":"`+v1+`","basis":"name","source":"intoto"}]},
	 {"id":"`+v1+`","kind":"dataset","series":[{"series":"`+table+`","version":"v1","basis":"name","source":"openlineage"}]}],
	 "edges":[{"from":"`+table+`","to":"`+v1+`","relation":"built_from","evidence":[{"type":"execution","ref":"r"}]}]}`))
	check("written by hand", c, c.graph)
}

// TestInfluenceFileNameNeedsRecord: a report that names a file as OpenLineage
// does is accepted when a record names the file so, as in v0.27.2, and not
// for the text alone.
func TestInfluenceFileNameNeedsRecord(t *testing.T) {
	m := joinSHA("b")
	for _, k := range []struct {
		ns, name, end string
		ok            bool
	}{
		{"file", "/d/x", "file//d/x", true},
		{"file://", "/d/x", "file//d/x", false},
		{"hdfs://h:8020", "/d/x", "hdfs://h:8020//d/x", true},
		{"hdfs://h:8020", "d/x", "hdfs://h:8020//d/x", false},
		{"s3://b", "a%20b", "s3://b/a b", false}, // two S3 keys
		{"s3://b", "a b", "s3://b/a b", false},
	} {
		for _, v := range []string{"", "v1"} {
			end := k.end
			if v != "" {
				end += "@" + v
			}
			c := newE2E(t)
			if _, ok := c.joinBuild("g.json", c.joinRun(1, "COMPLETE", joinIn(k.ns, k.name, v), joinDS("m", "", m)), c.joinInfluence(joinScore{end, m, 0.001})); ok != k.ok {
				t.Errorf("run on %s %s, report on %s: accepted %v, want %v", k.ns, k.name, end, ok, k.ok)
			}
		}
	}
}

// TestInfluenceNameOfTwoArtifacts: a report that names an end by a version is
// refused when a record gave another artifact that text as its name, as in
// v0.27.2, whichever record is imported first. The full digest still works.
func TestInfluenceNameOfTwoArtifacts(t *testing.T) {
	m, x := joinSHA("b"), joinSHA("c")
	c := newE2E(t)
	base := c.joinRun(1, "COMPLETE", joinDS("t", "v1", x), joinDS("m", "", m))
	byVersion, byDigest := c.joinInfluence(joinScore{"ns/t@v1", m, 0.001}), c.joinInfluence(joinScore{x, m, 0.001})
	if _, ok := c.joinBuild("g.json", base, byVersion); !ok {
		t.Error("the report on the version is refused without another record")
	}
	for _, kind := range joinAll {
		extra := joinSubjects(joinDesc("ns/t@v1", "", joinSHA("9")))(c, kind)
		for i, steps := range [][][]string{{base, extra}, {extra, base}} {
			if _, ok := c.joinBuild("g.json", append(slices.Clone(steps), byVersion)...); ok {
				t.Errorf("%s, order %d: the report on a text that names two artifacts is accepted", kind, i)
			}
			if _, ok := c.joinBuild("g.json", append(slices.Clone(steps), byDigest)...); !ok {
				t.Errorf("%s, order %d: the report on the full digest is refused", kind, i)
			}
		}
	}
}

// TestPropertyExtraRecordKeepsFindings: on random sets of records, one or two
// more that join artifacts either are refused, or leave every event its exit
// code 3 and every artifact that needs review or is affected in the list,
// not cleared.
func TestPropertyExtraRecordKeepsFindings(t *testing.T) {
	const parts, cases = 6, 30
	for part := range parts {
		t.Run(fmt.Sprint(part), func(t *testing.T) {
			t.Parallel()
			joined, kept := 0, 0
			for i := range cases {
				seed := uint64(1 + part*cases + i)
				j, k := joinRandom(t, seed)
				joined, kept = joined+j, kept+k
				if t.Failed() {
					return
				}
			}
			if joined < cases/4 || kept < 5*cases {
				t.Errorf("only %d of %d graphs joined, %d artifacts compared", joined, cases, kept)
			}
		})
	}
}

// joinNode is an artifact of a random record set, by its first key.
type joinNode struct{ key, digest, table, version string }

// joinSet is a random record set: steps are the records of the lineage,
// report the measurements on it, extra the records that join artifacts.
type joinSet struct {
	nodes                []joinNode
	steps, report, extra [][]string
	pols                 []lineage.Policy
}

// joinRecords writes the random record set of seed, drawn from r. Without
// steps or extra records it is empty.
func (c *e2e) joinRecords(r *mrand.Rand, seed uint64) joinSet {
	var nodes []joinNode
	n := 4 + r.IntN(3)
	for i := range n {
		h := fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%d %d", seed, i))) // no two IDs alike
		switch k := r.IntN(5); {
		case k == 0:
			nodes = append(nodes, joinNode{key: "sha256:" + h, digest: "sha256:" + h})
		case k == 1:
			nodes = append(nodes, joinNode{key: "sha512:" + h + h, digest: "sha512:" + h + h})
		default:
			tb, v := fmt.Sprintf("t%d", r.IntN(2)), fmt.Sprintf("v%d", i)
			if k == 4 && !slices.ContainsFunc(nodes, func(x joinNode) bool { return x.key == "ns/"+tb }) {
				nodes = append(nodes, joinNode{key: "ns/" + tb, table: tb})
			} else {
				nodes = append(nodes, joinNode{key: "ns/" + tb + "@" + v, table: tb, version: v})
			}
		}
	}
	ds := func(x joinNode) string {
		if x.table == "" {
			return joinDS("c"+x.digest[len(x.digest)-8:], "", x.digest)
		}
		return joinDS(x.table, x.version)
	}
	var steps [][]string
	var ms []joinScore
	run := 0
	for i := range n {
		for j := i + 1; j < n; j++ {
			if r.IntN(100) >= 45 {
				continue
			}
			run++
			if nodes[i].table == "" && nodes[j].table == "" && r.IntN(3) > 0 {
				steps = append(steps, c.joinAtt(joinDesc("o", "", nodes[j].digest), joinDesc("i", "", nodes[i].digest), r.IntN(5) == 0))
			} else {
				steps = append(steps, c.joinRun(run, []string{"COMPLETE", "COMPLETE", "COMPLETE", "FAIL"}[r.IntN(4)], ds(nodes[i]), ds(nodes[j])))
			}
			if r.IntN(5) < 3 {
				ms = append(ms, joinScore{nodes[i].key, nodes[j].key, []float64{0.001, 0.001, 0.9}[r.IntN(3)]})
			}
		}
	}
	// Some content is also copied to another name by one record. Drawn apart,
	// so that the rest of a seed's records does not depend on it.
	copies := mrand.New(mrand.NewPCG(seed, 274))
	for i, x := range nodes {
		if x.digest == "" || copies.IntN(4) > 0 {
			continue
		}
		if copies.IntN(2) == 0 {
			steps = append(steps, c.joinAtt(joinDesc("copy", "", x.digest), joinDesc("i", "", x.digest), copies.IntN(5) == 0))
		} else {
			steps = append(steps, c.joinRun(40+i, []string{"COMPLETE", "FAIL"}[copies.IntN(2)], joinDS("c"+x.digest[len(x.digest)-8:], "", x.digest), joinDS("copy", "", x.digest)))
		}
	}
	var extra [][]string
	want := 1 + r.IntN(2) // two can join three artifacts
	for try := 0; try < 20 && len(extra) < want; try++ {
		a, b := nodes[r.IntN(n)], nodes[r.IntN(n)]
		switch {
		case a.digest != "" && b.digest != "" && a.digest[:7] != b.digest[:7]:
			extra = append(extra, joinTwo(a.digest, b.digest)(c, joinAll[r.IntN(3)]))
		case a.table != "" && a.version == "" && b.digest != "":
			// Content written at the table, no version said.
			extra = append(extra, c.joinRun(90+len(extra), "COMPLETE", joinDS("zz", ""), joinDS(a.table, "", b.digest)))
		case a.version != "" && b.digest != "":
			extra = append(extra, c.joinRun(90+len(extra), "COMPLETE", joinDS("zz", ""), joinDS(a.table, a.version, b.digest)))
			if r.IntN(2) == 0 {
				// The content also gets the name of another version, or of a table.
				if x := nodes[r.IntN(n)]; x.table != "" {
					extra = append(extra, joinSubjects(joinDesc(x.key, "", b.digest))(c, joinAll[r.IntN(3)]))
				}
			}
		}
	}
	if len(steps) == 0 || len(extra) == 0 {
		return joinSet{}
	}
	var report [][]string
	if len(ms) > 0 {
		report = [][]string{c.joinInfluence(ms...)}
	}
	var pols []lineage.Policy
	for i, x := range nodes {
		p := joinPolicy(x.key)
		p.ID = fmt.Sprintf("p%d", i)
		switch r.IntN(8) {
		case 0, 1:
			p = lineage.Policy{ID: p.ID, Source: x.key, Trigger: lineage.TriggerUse}
		case 2:
			p.RequireVerified = true
		case 3:
			p.AcceptEvidence = []lineage.EvidenceType{lineage.Influence}
		case 4:
		default:
			continue
		}
		pols = append(pols, p)
	}
	return joinSet{nodes, steps, report, extra, pols}
}

// events are the events to try on s.
func (s joinSet) events() []string {
	out := []string{"key_revoked:ci", "dataset_right_revoked:ns/t0", "dataset_right_revoked:ns/t1", "artifact_revoked:" + s.nodes[0].key}
	for _, x := range s.nodes {
		out = append(out, "dataset_right_revoked:"+x.key)
	}
	return out
}

func joinRandom(t *testing.T, seed uint64) (joined, kept int) {
	r := mrand.New(mrand.NewPCG(seed, 27))
	c := newE2E(t)
	set := c.joinRecords(r, seed)
	if len(set.steps) == 0 {
		return 0, 0
	}
	steps, report, extra, pols := set.steps, set.report, set.extra, set.pols
	build := func(name string, steps [][]string) (string, bool) {
		g, ok := c.joinBuild(name, steps...)
		if ok && len(pols) > 0 {
			keys := joinKeys(t, g)
			ps := slices.DeleteFunc(slices.Clone(pols), func(p lineage.Policy) bool { return keys[p.Source] == "" })
			joinPolicies(t, g, ps)
		}
		return g, ok
	}
	g0, ok := build("base.json", slices.Concat(steps, report))
	if !ok {
		return 0, 0
	}
	all := slices.Concat(steps, report, extra)
	if r.IntN(3) == 0 {
		all = slices.Concat(steps, extra, report)
	}
	g1, ok := build("all.json", all)
	if !ok {
		return 0, 0
	}
	runOK(t, 0, "validate", g1)
	for _, ev := range set.events() {
		c0, s0 := c.joinImpact(g0, ev, "-trust", c.root)
		if s0 == nil {
			continue // names nothing without the extra records
		}
		c1, s1 := c.joinImpact(g1, ev, "-trust", c.root)
		if c0 == 3 && c1 != 3 {
			t.Errorf("seed %d %s: exit %d with the extra records, %d without", seed, ev, c1, c0)
		}
		for k, s := range s0 {
			if s >= 2 {
				if kept++; s1[k] < 2 {
					t.Errorf("seed %d %s: %s had status %d, has %d with the extra records", seed, ev, k, s, s1[k])
				}
			}
		}
	}
	return 1, kept
}
