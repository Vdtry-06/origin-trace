package main

import (
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// A record can name one content at both ends of a step: a file and its copy,
// or a table that a run updates in place. Import keeps the step, in
// left_out_edges, as it does when the two ends become one artifact by a later
// record.

// readGraph parses the graph at path.
func readGraph(t *testing.T, path string) *lineage.Graph {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func selfEdges(g *lineage.Graph) (n int) {
	for _, e := range g.LeftOutEdges {
		if lineage.SelfEdge(e) {
			n++
		}
	}
	return n
}

// TestStepBetweenSameContent: a step whose two ends one record gives the same
// content is followed by impact, whatever kind of record it is.
func TestStepBetweenSameContent(t *testing.T) {
	d, m, a := joinSHA("d"), joinSHA("b"), joinSHA("a")
	type want struct {
		event  string
		code   int
		listed []string // keys that are needs_review at least
	}
	rev := func(s string) string { return "dataset_right_revoked:" + s }
	for _, k := range []struct {
		name  string
		steps func(c *e2e) [][]string
		want  []want
	}{
		{"copy with versions", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1", d), joinDS("t2", "v1", d))}
		}, []want{{rev("ns/t"), 3, []string{d}}, {rev("ns/t@v1"), 3, []string{d}}, {rev(d), 3, []string{d}}}},
		{"copy without versions", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d))}
		}, []want{{rev("ns/t"), 3, []string{d}}, {rev("ns/t2"), 3, []string{d}}}},
		{"a version published as the next", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1", d), joinDS("t", "v2", d))}
		}, []want{{rev("ns/t@v1"), 3, []string{d}}}},
		{"copy by a run that failed", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "FAIL", joinDS("t", "", d), joinDS("t2", "", d))}
		}, []want{{rev("ns/t"), 3, []string{d}}}},
		{"copy, and a model of the copy", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d)), c.joinRun(2, "COMPLETE", joinDS("t2", "", d), joinDS("m", "", m))}
		}, []want{{rev("ns/t"), 3, []string{d, m}}}},
		{"attested copy", func(c *e2e) [][]string {
			return [][]string{c.joinAtt(joinDesc("copy.bin", "", d), joinDesc("orig.bin", "", d), false)}
		}, []want{{rev("orig.bin"), 3, []string{d}}, {rev(d), 3, []string{d}}, {"key_revoked:ci", 3, []string{d}}}},
		{"attested copy, altered after signing", func(c *e2e) [][]string {
			return [][]string{c.joinAtt(joinDesc("copy.bin", "", d), joinDesc("orig.bin", "", d), true)}
		}, []want{{rev("orig.bin"), 3, []string{d}}}},
		{"attested copy, not signed", func(c *e2e) [][]string {
			return [][]string{c.joinUnsigned(joinDesc("copy.bin", "", d), joinDesc("orig.bin", "", d))}
		}, []want{{rev("orig.bin"), 3, []string{d}}}},
		{"attested file kept as it is, one name", func(c *e2e) [][]string {
			return [][]string{c.joinUnsigned(joinDesc("x.bin", "", d), joinDesc("x.bin", "", d))}
		}, []want{{rev(d), 3, []string{d}}}},
		{"digest at the output only", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("t", "v1", d))}
		}, []want{{rev("ns/t@v1"), 3, []string{d}}}},
		{"digest at the input only", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1", d), joinDS("t", "v1"))}
		}, []want{{rev("ns/t@v1"), 3, []string{d}}}},
		{"table updated in place", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", ""), joinDS("t", ""))}
		}, []want{{rev("ns/t"), 0, nil}}},
		{"version updated in place, no digest", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("t", "v1"))}
		}, []want{{rev("ns/t@v1"), 0, nil}}},
		{"table updated in place between two versions", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("raw", ""), joinDS("t", "v1")), c.joinRun(2, "COMPLETE", joinDS("t", ""), joinDS("t", "")), c.joinRun(3, "COMPLETE", joinDS("t", "v2"), joinDS("m", "", m))}
		}, []want{{rev("ns/t@v1"), 3, []string{m}}, {rev("ns/raw"), 3, []string{m}}, {rev("ns/t"), 3, []string{m}}}},
		{"the same by a run that failed", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("raw", ""), joinDS("t", "v1")), c.joinRun(2, "FAIL", joinDS("t", ""), joinDS("t", "")), c.joinRun(3, "COMPLETE", joinDS("t", "v2"), joinDS("m", "", m))}
		}, []want{{rev("ns/t@v1"), 3, []string{m}}, {rev("ns/raw"), 3, []string{m}}}},
		{"two inputs", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "v1", d)+","+joinDS("u", "v1", a), joinDS("t2", "v1", d))}
		}, []want{{rev("ns/t"), 3, []string{d}}, {rev("ns/u"), 3, []string{d}}}},
	} {
		t.Run(k.name, func(t *testing.T) {
			c := newE2E(t)
			steps := k.steps(c)
			g, ok := c.joinBuild("g.json", steps...)
			if !ok {
				t.Fatal("import refused")
			}
			runOK(t, 0, "validate", g)
			if n := selfEdges(readGraph(t, g)); n != 1 {
				t.Errorf("%d self-edges in left_out_edges, want 1", n)
			}
			first, _ := os.ReadFile(g)
			slices.Reverse(steps)
			if r, ok := c.joinBuild("r.json", steps...); !ok {
				t.Error("refused in another order")
			} else if b, _ := os.ReadFile(r); string(b) != string(first) {
				t.Error("another order of import gives another graph")
			}
			for _, s := range steps {
				runOK(t, 0, append(slices.Clone(s), "-into", g)...)
			}
			if b, _ := os.ReadFile(g); string(b) != string(first) {
				t.Error("importing again changes the graph")
			}
			for _, w := range k.want {
				code, st := c.joinImpact(g, w.event, "-trust", c.root)
				if code != w.code {
					t.Errorf("%s: exit %d, want %d", w.event, code, w.code)
				}
				for _, key := range w.listed {
					if st[key] < 2 {
						t.Errorf("%s: %s has status %d, want needs_review at least", w.event, key, st[key])
					}
				}
				if w.code == 0 && len(st) > 0 {
					t.Errorf("%s: %v listed, want nothing", w.event, st)
				}
			}
		})
	}
}

// TestInPlaceUpdateKeepsNeedsReview: what an update in place leads to is
// needs_review, also with a measurement on another edge.
func TestInPlaceUpdateKeepsNeedsReview(t *testing.T) {
	m := joinSHA("b")
	c := newE2E(t)
	g, ok := c.joinBuild("g.json",
		c.joinRun(1, "COMPLETE", joinDS("t", "v1"), joinDS("m", "", m)),
		c.joinRun(2, "COMPLETE", joinDS("t", ""), joinDS("t", "")),
		c.joinRun(3, "COMPLETE", joinDS("t", "v2"), joinDS("m", "", m)),
		c.joinInfluence(joinScore{"ns/t@v1", m, 0}))
	if !ok {
		t.Fatal("import refused")
	}
	joinPolicies(t, g, []lineage.Policy{joinPolicy("ns/t@v1")})
	if code, st := c.joinImpact(g, "dataset_right_revoked:ns/t@v1"); code != 3 || st[m] < 2 {
		t.Errorf("exit %d, %v, want the model needs_review at least", code, st)
	}
}

// TestInfluenceOnSameContentClearsNothing: a report can measure the kept
// step, and impact counts it needs_review still. The same for a file that a
// fine-tuning attestation lists, unchanged, on both sides.
func TestInfluenceOnSameContentClearsNothing(t *testing.T) {
	d, base, tuned := joinSHA("d"), joinSHA("a"), joinSHA("b")
	c := newE2E(t)
	for name, steps := range map[string][][]string{
		"copy": {c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d)), c.joinInfluence(joinScore{d, d, 0})},
		"fine-tune": {c.joinAtt(joinDesc("tuned.bin", "", tuned)+","+joinDesc("tokenizer.json", "", d), joinDesc("base.bin", "", base)+","+joinDesc("tokenizer.json", "", d), false),
			c.joinInfluence(joinScore{d, d, 0}, joinScore{d, tuned, 0})},
	} {
		g, ok := c.joinBuild("g.json", steps...)
		if !ok {
			t.Fatalf("%s: import refused", name)
		}
		joinPolicies(t, g, []lineage.Policy{joinPolicy(d)})
		code, st := c.joinImpact(g, "dataset_right_revoked:"+d)
		if code != 3 || st[d] != 2 {
			t.Errorf("%s: exit %d, %v, want the content needs_review", name, code, st)
		}
	}
}

// TestSameContentOneRecordOrTwo: one record that gives both ends of a step
// one digest, and two records that say the same together, give the same
// result.
func TestSameContentOneRecordOrTwo(t *testing.T) {
	for seed := uint64(1); seed <= 40; seed++ {
		r := mrand.New(mrand.NewPCG(seed, 274))
		c := newE2E(t)
		digest := func(i int) string { return joinSHA(fmt.Sprintf("%x", 10+i)) }
		n := 3 + r.IntN(2)
		var rest [][]string
		for i := range n { // what each dataset holds, by a run of its own
			rest = append(rest, c.joinRun(50+i, "COMPLETE", joinDS("src", ""), joinDS("t", fmt.Sprintf("v%d", i), digest(i))))
		}
		for i := range n {
			for j := i + 1; j < n; j++ {
				if r.IntN(2) == 0 {
					rest = append(rest, c.joinRun(10*i+j, "COMPLETE", joinDS("t", fmt.Sprintf("v%d", i)), joinDS("t", fmt.Sprintf("v%d", j))))
				}
			}
		}
		x := r.IntN(n)
		v := fmt.Sprintf("v%d", x)
		end := []string{"COMPLETE", "FAIL"}[r.IntN(2)]
		rest = append(rest, c.joinRun(60, "COMPLETE", joinDS("src", ""), joinDS("copy", "c", digest(x))))
		one := c.joinRun(70, end, joinDS("t", v, digest(x)), joinDS("copy", "c", digest(x)))
		two := c.joinRun(70, end, joinDS("t", v), joinDS("copy", "c"))
		all1, all2 := append(slices.Clone(rest), one), append(slices.Clone(rest), two)
		r.Shuffle(len(all1), func(i, j int) { all1[i], all1[j] = all1[j], all1[i] })
		g1, ok1 := c.joinBuild("one.json", all1...)
		g2, ok2 := c.joinBuild("two.json", all2...)
		if !ok1 || !ok2 {
			t.Fatalf("seed %d: refused (%v, %v)", seed, ok1, ok2)
		}
		if selfEdges(readGraph(t, g1)) != 1 {
			t.Fatalf("seed %d: the step is not kept", seed)
		}
		for _, e := range []string{"ns/src", "ns/t", "ns/copy", "ns/copy@c", "ns/t@" + v, digest(x)} {
			c1, s1 := c.joinImpact(g1, "dataset_right_revoked:"+e)
			c2, s2 := c.joinImpact(g2, "dataset_right_revoked:"+e)
			if c1 != c2 || fmt.Sprint(s1) != fmt.Sprint(s2) {
				t.Errorf("seed %d, %s: exit %d %v by one record, exit %d %v by two", seed, e, c1, s1, c2, s2)
			}
		}
	}
}

// TestSameContentIsSaid: the texts name the other end of the step, and do not
// say that a record was left out or that a later record joined the two.
func TestSameContentIsSaid(t *testing.T) {
	d := joinSHA("d")
	c := newE2E(t)
	step := c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d))
	att := c.joinAtt(joinDesc("copy.bin", "", joinSHA("a")), joinDesc("orig.bin", "", joinSHA("a")), false)
	g, rep := filepath.Join(c.dir, "g.json"), filepath.Join(c.dir, "rep.json")
	for _, s := range [][]string{step, att} {
		runOK(t, 0, append(slices.Clone(s), "-into", g, "-report", rep)...)
		b, err := os.ReadFile(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"skipped": {}`, `"left_out": `, `self_edge_kept`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("import report has no %s:\n%s", want, b)
			}
		}
	}
	out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:ns/t")
	if !strings.Contains(out, "ns/t2") {
		t.Errorf("impact does not name the copy:\n%s", out)
	}
	for _, f := range []string{"a.md", "a.html", "a.json"} {
		p := filepath.Join(c.dir, f)
		runOK(t, 3, "audit", "-g", g, "-e", "dataset_right_revoked:ns/t", "-trust", c.root, "-o", p)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "ns/t2") {
			t.Errorf("%s does not name the copy", f)
		}
		out += string(b)
	}
	out += runOK(t, 0, "coverage", "-g", g)
	for _, bad := range []string{"records now say", "one artifact now", "self-edge ignored", "is wrong"} {
		if strings.Contains(out, bad) {
			t.Errorf("a text says %q", bad)
		}
	}
	runOK(t, 0, "verify", "-g", g, "-trust", c.root)
	runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+joinSHA("a"), "-trust", c.root, "-reverify")
}

// TestSameContentReason: the reason says what can make the two ends of the
// step two things: one content, one name, or a record that joined them.
func TestSameContentReason(t *testing.T) {
	d, d512 := joinSHA("d"), "sha512:"+strings.Repeat("d", 128)
	s3 := func(key string) string {
		return strings.Replace(joinDS(key, ""), `"namespace":"ns"`, `"namespace":"s3://b"`, 1)
	}
	const joined, wrong = "two contents that a wrong record joined", "if a record that says so is wrong"
	for _, k := range []struct {
		name, event string
		steps       func(c *e2e) [][]string
		want        string
		not         []string
	}{
		{"one content", "ns/t", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d))}
		}, "two things with one content", []string{joined, wrong}},
		{"joined by another record", "ns/t", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", joinDS("t", "", d), joinDS("t2", "", d512)), c.joinRun(2, "COMPLETE", joinDS("src", ""), joinDS("u", "", d, d512))}
		}, joined, []string{wrong}},
		{"one name", "s3://b/x/", func(c *e2e) [][]string {
			return [][]string{c.joinRun(1, "COMPLETE", s3("x"), s3("x/"))}
		}, "two things that have one name here", []string{"one content", wrong}},
	} {
		c := newE2E(t)
		g, ok := c.joinBuild("g.json", k.steps(c)...)
		if !ok {
			t.Fatalf("%s: import refused", k.name)
		}
		out := runOK(t, 3, "impact", "-g", g, "-e", "dataset_right_revoked:"+k.event)
		if !strings.Contains(out, k.want) {
			t.Errorf("%s: impact does not say %q:\n%s", k.name, k.want, out)
		}
		for _, bad := range k.not {
			if strings.Contains(out, bad) {
				t.Errorf("%s: impact says %q:\n%s", k.name, bad, out)
			}
		}
	}
}
