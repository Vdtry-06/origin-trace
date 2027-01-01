package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// The comparison with a released version: on the same records, in the same
// order, and with the same event, this code is never less cautious than the
// release. Exit code 3 stays 3, and what the release lists as affected or
// needs_review is still listed, not cleared.
//
//	go install -ldflags "-X main.version=v0.27.2" github.com/Vdtry-06/origin-trace/cmd/origin-trace@v0.27.2
//	ORIGIN_TRACE_RELEASED=<path of that binary> go test -run Released ./cmd/origin-trace
//
// ORIGIN_TRACE_RELEASED_CASES sets how many random record sets are tried, and
// ORIGIN_TRACE_RELEASED_SEED the first seed. Without ORIGIN_TRACE_RELEASED
// the tests are skipped; CI sets it.
//
// One change since v0.27.2 is less cautious on purpose, and has a test of its
// own: a policy is found by every name of its artifact
// (TestReleasedPolicyByAnotherName). In the comparison v0.27.2 gets each
// policy with the ID of its artifact as source, so that both find it. CI
// compares with v0.27.3 too, which finds a policy as this code does.

func releasedBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("ORIGIN_TRACE_RELEASED")
	if bin == "" {
		t.Skip("ORIGIN_TRACE_RELEASED is not set")
	}
	return bin
}

// releasedPolicyByID reports whether bin finds a policy only by what the event
// names, as releases before v0.27.3 do.
func releasedPolicyByID(t *testing.T, bin string) bool {
	t.Helper()
	code, out := releasedRun(t, bin, "version")
	if code != 0 {
		t.Fatalf("version: exit %d", code)
	}
	v := strings.TrimSpace(string(out))
	if !strings.HasPrefix(v, "v") {
		t.Fatalf("ORIGIN_TRACE_RELEASED says it is version %q: build it with its version (see above)", v)
	}
	return v == "v0.27.2"
}

func releasedNumber(t *testing.T, name string, def int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// releasedRun runs the released binary and returns its exit code and output.
func releasedRun(t *testing.T, bin string, args ...string) (int, []byte) {
	t.Helper()
	out, err := exec.Command(bin, args...).Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if exit != nil {
		return exit.ExitCode(), out
	}
	return 0, out
}

// releasedPair imports steps with the release, into old.json, and with this
// code, into now.json. A report the release refuses is left out of both: the
// release has no result with it, and this code must refuse it too. One that only this code refuses is left out
// of now.json, which keeps edges from clearing. ok is false when either
// refuses another record.
func (c *e2e) releasedPair(bin, what string, steps [][]string) (old, now string, ok bool) {
	c.t.Helper()
	old, now = filepath.Join(c.dir, "old.json"), filepath.Join(c.dir, "now.json")
	os.Remove(old)
	os.Remove(now)
	ok0, ok1 := true, true
	for _, s := range steps {
		code, _ := releasedRun(c.t, bin, append(slices.Clone(s), "-into", old)...)
		var out, errb bytes.Buffer
		if code != 0 && s[1] == "influence" {
			// Accepted by this code only, it could clear what the release
			// does not: tried on a copy, so that the comparison goes on. One
			// reason is known: a result on an edge that a join left from an
			// artifact to itself, which the release dropped.
			if b, err := os.ReadFile(now); err == nil && ok0 && ok1 {
				try := filepath.Join(c.dir, "try.json")
				write(c.t, try, b)
				if run(append(slices.Clone(s), "-into", try), &out, &errb) == 0 && !hasSelfEdge(c.t, try) {
					msg, _ := exec.Command(bin, append(slices.Clone(s), "-into", old)...).CombinedOutput()
					c.t.Errorf("%s: a report is accepted that the release refuses: %s", what, msg)
				}
			}
			continue
		}
		ok0 = ok0 && code == 0
		ok1 = ok1 && (run(append(slices.Clone(s), "-into", now), &out, &errb) == 0 || s[1] == "influence")
	}
	if ok0 && !ok1 {
		c.t.Errorf("%s: refused, the release imports them", what)
	}
	return old, now, ok0 && ok1
}

// hasSelfEdge reports whether graph keeps an edge from an artifact to itself.
func hasSelfEdge(t *testing.T, graph string) bool {
	t.Helper()
	b, err := os.ReadFile(graph)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lineage.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(g.LeftOutEdges, lineage.SelfEdge)
}

// releasedPolicies puts the policies of pols whose source the graph has into
// it; byID gives them the ID of the artifact as source.
func releasedPolicies(t *testing.T, graph string, pols []lineage.Policy, byID bool) {
	t.Helper()
	keys := joinKeys(t, graph)
	var ps []lineage.Policy
	for _, p := range pols {
		if id := keys[p.Source]; id != "" {
			if byID {
				p.Source = id
			}
			ps = append(ps, p)
		}
	}
	if len(ps) > 0 {
		joinPolicies(t, graph, ps)
	}
}

// compareReleased compares the two on event, over the graphs each built. It
// returns how many artifacts that need action it compared.
func (c *e2e) compareReleased(bin, what, old, now, event string, flags ...string) (kept int) {
	c.t.Helper()
	code0, out := releasedRun(c.t, bin, append([]string{"impact", "-g", old, "-e", event, "-format", "json"}, flags...)...)
	if code0 != 0 && code0 != 3 {
		return 0
	}
	s0 := joinStatuses(c.t, old, out)
	code1, s1 := c.joinImpact(now, event, flags...)
	if code0 == 3 && code1 != 3 {
		c.t.Errorf("%s, %s: exit %d, was %d", what, event, code1, code0)
	}
	for k, s := range s0 {
		if s >= 2 {
			if kept++; s1[k] < 2 {
				c.t.Errorf("%s, %s: %s has status %d, had %d (0 not listed, 1 cleared, 2 needs_review, 3 affected)", what, event, k, s1[k], s)
			}
		}
	}
	return kept
}

// TestReleasedCases compares the record sets of joinCases, without and with
// the extra record, before and after the others.
func TestReleasedCases(t *testing.T) {
	bin := releasedBinary(t)
	byID := releasedPolicyByID(t, bin)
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
				for i, steps := range [][][]string{slices.Concat(base, last), slices.Concat(base, [][]string{extra}, last), slices.Concat([][]string{extra}, base, last)} {
					what := fmt.Sprintf("records %d", i)
					old, now, ok := c.releasedPair(bin, what, steps)
					if !ok {
						continue
					}
					releasedPolicies(t, old, k.pol, byID)
					releasedPolicies(t, now, k.pol, false)
					c.compareReleased(bin, what, old, now, k.event, flags...)
				}
			})
		}
	}
}

// TestReleasedRandom compares random record sets, among them the ones of
// TestPropertyExtraRecordKeepsFindings, with more ways to use a name twice.
func TestReleasedRandom(t *testing.T) {
	bin := releasedBinary(t)
	const parts = 8
	cases, first := releasedNumber(t, "ORIGIN_TRACE_RELEASED_CASES", 160), releasedNumber(t, "ORIGIN_TRACE_RELEASED_SEED", 1)
	for part := range parts {
		t.Run(fmt.Sprint(part), func(t *testing.T) {
			t.Parallel()
			built, kept := 0, 0
			for i := part; i < cases; i += parts {
				b, k := releasedRandom(t, bin, uint64(first+i))
				built, kept = built+b, kept+k
				if t.Failed() {
					return
				}
			}
			t.Logf("%d graphs, %d artifacts that need action", built, kept)
			if n := cases / parts; n >= 10 && (built < n || kept < 5*n) {
				t.Errorf("only %d graphs of %d record sets, %d artifacts compared", built, n, kept)
			}
		})
	}
}

func releasedRandom(t *testing.T, bin string, seed uint64) (built, kept int) {
	byID := releasedPolicyByID(t, bin)
	r := mrand.New(mrand.NewPCG(seed, 27))
	c := newE2E(t)
	set := c.joinRecords(r, seed)
	if len(set.steps) == 0 {
		return 0, 0
	}
	events := set.events()
	names := c.releasedNames(r, &set)
	for _, n := range names {
		events = append(events, "dataset_right_revoked:"+n)
	}
	all := slices.Concat(set.steps, set.extra)
	r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	for i, steps := range [][][]string{slices.Concat(set.steps, set.report), slices.Concat(all, set.report)} {
		what := fmt.Sprintf("seed %d, records %d", seed, i)
		old, now, ok := c.releasedPair(bin, what, steps)
		if !ok {
			continue
		}
		built++
		releasedPolicies(t, old, set.pols, byID)
		releasedPolicies(t, now, set.pols, false)
		for _, ev := range events {
			kept += c.compareReleased(bin, what, old, now, ev, "-trust", c.root)
		}
	}
	return built, kept
}

// releasedNames adds to set.extra records that use one text for several
// things: a uri that is the ID of other content, a table in two spellings, a
// name that is another artifact's. It returns the names to try events on.
func (c *e2e) releasedNames(r *mrand.Rand, set *joinSet) (names []string) {
	var contents []joinNode
	for _, x := range set.nodes {
		if x.digest != "" {
			contents = append(contents, x)
		}
	}
	if len(contents) == 0 {
		return nil
	}
	pick := func() joinNode { return contents[r.IntN(len(contents))] }
	kind := func() string { return joinAll[r.IntN(len(joinAll))] }
	const typed, table = "postgres://H:5432/db.s.t", "postgres://h:5432/db.s.t"
	for n := 1 + r.IntN(3); n > 0; n-- {
		a, b := pick(), pick()
		switch r.IntN(5) {
		case 4: // a table has the name of its version, which was written from it
			dep := `{"name":"s3://b/w@v1","uri":"s3://b/w"}`
			set.extra = append(set.extra, c.joinAtt(joinDesc("m", "", a.digest), dep, r.IntN(2) == 0),
				c.joinRun(60+n, "COMPLETE", joinIn("s3://b", "w", ""), joinIn("s3://b", "w", "v1")))
			if r.IntN(3) > 0 {
				p := joinPolicy("s3://b/w")
				p.ID = "w"
				if r.IntN(2) == 0 {
					p = lineage.Policy{ID: "w", Source: p.Source, Trigger: lineage.TriggerUse}
				}
				set.pols = append(set.pols, p)
			}
			names = append(names, "s3://b/w", "s3://b/w@v1")
		case 0: // a is at a place whose uri is the ID of b
			id := lineage.DigestID(b.digest)
			set.extra = append(set.extra, joinSubjects(joinDesc("x", id, a.digest))(c, kind()))
			names = append(names, id)
			if r.IntN(2) == 0 { // and gets a digest that starts as that ID
				alg, hex, _ := strings.Cut(b.digest, ":")
				if !strings.HasPrefix(a.digest, alg+":") {
					set.extra = append(set.extra, joinTwo(a.digest, alg+":"+hex[:12]+strings.Repeat("f", len(hex)-12))(c, kind()))
				}
			}
		case 1: // a has the name of a table as typed, and was read or written with it
			set.extra = append(set.extra, joinSubjects(joinDesc(typed, "", a.digest))(c, kind()))
			in, out := joinDS("c", "", b.digest), joinIn("postgres://h:5432", "db.s.t", "")
			if r.IntN(2) == 0 { // and is a version of that table
				set.extra = append(set.extra, c.joinRun(70+n, "COMPLETE", joinDS("zz", ""), strings.Replace(joinDS("db.s.t", "v1", a.digest), `"ns"`, `"postgres://h:5432"`, 1)))
			}
			if r.IntN(2) == 0 {
				in, out = out, in
			}
			set.extra = append(set.extra, c.joinRun(80+n, "COMPLETE", in, out))
			if r.IntN(2) == 0 {
				p := joinPolicy(table)
				p.ID = "table"
				set.pols = append(set.pols, p)
			}
			names = append(names, typed, table)
		case 2: // a has the name of another artifact, or its uri
			x := set.nodes[r.IntN(len(set.nodes))]
			if r.IntN(2) == 0 {
				set.extra = append(set.extra, joinSubjects(joinDesc(x.key, "", a.digest))(c, kind()))
			} else {
				set.extra = append(set.extra, joinSubjects(joinDesc("x", x.key, a.digest))(c, kind()))
			}
		case 3: // a and b have one name
			set.extra = append(set.extra, joinSubjects(joinDesc("shared.csv", "", a.digest), joinDesc("data", "shared.csv", b.digest))(c, kind()))
			names = append(names, "shared.csv")
		}
	}
	return names
}

// TestReleasedPolicyByAnotherName is the one intended change that can turn
// exit code 3 into 0: a policy is on an artifact, not on the text that names
// it. v0.27.2 did not find a policy on the full digest for an event on the ID
// that the digest gives, or on a name, and used the default use trigger.
func TestReleasedPolicyByAnotherName(t *testing.T) {
	d, m := joinSHA("d"), joinSHA("b")
	id := lineage.DigestID(d)
	c := newE2E(t)
	g, ok := c.joinBuild("g.json", c.joinAtt(joinDesc("m", "", m), joinDesc("train", "", d), false), c.joinInfluence(joinScore{d, m, 0.001}))
	if !ok {
		t.Fatal("import refused")
	}
	for _, k := range []struct{ policy, event string }{{d, id}, {d, "train"}, {d, d}, {id, d}, {id, "train"}} {
		joinPolicies(t, g, []lineage.Policy{joinPolicy(k.policy)})
		event := "dataset_right_revoked:" + k.event
		if code, st := c.joinImpact(g, event); code != 0 || st[m] != 1 {
			t.Errorf("policy on %s, event on %s: exit %d, %v, want the model cleared", k.policy, k.event, code, st)
		}
		if bin := os.Getenv("ORIGIN_TRACE_RELEASED"); bin != "" && k.policy == d && k.event != d && releasedPolicyByID(t, bin) {
			if code, _ := releasedRun(t, bin, "impact", "-g", g, "-e", event); code != 3 {
				t.Errorf("policy on %s, event on %s: the release gives exit %d: no change any more", k.policy, k.event, code)
			}
		}
	}
}

// joinStatuses reads impact's JSON report: by every key of each artifact in
// graph that it lists, the highest status over the policies.
func joinStatuses(t *testing.T, graph string, report []byte) map[string]lineageStatus {
	t.Helper()
	var r struct {
		Results []struct {
			Findings []struct{ Artifact, Status string } `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(report, &r); err != nil {
		t.Fatal(err)
	}
	st := map[string]lineageStatus{}
	keys := joinKeys(t, graph)
	for _, res := range r.Results {
		for _, f := range res.Findings {
			s := map[string]lineageStatus{"cleared": 1, "needs_review": 2, "affected": 3}[f.Status]
			for k, id := range keys {
				if id == f.Artifact {
					st[k] = max(st[k], s)
				}
			}
		}
	}
	return st
}
