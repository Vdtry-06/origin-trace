package impact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/perf"
)

// genGapCase is genCase with more gaps: whole graphs without digests (as
// OpenLineage records them), declared-only edges, and up to 40 artifacts,
// so that caveats are long and both ways of computing them are chosen.
func genGapCase(r *rand.Rand) *propCase {
	n := 2 + r.IntN(39)
	noDigest := []float64{0, 0.25, 0.75, 1}[r.IntN(4)]
	declaredOnly := []float64{0, 0.2, 0.6}[r.IntN(3)]
	g := &lineage.Graph{Version: lineage.Version}
	for i := 0; i < n; i++ {
		a := lineage.Artifact{ID: fmt.Sprintf("N%02d", i), Kind: lineage.KindDataset}
		if r.IntN(2) == 0 {
			a.Kind = lineage.KindModel
		}
		if r.Float64() >= noDigest {
			a.Digest = fmt.Sprintf("sha256:%064x", i+1)
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	for to := 1; to < n; to++ {
		for from := 0; from < to; from++ {
			if r.Float64() >= 3.0/float64(to+2) {
				continue
			}
			e := lineage.Edge{From: g.Artifacts[from].ID, To: g.Artifacts[to].ID, Relation: "derived_from"}
			if r.Float64() < declaredOnly {
				e.Evidence = []lineage.Evidence{{Type: lineage.Declared}}
			} else {
				for k := 1 + r.IntN(3); k > 0; k-- {
					e.Evidence = append(e.Evidence, genEvidence(r, g, e))
				}
			}
			g.Edges = append(g.Edges, e)
		}
	}
	g.Policies = []lineage.Policy{genPolicy(r, "N00")}
	if r.IntN(2) == 0 { // a second source with its own policy
		g.Policies = append(g.Policies, genPolicy(r, "N01"))
		g.Policies[1].ID = "q"
	}
	types := []lineage.EventType{lineage.DatasetRightRevoked, lineage.DerivedRightRevoked, lineage.ArtifactRevoked}
	return &propCase{g: g, event: lineage.Event{Type: types[r.IntN(len(types))], Target: "N00"}}
}

// reference computes the report of the code before #35 for the event of
// rep, policy by policy, with the same sources and policies as rep.
func reference(t *testing.T, ix *lineage.Index, rep *Report, opt Options) refReport {
	t.Helper()
	out := refReport{Event: rep.Event, Sources: rep.Sources, Mode: rep.Mode, Notes: rep.Notes}
	if rep.Results != nil {
		out.Results = []refPolicyResult{}
	}
	for _, res := range rep.Results {
		if rep.Event.Type == lineage.KeyRevoked {
			rr, _ := refKeyRevocation(ix, rep.Event.Target, opt.Trust)
			out.Results = append(out.Results, rr)
			continue
		}
		srcs := policySources(ix, res.Policy, rep.Event.Target, ix.Resolve(rep.Event.Target))
		out.Results = append(out.Results, refPropagate(ix, srcs, res.Policy, opt))
	}
	return out
}

// compareWithReference checks rep against the old code: every finding's
// artifact, status, path, reason and caveat, and the JSON bytes of
// WriteJSON against json.Encoder on the old types.
func compareWithReference(t *testing.T, ix *lineage.Index, rep *Report, opt Options) string {
	t.Helper()
	ref := reference(t, ix, rep, opt)
	if len(ref.Results) != len(rep.Results) {
		return fmt.Sprintf("%d results, reference %d", len(rep.Results), len(ref.Results))
	}
	for k, res := range rep.Results {
		want := ref.Results[k].Findings
		if len(res.Findings) != len(want) {
			return fmt.Sprintf("policy %s: %d findings, reference %d", res.Policy.ID, len(res.Findings), len(want))
		}
		for i, f := range res.Findings {
			w := want[i]
			path := f.Path()
			if len(path) == 0 {
				path = nil
			}
			if f.Artifact != w.Artifact || f.Status != w.Status || !reflect.DeepEqual(path, w.Path) {
				return fmt.Sprintf("finding %d: %s %s %+v\nreference %s %s %+v", i, f.Artifact, f.Status, path, w.Artifact, w.Status, w.Path)
			}
			if f.Caveat != w.Caveat {
				return fmt.Sprintf("%s caveat %q\nreference %q", f.Artifact, f.Caveat, w.Caveat)
			}
			if f.Reason() != w.Reason() {
				return fmt.Sprintf("%s reason %q\nreference %q", f.Artifact, f.Reason(), w.Reason())
			}
			if f.Len() != len(w.Path) {
				return fmt.Sprintf("%s Len %d, path %d", f.Artifact, f.Len(), len(w.Path))
			}
		}
	}
	var got, wantJSON bytes.Buffer
	if err := rep.WriteJSON(&got); err != nil {
		return err.Error()
	}
	enc := json.NewEncoder(&wantJSON)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ref); err != nil {
		return err.Error()
	}
	if !bytes.Equal(got.Bytes(), wantJSON.Bytes()) {
		return fmt.Sprintf("JSON differs:\n%s\nreference:\n%s", got.Bytes(), wantJSON.Bytes())
	}
	// Encoding the report directly (Finding.MarshalJSON) gives the same.
	var direct bytes.Buffer
	enc = json.NewEncoder(&direct)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil || !bytes.Equal(direct.Bytes(), wantJSON.Bytes()) {
		return fmt.Sprintf("json.Encoder on Report differs (%v)", err)
	}
	return ""
}

// TestMatchesReference: on random graphs, for every way of computing
// caveats, the report is the one the code before #35 gave, byte for byte.
// Both ways are also chosen by themselves on these graphs.
func TestMatchesReference(t *testing.T) {
	chosen := map[bool]int{}
	onCaveatBranch = func(bitset bool) { chosen[bitset]++ }
	defer func() { onCaveatBranch, caveatBranch = nil, "" }()
	for _, branch := range []string{"", "each", "bitset"} {
		caveatBranch = branch
		for _, gen := range []func(*rand.Rand) *propCase{genCase, genGapCase} {
			forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
				c = gen(r)
				ix, issues := lineage.Build(c.g)
				if lineage.HasErrors(issues) {
					return fmt.Sprint(issues)
				}
				events := []lineage.Event{c.event, {Type: lineage.KeyRevoked, Target: "k1"}}
				for _, ev := range events {
					for _, mode := range []Mode{ModeEvidence, ModeAncestry} {
						opt := Options{Mode: mode}
						rep, err := Analyze(ix, ev, opt)
						if err != nil {
							return err.Error()
						}
						if msg := compareWithReference(t, ix, rep, opt); msg != "" {
							return fmt.Sprintf("branch %q, %s %s: %s", branch, ev.Type, mode, msg)
						}
					}
				}
				return ""
			})
		}
	}
	if chosen[true] == 0 || chosen[false] == 0 {
		t.Errorf("caveats computed by bitset %d times, per finding %d times: both ways must be exercised", chosen[true], chosen[false])
	}
}

// TestDeepShapesMatchReference: the deep shapes of #35 give the report of
// the code before it.
func TestDeepShapesMatchReference(t *testing.T) {
	for _, shape := range []string{perf.ShapeChain, perf.ShapeClearedChain, perf.ShapeSeries} {
		g, src, err := perf.DeepGraph(shape, 60)
		if err != nil {
			t.Fatal(err)
		}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		for _, ev := range []lineage.Event{{Type: lineage.DatasetRightRevoked, Target: src}, {Type: lineage.ArtifactRevoked, Target: src}} {
			rep, err := Analyze(ix, ev, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if msg := compareWithReference(t, ix, rep, Options{}); msg != "" {
				t.Errorf("%s %s: %s", shape, ev.Type, msg)
			}
		}
	}
}

// TestFindingParent: a propagated finding continues its parent's path; a
// one-hop path and a key revocation finding have no parent.
func TestFindingParent(t *testing.T) {
	g, src, _ := perf.DeepGraph(perf.ShapeChain, 4)
	ix, _ := lineage.Build(g)
	rep, err := Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: src}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]any{"N000001": {"", 0}, "N000002": {"N000001", 1}, "N000003": {"N000002", 2}}
	for _, f := range rep.Results[0].Findings {
		p, n := f.Parent()
		if w := want[f.Artifact]; p != w[0] || n != w[1] {
			t.Errorf("%s: parent %q, %d; want %v", f.Artifact, p, n, w)
		}
		if f.Source() != src {
			t.Errorf("%s: source %q", f.Artifact, f.Source())
		}
		var hops []int
		for i := range f.Hops(1) {
			hops = append(hops, i)
		}
		if len(hops) != f.Len()-1 || (len(hops) > 0 && hops[0] != 1) {
			t.Errorf("%s: Hops(1) gives %v", f.Artifact, hops)
		}
	}
	f := NewFinding("M", NeedsReview, []Hop{{Edge: "a", Verdict: NeedsReview, Note: "x"}, {Edge: "b", Verdict: NeedsReview, Note: "y"}}, "")
	if p, n := f.Parent(); p != "" || n != 0 || f.Reason() != "x" {
		t.Errorf("NewFinding: parent %q %d, reason %q", p, n, f.Reason())
	}
}
