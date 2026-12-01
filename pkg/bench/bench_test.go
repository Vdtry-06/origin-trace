package bench

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

func TestRNG(t *testing.T) {
	a, b := newRNG(7, 3), newRNG(7, 3)
	for i := 0; i < 1000; i++ {
		x, y := a.uniform(), b.uniform()
		if x != y || x < 0 || x >= 1 {
			t.Fatalf("uniform %v %v", x, y)
		}
		if v := a.beta(2, 3); v != b.beta(2, 3) || v < 0 || v >= 1 {
			t.Fatalf("beta %v", v)
		}
		if a.normal() != b.normal() {
			t.Fatal("normal differs")
		}
	}
	if newRNG(7, 3).uniform() == newRNG(7, 4).uniform() {
		t.Error("streams should differ")
	}
	if round4(0.123456) != 0.1235 || clamp01(-1) != 0 || clamp01(2) != 1 {
		t.Error("round4/clamp01")
	}
}

func TestGenerate(t *testing.T) {
	w1 := Generate(DefaultShape, newRNG(1, 0))
	w2 := Generate(DefaultShape, newRNG(1, 0))
	if !reflect.DeepEqual(w1, w2) {
		t.Fatal("same seed, different worlds")
	}
	if reflect.DeepEqual(w1, Generate(DefaultShape, newRNG(2, 0))) {
		t.Fatal("different seeds, same world")
	}
	s := DefaultShape
	if n := s.Raw + s.Processed + s.Base + s.Finetuned + s.Derived + s.Apps; len(w1.Nodes) != n || len(w1.Raw) != s.Raw {
		t.Fatalf("nodes %d raw %d", len(w1.Nodes), len(w1.Raw))
	}
	if len(w1.Edges) < 450 || len(w1.Edges) > 750 {
		t.Errorf("edges %d outside the expected size", len(w1.Edges))
	}
	seen := map[[2]int]bool{}
	for _, e := range w1.Edges {
		if e.From >= e.To {
			t.Fatalf("edge %v does not go forward: not topologically ordered", e)
		}
		if seen[[2]int{e.From, e.To}] {
			t.Fatalf("duplicate edge %v", e)
		}
		seen[[2]int{e.From, e.To}] = true
		if e.Score < 0 || e.Score > 1 {
			t.Fatalf("score %v", e.Score)
		}
		if e.Relation == "read_during_eval" && e.Score > 0.01 {
			t.Fatalf("read-only edge with score %v", e.Score)
		}
	}
	noRO := DefaultShape
	noRO.PReadOnly = 0
	for _, e := range Generate(noRO, newRNG(1, 0)).Edges {
		if e.Relation == "read_during_eval" {
			t.Fatal("read-only edge with p_read_only = 0")
		}
	}
}

// 0 -> 1 -> 2 with scores 0.3, 0.3; 0 -> 3 with 0.05; 3 -> 4 with 0.9.
func handWorld() World {
	return World{
		Nodes: []Node{{ID: "n0", Kind: "dataset"}, {ID: "n1", Kind: "model"}, {ID: "n2", Kind: "model"}, {ID: "n3", Kind: "model"}, {ID: "n4", Kind: "model"}},
		Edges: []Edge{{0, 1, "r", 0.3}, {1, 2, "r", 0.3}, {0, 3, "r", 0.05}, {3, 4, "r", 0.9}},
		Raw:   []int{0},
	}
}

func TestAffected(t *testing.T) {
	w := handWorld()
	if got := w.Affected(0, 0.1, Bottleneck); !reflect.DeepEqual(got, []bool{false, true, true, false, false}) {
		t.Errorf("bottleneck %v", got)
	}
	// Product: 0.3 * 0.3 = 0.09 < 0.1, so n2 is not affected.
	if got := w.Affected(0, 0.1, Product); !reflect.DeepEqual(got, []bool{false, true, false, false, false}) {
		t.Errorf("product %v", got)
	}
	if got := w.Affected(0, 0.05, Bottleneck); !reflect.DeepEqual(got, []bool{false, true, true, true, true}) {
		t.Errorf("bottleneck tau 0.05 %v", got)
	}
	if got := w.Affected(1, 0.1, Bottleneck); !reflect.DeepEqual(got, []bool{false, false, true, false, false}) {
		t.Errorf("from n1 %v", got)
	}
}

func influenceEvidence(g *lineage.Graph) (n int, scores map[string]float64) {
	scores = map[string]float64{}
	for _, e := range g.Edges {
		for _, ev := range e.Evidence {
			if ev.Type == lineage.Influence {
				n++
				scores[e.From+">"+e.To] = *ev.Score
			}
		}
	}
	return n, scores
}

func TestObserve(t *testing.T) {
	w := Generate(DefaultShape, newRNG(1, 0))
	obs := func(q Evidence) *lineage.Graph { return Observe(w, q, newRNG(1, 1), newRNG(1, 2)) }

	if n, _ := influenceEvidence(obs(Evidence{PMeasured: 0})); n != 0 {
		t.Errorf("p_measured 0: %d measurements", n)
	}
	exact := obs(Evidence{PMeasured: 1})
	_, scores := influenceEvidence(exact)
	if len(exact.Edges) != len(w.Edges) || len(scores) != len(w.Edges) {
		t.Fatalf("perfect evidence: %d edges, %d measured of %d", len(exact.Edges), len(scores), len(w.Edges))
	}
	for _, e := range w.Edges {
		if scores[w.Nodes[e.From].ID+">"+w.Nodes[e.To].ID] != e.Score {
			t.Fatalf("noise 0 but observed score differs on %v", e)
		}
	}
	if g := obs(Evidence{PMissingEdge: 1}); len(g.Edges) != 0 {
		t.Errorf("p_missing 1: %d edges", len(g.Edges))
	}
	declared := obs(Evidence{PMeasured: 1, PDeclaredOnly: 1})
	for _, e := range declared.Edges {
		if len(e.Evidence) != 1 || e.Evidence[0].Type != lineage.Declared {
			t.Fatalf("declared-only edge %+v", e)
		}
	}
	bad := obs(Evidence{PMeasured: 1, PBadSig: 1})
	for _, e := range bad.Edges {
		for _, ev := range e.Evidence {
			if ev.Type == lineage.Influence && ev.Verification != lineage.InvalidSignature {
				t.Fatalf("p_bad_sig 1 but a valid measurement: %+v", ev)
			}
		}
	}

	count := func(g *lineage.Graph, lying bool) (n int) {
		for _, e := range g.Edges {
			if e.Relation == "claimed_from" {
				n++
				hasFake := len(e.Evidence) == 2 && e.Evidence[1].Type == lineage.Influence && e.Evidence[1].Verification == lineage.SignatureValid
				if hasFake != lying {
					t.Fatalf("false edge evidence %+v (lying %v)", e.Evidence, lying)
				}
			}
		}
		return n
	}
	want := int(0.1*float64(len(w.Edges)) + 0.5)
	if n := count(obs(Evidence{PFalseEdge: 0.1}), false); n != want {
		t.Errorf("false edges %d, want %d", n, want)
	}
	if n := count(obs(Evidence{PFalseEdge: 0.1, LyingSigner: true}), true); n != want {
		t.Errorf("lying false edges %d, want %d", n, want)
	}
	if _, issues := lineage.Build(obs(DefaultEvidence)); lineage.HasErrors(issues) {
		t.Fatalf("observed graph invalid: %v", issues)
	}
}

func TestScore(t *testing.T) {
	const none = impact.Status(-1)
	truth := []bool{false, true, true, true, false, false}
	status := map[impact.Mode][]impact.Status{
		impact.ModeAncestry: {none, impact.Affected, impact.Affected, impact.Affected, impact.Affected, none},
		impact.ModeEvidence: {none, impact.Affected, impact.NeedsReview, impact.Cleared, impact.NeedsReview, impact.Cleared},
	}
	cases := map[Strategy]Counts{
		Ancestry:             {Queries: 1, GTAffected: 3, Flagged: 4, TP: 3, FP: 1, FN: 0},
		EvidenceStrict:       {Queries: 1, GTAffected: 3, Flagged: 1, TP: 1, FP: 0, FN: 2, FalseClear: 1, Review: 2},
		EvidenceConservative: {Queries: 1, GTAffected: 3, Flagged: 3, TP: 2, FP: 1, FN: 1, FalseClear: 1, Review: 2},
	}
	for s, want := range cases {
		if got := score(truth, status, s); got != want {
			t.Errorf("%s: got %+v, want %+v", s, got, want)
		}
	}
	c := Counts{TP: 3, FP: 1, FN: 1}
	if p, ok := c.Precision(); !ok || p != 0.75 {
		t.Errorf("precision %v", p)
	}
	if r, ok := c.Recall(); !ok || r != 0.75 {
		t.Errorf("recall %v", r)
	}
	if _, ok := (Counts{}).Precision(); ok {
		t.Error("precision defined with nothing flagged")
	}
	if _, ok := (Counts{}).Recall(); ok {
		t.Error("recall defined with nothing affected")
	}
	if s := spread([]float64{0.5, 1, 0}); s.Min != 0 || s.Max != 1 || s.N != 3 || round4(s.Std) != 0.4082 {
		t.Errorf("spread %+v", s)
	}
	if s := spread(nil); s.N != 0 {
		t.Errorf("empty spread %+v", s)
	}
}

func smallRun(t *testing.T) []Result {
	t.Helper()
	res, _, err := Run(Options{Seed: 1, Graphs: 3, Queries: 3})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// With perfect evidence and the bottleneck ground truth (the tool's own rule),
// evidence must be exact: this is the upper bound, by construction.
func TestUpperBoundIsExact(t *testing.T) {
	for _, r := range smallRun(t) {
		if r.Config.Group != "upper-bound" || r.GT != Bottleneck || r.Strategy == Ancestry {
			continue
		}
		p, _ := r.Total.Precision()
		rc, _ := r.Total.Recall()
		if p != 1 || rc != 1 || r.Total.FalseClear != 0 || r.Total.Review != 0 {
			t.Errorf("%s: P=%v R=%v %+v", r.Strategy, p, rc, r.Total)
		}
	}
}

func TestDeterministic(t *testing.T) {
	csvOf := func(seed uint64) string {
		res, _, err := Run(Options{Seed: seed, Graphs: 3, Queries: 3})
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := WriteResultsCSV(&b, res); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	a, b := csvOf(1), csvOf(1)
	if a != b {
		t.Fatal("two runs with the same seed differ")
	}
	if a == csvOf(2) {
		t.Fatal("different seeds give the same results")
	}
	if !strings.HasPrefix(a, "group,param,value,gt,strategy,") || strings.Count(a, "\n") != 1+len(Configs())*len(GTs)*len(Strategies) {
		t.Fatalf("unexpected CSV shape:\n%s", a[:200])
	}
}

func TestCompare(t *testing.T) {
	mk := func(s Strategy, tp, fp, fn int) Result {
		return Result{Config: Config{Group: "g", Value: "1"}, GT: Bottleneck, Strategy: s, Total: Counts{TP: tp, FP: fp, FN: fn}}
	}
	res := []Result{mk(Ancestry, 10, 10, 0), mk(EvidenceStrict, 9, 1, 1), mk(EvidenceConservative, 10, 5, 0)}
	got := map[Strategy]string{}
	for _, c := range Compare(res) {
		got[c.Strategy] = c.Verdict
	}
	if got[EvidenceStrict] != "loses recall" || got[EvidenceConservative] != "better" {
		t.Errorf("verdicts %v", got)
	}
	res[2] = mk(EvidenceConservative, 10, 10, 0)
	for _, c := range Compare(res) {
		if c.Strategy == EvidenceConservative && c.Verdict != "tie" {
			t.Errorf("equal precision and recall should tie, got %s", c.Verdict)
		}
	}
}

func TestMarkdown(t *testing.T) {
	res, tim, err := Run(Options{Seed: 1, Graphs: 2, Queries: 2, Timing: true})
	if err != nil {
		t.Fatal(err)
	}
	var b, tb bytes.Buffer
	if err := WriteMarkdown(&b, Options{Seed: 1, Graphs: 2, Queries: 2}, res, tim); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{"## Limitations", "## Upper bound (perfect evidence)", "This is a ceiling, not a result",
		"## Where evidence does not beat ancestry", "outside the threat model", "## Run time (indicative)", "go run ./cmd/origin-bench -seed 1"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if err := WriteTimingCSV(&tb, tim); err != nil || !strings.HasPrefix(tb.String(), "group,param,value,mode,") {
		t.Errorf("timing csv: %v %q", err, tb.String())
	}
}

func TestStdErrAndMarginConfigs(t *testing.T) {
	w := Generate(DefaultShape, newRNG(1, 0))
	q := DefaultEvidence
	q.ReportStdErr = true
	withSE, plain := 0, 0
	for _, e := range Observe(w, q, newRNG(1, 1), newRNG(1, 2)).Edges {
		for _, ev := range e.Evidence {
			if ev.Type != lineage.Influence {
				continue
			}
			switch {
			case ev.Verification == lineage.SignatureValid && ev.StdErr != nil && *ev.StdErr == q.NoiseSD:
				withSE++
			case ev.Verification == lineage.InvalidSignature && ev.StdErr == nil:
				plain++
			default:
				t.Fatalf("unexpected measurement %+v", ev)
			}
		}
	}
	if withSE == 0 {
		t.Fatal("no measurement carries stderr")
	}
	for _, e := range Observe(w, DefaultEvidence, newRNG(1, 1), newRNG(1, 2)).Edges {
		for _, ev := range e.Evidence {
			if ev.StdErr != nil {
				t.Fatal("stderr recorded without ReportStdErr")
			}
		}
	}

	n := 0
	for _, c := range Configs() {
		if c.Group == "clear_margin" {
			n++
			if c.ClearMargin > 0 && c.Evid.ReportStdErr {
				t.Errorf("%s mixes margin and stderr", c.Value)
			}
		}
	}
	if n != len(MarginNoise)*(len(MarginValues)+1) {
		t.Errorf("clear_margin configs %d", n)
	}
}
