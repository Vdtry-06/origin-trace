package impact

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
)

// Property tests over random lineage graphs. Each case is built from its own
// seed; a failure prints the seed and the command that runs that case alone:
//
//	go test ./pkg/impact -run TestProperty... -seed N -cases 1
var (
	propSeed  = flag.Uint64("seed", 1, "property tests: seed of the first case")
	propCases = flag.Int("cases", 400, "property tests: number of cases")
)

// forEachCase runs check on propCases random cases, seeds propSeed, propSeed+1, ...
func forEachCase(t *testing.T, check func(t *testing.T, r *rand.Rand, c *propCase) string) {
	t.Helper()
	for i := 0; i < *propCases; i++ {
		seed := *propSeed + uint64(i)
		r := rand.New(rand.NewPCG(seed, 0x6f726967))
		c := genCase(r)
		if msg := check(t, r, c); msg != "" {
			t.Fatalf("seed %d: %s\nrerun: go test ./pkg/impact -run '^%s$' -seed %d -cases 1", seed, msg, t.Name(), seed)
		}
	}
}

// propCase is a random graph with one policy-bearing source and an event on it.
type propCase struct {
	g     *lineage.Graph
	event lineage.Event
}

var (
	propTypes  = []lineage.EvidenceType{lineage.Declared, lineage.Integrity, lineage.Execution, lineage.Influence}
	propVerifs = []lineage.Verification{"", lineage.Unverified, lineage.Unsigned, lineage.SignatureValid,
		lineage.InvalidSignature, lineage.UnknownKey, lineage.RevokedKey}
	propMethods = []string{"ablation", "tracin"}
	propSigners = []string{"k1", "k2"}
)

func genCase(r *rand.Rand) *propCase {
	n := 2 + r.IntN(12)
	g := &lineage.Graph{Version: lineage.Version}
	for i := 0; i < n; i++ {
		kind := lineage.KindDataset
		if r.IntN(2) == 0 {
			kind = lineage.KindModel
		}
		a := lineage.Artifact{ID: fmt.Sprintf("N%02d", i), Kind: kind}
		if r.IntN(4) > 0 {
			a.SetDigest(fmt.Sprintf("sha256:%064x", i+1))
		}
		g.Artifacts = append(g.Artifacts, a)
	}
	// Edges only go forward, so the graph is acyclic.
	for to := 1; to < n; to++ {
		for from := 0; from < to; from++ {
			if r.Float64() < 0.35 {
				e := lineage.Edge{From: g.Artifacts[from].ID, To: g.Artifacts[to].ID, Relation: "derived_from"}
				for k := r.IntN(4); k > 0; k-- {
					e.Evidence = append(e.Evidence, genEvidence(r, g, e))
				}
				g.Edges = append(g.Edges, e)
			}
		}
	}
	g.Policies = []lineage.Policy{genPolicy(r, "N00")}
	types := []lineage.EventType{lineage.DatasetRightRevoked, lineage.DerivedRightRevoked, lineage.ArtifactRevoked}
	return &propCase{g: g, event: lineage.Event{Type: types[r.IntN(len(types))], Target: "N00"}}
}

func artifact(g *lineage.Graph, id string) lineage.Artifact {
	for _, a := range g.Artifacts {
		if a.ID == id {
			return a
		}
	}
	panic("no artifact " + id)
}

// genEvidence makes evidence that validates on e: integrity evidence commits
// to the artifacts' own digests (or is replaced by execution evidence when
// neither has one), influence evidence has a score.
func genEvidence(r *rand.Rand, g *lineage.Graph, e lineage.Edge) lineage.Evidence {
	// Influence measurements and valid signatures are drawn more often, so
	// that cleared artifacts are common enough to test.
	ev := lineage.Evidence{Type: lineage.Influence, Verification: lineage.SignatureValid}
	if k := r.IntN(5); k < len(propTypes)-1 {
		ev.Type = propTypes[k]
	}
	if r.IntN(2) == 0 {
		ev.Verification = propVerifs[r.IntN(len(propVerifs))]
	}
	if r.IntN(3) > 0 {
		ev.Signer = propSigners[r.IntN(len(propSigners))]
	}
	switch ev.Type {
	case lineage.Integrity:
		from, to := artifact(g, e.From), artifact(g, e.To)
		ev.FromDigest, ev.ToDigest = from.Digest(), to.Digest()
		if ev.FromDigest == "" && ev.ToDigest == "" {
			ev.Type = lineage.Execution
		}
	case lineage.Execution:
		if r.IntN(5) == 0 {
			ev.Outcome = lineage.OutcomeFailed
		}
	}
	// A record that names a digest-less input without a digest (by_name).
	if (ev.Type == lineage.Execution || ev.Type == lineage.Integrity) && artifact(g, e.From).Digest() == "" && r.IntN(3) == 0 {
		ev.ByName = true
	}
	switch ev.Type {
	case lineage.Influence:
		s := float64(r.IntN(101)) / 100
		ev.Score = &s
		ev.Method = propMethods[r.IntN(len(propMethods))]
		if r.IntN(3) == 0 {
			se := float64(r.IntN(11)) / 100
			ev.StdErr = &se
		}
	}
	return ev
}

func genPolicy(r *rand.Rand, source string) lineage.Policy {
	p := lineage.Policy{ID: "p", Source: source, Trigger: lineage.TriggerUse, RequireVerified: r.IntN(3) == 0}
	if r.IntN(2) == 0 {
		p.Trigger = lineage.TriggerInfluence
		p.Threshold = float64(1+r.IntN(99)) / 100
		if r.IntN(2) == 0 {
			p.ClearMargin = float64(r.IntN(11)) / 100
		}
		if r.IntN(3) == 0 {
			p.InfluenceMethods = []string{propMethods[r.IntN(len(propMethods))]}
		}
	}
	if r.IntN(2) == 0 {
		for _, t := range propTypes {
			if r.IntN(2) == 0 || (t == lineage.Influence && p.Trigger == lineage.TriggerInfluence) {
				p.AcceptEvidence = append(p.AcceptEvidence, t)
			}
		}
	}
	return p
}

// propStatuses analyses g and returns each reached artifact's status (one policy).
func propStatuses(t *testing.T, g *lineage.Graph, ev lineage.Event, mode Mode) map[string]Status {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("generated graph is invalid: %v", issues)
	}
	rep, err := Analyze(ix, ev, Options{Mode: mode})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Status{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f.Status
	}
	return out
}

func clone(t *testing.T, g *lineage.Graph) *lineage.Graph {
	t.Helper()
	c, err := g.Clone()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func countCleared(s map[string]Status) int {
	n := 0
	for _, v := range s {
		if v == Cleared {
			n++
		}
	}
	return n
}

// TestPropertyAddEvidenceNeverClearsAffected: adding evidence to an edge never
// turns an affected artifact into a cleared one.
func TestPropertyAddEvidenceNeverClearsAffected(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		if len(c.g.Edges) == 0 {
			return ""
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		g := clone(t, c.g)
		i := r.IntN(len(g.Edges))
		ev := genEvidence(r, g, g.Edges[i])
		g.Edges[i].Evidence = append(g.Edges[i].Evidence, ev)
		after := propStatuses(t, g, c.event, ModeEvidence)
		for id, s := range before {
			if s == Affected && after[id] == Cleared {
				return fmt.Sprintf("adding %+v to %s turned %s from affected to cleared", ev, g.Edges[i].Key(), id)
			}
		}
		return ""
	})
}

// TestPropertyRemoveNonInfluenceEvidenceNeverAddsCleared: removing one piece
// of evidence that is not an influence measurement never increases the number
// of cleared artifacts. (Removing an influence measurement may: see
// TestRemovingHighestMeasurementMayClear. So may removing the last by_name
// record of an edge, which lifts the by-name cap: see
// TestRemovingByNameRecordMayClear.)
func TestPropertyRemoveNonInfluenceEvidenceNeverAddsCleared(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		type pos struct{ e, v int }
		var cands []pos
		for i, e := range c.g.Edges {
			for j, ev := range e.Evidence {
				if ev.Type != lineage.Influence && !ev.ByName {
					cands = append(cands, pos{i, j})
				}
			}
		}
		if len(cands) == 0 {
			return ""
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		g := clone(t, c.g)
		p := cands[r.IntN(len(cands))]
		evs := g.Edges[p.e].Evidence
		removed := evs[p.v]
		g.Edges[p.e].Evidence = append(evs[:p.v:p.v], evs[p.v+1:]...)
		after := propStatuses(t, g, c.event, ModeEvidence)
		if countCleared(after) > countCleared(before) {
			return fmt.Sprintf("removing %+v from %s: cleared %d -> %d", removed, g.Edges[p.e].Key(), countCleared(before), countCleared(after))
		}
		return ""
	})
}

// TestPropertyRemoveAllEvidenceOfEdgeNeverAddsCleared: removing every piece
// of evidence of one edge never increases the number of cleared artifacts.
func TestPropertyRemoveAllEvidenceOfEdgeNeverAddsCleared(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		if len(c.g.Edges) == 0 {
			return ""
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		g := clone(t, c.g)
		i := r.IntN(len(g.Edges))
		g.Edges[i].Evidence = nil
		after := propStatuses(t, g, c.event, ModeEvidence)
		if countCleared(after) > countCleared(before) {
			return fmt.Sprintf("emptying %s: cleared %d -> %d", g.Edges[i].Key(), countCleared(before), countCleared(after))
		}
		return ""
	})
}

// TestPropertyInvalidSignatureIsInert: evidence whose verification is
// invalid_signature changes no status, whatever its type and content. For a
// key_revoked event (#33) the same holds for every failed check
// (invalid_signature, unknown_key, unsigned), also when the evidence names
// the revoked key as its signer: that name is only a claim. One exception
// (final review of #78): an invalid record that names the input without a
// digest may turn cleared into needs_review, and nothing else. Since v0.27.2
// an invalid measurement may do the same: a measurement that failed its check
// keeps the edge from clearing (docs/properties.md).
func TestPropertyInvalidSignatureIsInert(t *testing.T) {
	keyCases := 0
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		if len(c.g.Edges) == 0 {
			return ""
		}
		failed := []lineage.Verification{lineage.InvalidSignature}
		if r.IntN(3) == 0 {
			c.event = lineage.Event{Type: lineage.KeyRevoked, Target: propSigners[r.IntN(len(propSigners))]}
			failed = append(failed, lineage.UnknownKey, lineage.Unsigned)
			keyCases++
		}
		before := propStatuses(t, c.g, c.event, ModeEvidence)
		g := clone(t, c.g)
		capping := false // an invalid record with by_name, or an invalid measurement, was added
		for k := 1 + r.IntN(3); k > 0; k-- {
			i := r.IntN(len(g.Edges))
			ev := genEvidence(r, g, g.Edges[i])
			ev.Verification = failed[r.IntN(len(failed))]
			if ev.Verification == lineage.InvalidSignature && (ev.ByName || ev.Type == lineage.Influence) {
				capping = true
			}
			if c.event.Type == lineage.KeyRevoked && r.IntN(2) == 0 {
				ev.Signer = c.event.Target
			}
			g.Edges[i].Evidence = append(g.Edges[i].Evidence, ev)
		}
		after := propStatuses(t, g, c.event, ModeEvidence)
		if len(after) != len(before) {
			return fmt.Sprintf("%s: reached %d artifacts, %d with failed evidence added", c.event.Type, len(before), len(after))
		}
		for id, s := range before {
			if after[id] != s && !(capping && s == Cleared && after[id] == NeedsReview) {
				return fmt.Sprintf("%s: %s: %s -> %s after adding failed evidence", c.event.Type, id, s, after[id])
			}
		}
		return ""
	})
	if *propCases >= 100 && keyCases == 0 {
		t.Error("no key_revoked case was generated")
	}
}

// TestPropertyAncestryCoversEvidence: every artifact the evidence mode flags
// (affected or needs_review) is affected in ancestry mode.
func TestPropertyAncestryCoversEvidence(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *rand.Rand, c *propCase) string {
		ev := propStatuses(t, c.g, c.event, ModeEvidence)
		anc := propStatuses(t, c.g, c.event, ModeAncestry)
		for id, s := range ev {
			if s != Cleared && anc[id] != Affected {
				return fmt.Sprintf("%s is %s in evidence mode but %v in ancestry mode", id, s, anc[id])
			}
		}
		return ""
	})
}

// TestRemovingHighestMeasurementMayClear documents a counterexample to "removing
// evidence never adds a cleared artifact": with an influence trigger, the
// highest accepted measurement decides, so removing it lets a lower one decide.
// That is by design: the decision rests on the measurements that are recorded.
func TestRemovingHighestMeasurementMayClear(t *testing.T) {
	hi, lo := 0.9, 0.01
	g := &lineage.Graph{Version: lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "D", Kind: "dataset"}, {ID: "M", Kind: "model"}},
		Edges: []lineage.Edge{{From: "D", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{
			{Type: lineage.Influence, Score: &hi, Method: "ablation"},
			{Type: lineage.Influence, Score: &lo, Method: "ablation"},
		}}},
		Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5}},
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}
	if s := propStatuses(t, g, ev, ModeEvidence)["M"]; s != Affected {
		t.Fatalf("with both measurements: %s, want affected", s)
	}
	// Under require_verified the 0.9 measurement does not count, and still
	// has a say: needs_review, not cleared (doubt).
	g.Edges[0].Evidence[1].Verification = lineage.SignatureValid
	g.Policies[0].RequireVerified = true
	if s := propStatuses(t, g, ev, ModeEvidence)["M"]; s != NeedsReview {
		t.Fatalf("with both, require_verified: %s, want needs_review", s)
	}
	g.Edges[0].Evidence = g.Edges[0].Evidence[1:]
	if s := propStatuses(t, g, ev, ModeEvidence)["M"]; s != Cleared {
		t.Fatalf("without the 0.9 measurement: %s, want cleared", s)
	}
}
