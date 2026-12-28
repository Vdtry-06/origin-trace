package lineage

import (
	"math/rand/v2"
	"reflect"
	"testing"
)

// evidenceKinds: records that differ from the first in one field each, so a
// comparison that leaves a field out loses one of them.
func evidenceKinds() []Evidence {
	f := func(x float64) *float64 { return &x }
	base := Evidence{Type: Influence, Ref: "r", Signer: "k", Verification: SignatureValid, ClaimedAt: "2026-11-20T09:00:00Z",
		Score: f(0.1), Method: "m", StdErr: f(0.01), Source: "r.json", SourceDigest: digestOf("a")}
	out := []Evidence{base}
	for _, change := range []func(*Evidence){
		func(e *Evidence) { e.Type = Execution },
		func(e *Evidence) { e.Ref = "other" },
		func(e *Evidence) { e.Signer = "k2" },
		func(e *Evidence) { e.Builder = "b" },
		func(e *Evidence) { e.Verification = InvalidSignature },
		func(e *Evidence) { e.Verification = Unverified },
		func(e *Evidence) { e.ClaimedAt = "" },
		func(e *Evidence) { e.Outcome = "failed" },
		func(e *Evidence) { e.ByName = true },
		func(e *Evidence) { e.Checks = &Checks{Signature: CheckValid, Identity: CheckTrusted} },
		func(e *Evidence) { e.SignedAt = "2026-11-20T09:00:00Z" },
		func(e *Evidence) { e.FromDigest = digestOf("a") },
		func(e *Evidence) { e.ToDigest = digestOf("a") },
		func(e *Evidence) { e.Score = f(0.9) },
		func(e *Evidence) { e.Method = "m2" },
		func(e *Evidence) { e.StdErr = nil },
		func(e *Evidence) { e.Source = "copy.json" },
		func(e *Evidence) { e.SourceDigest = digestOf("b") },
	} {
		ev := base
		change(&ev)
		out = append(out, ev)
	}
	return out
}

// TestPropertyAddEvidenceIsASet: evidence that differs in any field stays
// side by side, equal evidence is stored once, and neither the order nor
// how the evidence is spread over edges that are joined matters.
func TestPropertyAddEvidenceIsASet(t *testing.T) {
	kinds := evidenceKinds()
	marshal := func(evs []Evidence) string {
		g := &Graph{Version: Version, Edges: []Edge{{From: "a", To: "b", Relation: "r", Evidence: evs}}}
		b, err := Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	all := Edge{}
	for _, ev := range kinds {
		if !AddEvidence(&all, ev) {
			t.Errorf("left out: %+v", ev)
		}
	}
	for _, ev := range evidenceKinds() { // equal values behind other pointers
		if AddEvidence(&all, ev) {
			t.Errorf("added twice: %+v", ev)
		}
	}
	if len(all.Evidence) != len(kinds) {
		t.Fatalf("%d records kept of %d", len(all.Evidence), len(kinds))
	}
	for seed := uint64(1); seed <= 300; seed++ {
		r := rand.New(rand.NewPCG(seed, 27))
		var pick []Evidence
		for range 1 + r.IntN(8) {
			pick = append(pick, kinds[r.IntN(len(kinds))])
		}
		var want string
		for k := range 6 {
			r.Shuffle(len(pick), func(i, j int) { pick[i], pick[j] = pick[j], pick[i] })
			parts := make([]Edge, 1+r.IntN(3))
			for _, ev := range pick {
				AddEvidence(&parts[r.IntN(len(parts))], ev)
			}
			joined := Edge{}
			for _, p := range parts {
				for _, ev := range p.Evidence {
					AddEvidence(&joined, ev)
				}
			}
			if got := marshal(joined.Evidence); k == 0 {
				want = got
			} else if got != want {
				t.Fatalf("seed %d: the order or the grouping changes the edge:\n%s\nvs\n%s", seed, want, got)
			}
		}
	}
}

// TestAddEvidenceOpenLineage: an edge keeps one OpenLineage record for each
// run, and never merges one with a signed record that has its ref.
func TestAddEvidenceOpenLineage(t *testing.T) {
	run := func(at string, ds ...string) Evidence {
		return Evidence{Type: Execution, Ref: "run", Verification: Unsigned, ClaimedAt: at, FromDatasets: ds}
	}
	e := Edge{}
	AddEvidence(&e, run("2026-11-20T09:00:00Z", "a"))
	AddEvidence(&e, run("2026-11-21T09:00:00Z", "b"))
	if len(e.Evidence) != 1 || e.Evidence[0].ClaimedAt != "2026-11-21T09:00:00Z" || len(e.Evidence[0].FromDatasets) != 2 {
		t.Fatalf("one run: %+v", e.Evidence)
	}
	AddEvidence(&e, execEv("run", SignatureValid))
	if len(e.Evidence) != 2 {
		t.Fatalf("a signed record with the run's ref: %+v", e.Evidence)
	}
}

// TestPropertyJoinRechecks: a recheck is not part of what makes two copies
// of a record the same. A copy without one changes nothing, two that agree
// stay, two that differ are unverified until the next check, every signer
// found is kept, and the order does not matter.
func TestPropertyJoinRechecks(t *testing.T) {
	checks := &Checks{Signature: CheckValid, Identity: CheckTrusted}
	kinds := []*Recheck{nil}
	for _, signers := range [][]string{nil, {"k1"}, {"k1", "k2"}} {
		for _, c := range []Recheck{
			{Verification: SignatureValid, Signer: "k1"}, {Verification: SignatureValid, Signer: "k2"},
			{Verification: SignatureValid, Signer: "k1", Checks: checks, SignedAt: "2026-11-20T09:00:00Z"},
			{Verification: Unsigned}, {Verification: Unverified}, {Verification: InvalidSignature},
		} {
			c.Signers = signers
			kinds = append(kinds, &c)
		}
	}
	base := evidenceKinds()[0]
	base.Verification, base.Signer = Unverified, "k1"
	join := func(cs ...*Recheck) *Recheck {
		e := Edge{}
		for _, c := range cs {
			ev := base
			ev.Recheck = c
			AddEvidence(&e, ev)
		}
		if len(e.Evidence) != 1 {
			t.Fatalf("%d records, want 1", len(e.Evidence))
		}
		return e.Evidence[0].Recheck
	}
	same := func(a, b *Recheck) bool {
		return (a == nil) == (b == nil) && (a == nil || a.Verification == b.Verification && a.Signer == b.Signer && a.SignedAt == b.SignedAt &&
			(a.Checks == nil) == (b.Checks == nil))
	}
	for _, x := range kinds {
		if got := join(x, nil); !reflect.DeepEqual(got, x) || !reflect.DeepEqual(join(nil, x), x) {
			t.Errorf("a copy without a recheck changes %+v to %+v", x, got)
		}
		for _, y := range kinds {
			got := join(x, y)
			switch {
			case x == nil || y == nil:
			case same(x, y) && !same(got, x):
				t.Errorf("%+v and %+v agree, joined %+v", x, y, got)
			case !same(x, y) && (got.Verification != Unverified || got.Signer != "" || got.Checks != nil || got.SignedAt != ""):
				t.Errorf("%+v and %+v differ, joined %+v", x, y, got)
			case !reflect.DeepEqual(got.Signers, SortedSigners(x.Signers, y.Signers)):
				t.Errorf("%+v and %+v: signers %v", x, y, got.Signers)
			}
			for _, z := range kinds {
				if a, b := join(x, y, z), join(z, y, x); !reflect.DeepEqual(a, b) || !reflect.DeepEqual(a, join(y, x, z)) {
					t.Errorf("the order matters for %+v, %+v, %+v", x, y, z)
				}
			}
		}
	}
}

// TestRecheckValidated: Build checks a recheck as it checks the fields of
// the evidence.
func TestRecheckValidated(t *testing.T) {
	for _, tc := range []struct {
		c  Recheck
		ok bool
	}{
		{Recheck{Verification: SignatureValid, Signer: "k", Signers: []string{"k"}}, true},
		{Recheck{}, false},
		{Recheck{Verification: "certified"}, false},
		{Recheck{Verification: SignatureValid, SignedAt: "yesterday"}, false},
		{Recheck{Verification: ValidAtSigningRevokedNow}, false},
		{Recheck{Verification: Unsigned, Signers: []string{""}}, false},
	} {
		g := &Graph{Version: Version, Artifacts: []Artifact{{ID: "a"}, {ID: "b"}},
			Edges: []Edge{{From: "a", To: "b", Relation: "r", Evidence: []Evidence{{Type: Execution, Ref: "x", Verification: Unverified, Recheck: &tc.c}}}}}
		if _, issues := Build(g); HasErrors(issues) == tc.ok {
			t.Errorf("%+v: %v", tc.c, issues)
		}
	}
}
