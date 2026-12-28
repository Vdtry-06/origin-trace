package impact

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// scopeRoots returns a trust root that trusts keys k1 and k2 with the given
// scopes (nil: none), and the same root without scopes.
func scopeRoots(t *testing.T, scopes map[string]map[string]any) (scoped, plain *trust.Root) {
	t.Helper()
	build := func(withScopes bool) *trust.Root {
		var keys []map[string]any
		for _, id := range propSigners {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			der, _ := x509.MarshalPKIXPublicKey(pub)
			k := map[string]any{"keyid": id, "algorithm": "ed25519", "status": "trusted",
				"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
			if s := scopes[id]; withScopes && s != nil {
				k["scope"] = s
			}
			keys = append(keys, k)
		}
		b, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": keys})
		r, err := trust.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	return build(true), build(false)
}

func genScope(r *mrand.Rand) map[string]any {
	if r.IntN(3) == 0 {
		return nil
	}
	s := map[string]any{}
	if r.IntN(2) == 0 {
		var ts []string
		for _, typ := range []string{"execution", "integrity", "influence"} {
			if r.IntN(2) == 0 {
				ts = append(ts, typ)
			}
		}
		if len(ts) > 0 {
			s["evidence"] = ts
		}
	}
	if r.IntN(2) == 0 {
		s["builders"] = []string{"b1"}
	}
	if r.IntN(2) == 0 {
		s["methods"] = []string{propMethods[r.IntN(len(propMethods))]}
	}
	if len(s) == 0 {
		s["methods"] = []string{propMethods[0]}
	}
	return s
}

func statusesWith(t *testing.T, g *lineage.Graph, ev lineage.Event, root *trust.Root) map[string]Status {
	t.Helper()
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatalf("generated graph is invalid: %v", issues)
	}
	rep, err := Analyze(ix, ev, Options{Mode: ModeEvidence, Trust: root})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Status{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f.Status
	}
	return out
}

// TestPropertyScopesOnlyDowngrade: on the same graph, a trust root with
// scopes never clears more than the same root without them, and never turns
// a needs_review (or affected) artifact into a cleared one. No exception:
// under require_verified an out_of_scope measurement that would keep an
// edge from clearing still does. Half the policies require verified
// evidence, where scopes matter most.
func TestPropertyScopesOnlyDowngrade(t *testing.T) {
	forEachCase(t, func(t *testing.T, r *mrand.Rand, c *propCase) string {
		if r.IntN(2) == 0 {
			c.g.Policies[0].RequireVerified = true
		}
		for i := range c.g.Edges {
			for j := range c.g.Edges[i].Evidence {
				if ev := &c.g.Edges[i].Evidence[j]; ev.Type == lineage.Execution && r.IntN(2) == 0 {
					ev.Builder = []string{"b1", "b2"}[r.IntN(2)]
				}
			}
		}
		scopes := map[string]map[string]any{"k1": genScope(r), "k2": genScope(r)}
		scoped, plain := scopeRoots(t, scopes)
		before := statusesWith(t, c.g, c.event, plain)
		after := statusesWith(t, c.g, c.event, scoped)
		if countCleared(after) > countCleared(before) {
			return fmt.Sprintf("scopes %v: cleared %d -> %d", scopes, countCleared(before), countCleared(after))
		}
		for id, s := range after {
			if s == Cleared && before[id] != Cleared {
				return fmt.Sprintf("scopes %v: %s %s -> cleared", scopes, id, before[id])
			}
		}
		return ""
	})
}

// Under require_verified, an influence measurement signed outside its
// signer's scope never decides, but keeps the edge from clearing when it
// (with its margin) reaches the threshold. Without require_verified it
// counts, like an unsigned measurement.
func TestOutOfScopeMeasurementBlocksClear(t *testing.T) {
	hi, lo, near, se := 0.9, 0.1, 0.45, 0.05
	graph := func(rv bool, other *float64, stderr *float64) *lineage.Graph {
		return &lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "A", Kind: lineage.KindDataset}, {ID: "B", Kind: lineage.KindModel}},
			Edges: []lineage.Edge{{From: "A", To: "B", Relation: "derived_from", Evidence: []lineage.Evidence{
				{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k1", Method: "tracin", Score: other, StdErr: stderr},
				{Type: lineage.Influence, Verification: lineage.SignatureValid, Signer: "k2", Method: "tracin", Score: &lo}}}},
			Policies: []lineage.Policy{{ID: "p", Source: "A", Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: rv}}}
	}
	ev := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "A"}
	scoped, plain := scopeRoots(t, map[string]map[string]any{"k1": {"methods": []string{"ablation"}}})
	note := func(g *lineage.Graph, root *trust.Root) (Status, string) {
		ix, _ := lineage.Build(g)
		rep, err := Analyze(ix, ev, Options{Mode: ModeEvidence, Trust: root})
		if err != nil {
			t.Fatal(err)
		}
		f := rep.Results[0].Findings[0]
		p := f.Path()
		return f.Status, p[len(p)-1].Note
	}
	if s, _ := note(graph(true, &hi, nil), plain); s != Affected {
		t.Fatalf("unscoped: %s", s)
	}
	s, n := note(graph(true, &hi, nil), scoped)
	if s != NeedsReview || n != "influence 0.1 < threshold 0.5, but a measurement of 0.9 out of its signer's scope (k1 is trusted for methods ablation, not tracin) keeps it from clearing" {
		t.Fatalf("scoped: %s %q", s, n)
	}
	// Too close to clear, with its stderr: it blocks too.
	if s, _ := note(graph(true, &near, &se), scoped); s != NeedsReview {
		t.Fatalf("close: %s", s)
	}
	// Below the threshold with its margin it agrees, but it was checked and
	// does not count as valid: in doubt.
	if s, n := note(graph(true, &lo, nil), scoped); s != NeedsReview || !strings.HasSuffix(n, "leaves it in doubt") {
		t.Fatalf("low: %s %q", s, n)
	}
	if s, _ := note(graph(true, &lo, nil), plain); s != Cleared {
		t.Fatalf("low, unscoped: %s", s)
	}
	// Without require_verified it counts, as an unsigned one would.
	if s, _ := note(graph(false, &hi, nil), scoped); s != Affected {
		t.Fatalf("not require_verified: %s", s)
	}
}

// A record signed before a rotation by a key whose scope does not cover it
// is never counted as valid, even under a policy that accepts signatures
// made before a rotation: import and origin-trace-keyless now record it
// out_of_scope, and a graph that still says valid_at_signing_revoked_now
// is read as out_of_scope with -trust. The result is needs_review, never
// affected.
func TestRevokedOutOfScopeNotAffected(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	doc, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": []map[string]any{
		{"keyid": "k", "algorithm": "ed25519", "status": "revoked", "revoked_at": "2026-12-02T00:00:00Z", "revocation_reason": "rotated",
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "scope": map[string]any{"evidence": []string{"influence"}}}}})
	root, err := trust.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		v    lineage.Verification
	}{{"recorded out_of_scope", lineage.OutOfScope}, {"recorded valid_at_signing_revoked_now", lineage.ValidAtSigningRevokedNow}} {
		evs := []lineage.Evidence{
			{Type: lineage.Execution, Verification: c.v, Signer: "k", SignedAt: "2026-12-01T00:00:00Z", Builder: "https://ci/b",
				Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}}}
		g := &lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "D", Kind: lineage.KindDataset}, {ID: "M", Kind: lineage.KindModel}},
			Edges:     []lineage.Edge{{From: "D", To: "M", Relation: "trained_on", Evidence: evs}},
			Policies: []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerUse, RequireVerified: true, AcceptSignedBeforeRevocation: true,
				AcceptEvidence: []lineage.EvidenceType{lineage.Execution}}}}
		if st := statusesWith(t, g, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, root); st["M"] != NeedsReview {
			t.Errorf("%s: M is %s", c.name, st["M"])
		}
	}
}

// Under require_verified a measurement that does not count blocks a clear
// when its score and margin reach the threshold, whatever its status
// (#119): it never makes the edge affected.
func TestUncountedMeasurementBlocksClear(t *testing.T) {
	lo, hi := 0.1, 0.9
	for _, c := range []struct {
		v    lineage.Verification
		want Status
		note string
	}{
		{lineage.RevokedKey, NeedsReview, "influence 0.1 < threshold 0.5, but a measurement of 0.9 signed by k2, revoked keeps it from clearing"},
		{lineage.Unsigned, NeedsReview, "influence 0.1 < threshold 0.5, but a measurement of 0.9 (unsigned) keeps it from clearing"},
		{lineage.Unverified, NeedsReview, "influence 0.1 < threshold 0.5, but a measurement of 0.9 (unverified) keeps it from clearing"},
		{lineage.InvalidSignature, NeedsReview, "influence 0.1 < threshold 0.5, but a measurement of 0.9 (invalid_signature) keeps it from clearing"},
	} {
		e := lineage.Edge{From: "D", To: "M", Relation: "trained_on", Evidence: []lineage.Evidence{
			{Type: lineage.Influence, Method: "m", Score: &lo, Verification: lineage.SignatureValid, Signer: "k1"},
			{Type: lineage.Influence, Method: "m", Score: &hi, Verification: c.v, Signer: "k2"}}}
		g := &lineage.Graph{Version: lineage.Version,
			Artifacts: []lineage.Artifact{{ID: "D", Kind: lineage.KindDataset}, {ID: "M", Kind: lineage.KindModel}},
			Edges:     []lineage.Edge{e},
			Policies:  []lineage.Policy{{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true}}}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		s, note := verdict(ix, e, g.Policies[0], Options{Mode: ModeEvidence})
		if s != c.want || !strings.HasPrefix(note, c.note) {
			t.Errorf("%s: %s (%s)", c.v, s, note)
		}
	}
}
