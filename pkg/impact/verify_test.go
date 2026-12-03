package impact

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// trustRoot builds a root with key "ci" in the given status. Only the public
// key is used; the private key is discarded.
func trustRoot(t *testing.T, status, revokedAt string) *trust.Root {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	k := map[string]string{"keyid": "ci", "algorithm": "ed25519", "status": status,
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	if revokedAt != "" {
		k["revoked_at"] = revokedAt
	}
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{k}})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// chain: S -> A (valid execution by ci), S -> B (unverified execution),
// S -> C (declared only), S -> D (valid, claimed after revocation), S -> E
// (valid, no claimed_at).
func verifyGraph(t *testing.T, requireVerified bool) *lineage.Index {
	t.Helper()
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}, {ID: "B"}, {ID: "C"}, {ID: "D"}, {ID: "E"}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid, ClaimedAt: "2026-10-01T00:00:00Z"}}},
			{From: "S", To: "B", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Signer: "ci", Verification: lineage.Unverified}}},
			{From: "S", To: "C", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared}}},
			{From: "S", To: "D", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid, ClaimedAt: "2026-11-05T00:00:00Z"}}},
			{From: "S", To: "E", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Signer: "ci", Verification: lineage.SignatureValid},
				{Type: lineage.Declared}}},
		},
		Policies: []lineage.Policy{{ID: "p", Source: "S", Trigger: lineage.TriggerUse, RequireVerified: requireVerified}},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	return ix
}

func analyze(t *testing.T, ix *lineage.Index, ev lineage.Event, root *trust.Root) *Report {
	t.Helper()
	rep, err := Analyze(ix, ev, Options{Trust: root})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func reason(r PolicyResult, id string) string {
	for _, f := range r.Findings {
		if f.Artifact == id {
			return f.Reason()
		}
	}
	return ""
}

func TestRequireVerified(t *testing.T) {
	rights := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}

	// Without require_verified, stored verification does not matter.
	rep := analyze(t, verifyGraph(t, false), rights, nil)
	check(t, statuses(rep.Results[0]), map[string]Status{"A": Affected, "B": Affected, "C": Affected, "D": Affected, "E": Affected})

	// With it, only valid evidence counts; unsigned declared evidence too is excluded.
	rep = analyze(t, verifyGraph(t, true), rights, nil)
	r := rep.Results[0]
	check(t, statuses(r), map[string]Status{"A": Affected, "B": NeedsReview, "C": NeedsReview, "D": Affected, "E": Affected})
	if got := reason(r, "B"); !strings.Contains(got, "execution:unverified") {
		t.Errorf("B reason %q", got)
	}
	if got := reason(r, "C"); !strings.Contains(got, "declared:unverified") {
		t.Errorf("C reason %q", got)
	}
}

func TestTrustRootOnlyDowngrades(t *testing.T) {
	rights := lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}

	// ci now revoked: its valid evidence counts as revoked_key.
	rep := analyze(t, verifyGraph(t, true), rights, trustRoot(t, "revoked", "2026-11-01T00:00:00Z"))
	r := rep.Results[0]
	check(t, statuses(r), map[string]Status{"A": NeedsReview, "B": NeedsReview, "C": NeedsReview, "D": NeedsReview, "E": NeedsReview})
	if got := reason(r, "A"); !strings.Contains(got, "execution:revoked_key") {
		t.Errorf("A reason %q", got)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "downgrade only") {
		t.Errorf("notes %v", rep.Notes)
	}

	// ci trusted: unverified evidence on B is NOT upgraded.
	rep = analyze(t, verifyGraph(t, true), rights, trustRoot(t, "trusted", ""))
	check(t, statuses(rep.Results[0]), map[string]Status{"A": Affected, "B": NeedsReview, "C": NeedsReview, "D": Affected, "E": Affected})
}

func TestKeyRevokedBeforeAfter(t *testing.T) {
	ev := lineage.Event{Type: lineage.KeyRevoked, Target: "ci"}

	rep := analyze(t, verifyGraph(t, false), ev, trustRoot(t, "revoked", "2026-11-01T00:00:00Z"))
	r := rep.Results[0]
	check(t, statuses(r), map[string]Status{"A": NeedsReview, "B": NeedsReview, "D": NeedsReview, "E": NeedsReview})
	want := map[string]string{
		"A": "[execution] claimed before revocation",
		"D": "[execution] claimed after revocation",
		"E": "[execution] no claimed_at, assumed after revocation",
	}
	for id, w := range want {
		if got := reason(r, id); !strings.Contains(got, w) {
			t.Errorf("%s: reason %q, want %q", id, got, w)
		}
	}
	if got := reason(r, "E"); !strings.Contains(got, "remaining [declared]") {
		t.Errorf("E reason %q", got)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "self-reported and unverified") {
		t.Errorf("notes %v", rep.Notes)
	}

	// The trust root does not list ci as revoked: no time comparison.
	rep = analyze(t, verifyGraph(t, false), ev, trustRoot(t, "trusted", ""))
	if got := reason(rep.Results[0], "A"); strings.Contains(got, "claimed") {
		t.Errorf("unexpected time note %q", got)
	}
	if !strings.Contains(strings.Join(rep.Notes, "\n"), "does not list ci as revoked") {
		t.Errorf("notes %v", rep.Notes)
	}

	// No trust root: behaviour unchanged from v0.2.
	rep = analyze(t, verifyGraph(t, false), ev, nil)
	if got := reason(rep.Results[0], "D"); got != "evidence [execution] signed by revoked key ci; remaining [] — re-verify" {
		t.Errorf("reason %q", got)
	}
}

func TestClearedNoteMarksUnverifiedInfluence(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	influence := func(s float64, v lineage.Verification) lineage.Evidence {
		return lineage.Evidence{Type: lineage.Influence, Score: score(s), Signer: "ci", Verification: v}
	}
	p := lineage.Policy{ID: "consent", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.05}
	cases := []struct {
		name     string
		evidence []lineage.Evidence
		root     *trust.Root
		want     string
	}{
		{"valid measurement", []lineage.Evidence{influence(0.01, lineage.SignatureValid)}, nil,
			"influence 0.01 < threshold 0.05"},
		{"unverified measurement", []lineage.Evidence{influence(0.01, lineage.Unverified)}, nil,
			"influence 0.01 < threshold 0.05 (unverified)"},
		{"no recorded verification", []lineage.Evidence{{Type: lineage.Influence, Score: score(0)}}, nil,
			"influence 0 < threshold 0.05 (unverified)"},
		{"decisive is the highest score", []lineage.Evidence{influence(0.01, lineage.SignatureValid), influence(0.02, lineage.UnknownKey)}, nil,
			"influence 0.02 < threshold 0.05 (unverified)"},
		{"tie prefers the valid one", []lineage.Evidence{influence(0.02, lineage.Unverified), influence(0.02, lineage.SignatureValid)}, nil,
			"influence 0.02 < threshold 0.05"},
		{"valid but signer now revoked", []lineage.Evidence{influence(0.01, lineage.SignatureValid)},
			trustRoot(t, "revoked", "2026-11-01T00:00:00Z"), "influence 0.01 < threshold 0.05 (unverified)"},
	}
	for _, c := range cases {
		g := &lineage.Graph{
			Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "X"}},
			Edges:     []lineage.Edge{{From: "S", To: "X", Relation: "r", Evidence: c.evidence}},
			Policies:  []lineage.Policy{p},
		}
		ix, issues := lineage.Build(g)
		if lineage.HasErrors(issues) {
			t.Fatal(issues)
		}
		rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, c.root)
		r := rep.Results[0]
		if statuses(r)["X"] != Cleared || reason(r, "X") != c.want {
			t.Errorf("%s: %s %q, want cleared %q", c.name, statuses(r)["X"], reason(r, "X"), c.want)
		}
	}

	// Affected verdicts are not annotated.
	g := &lineage.Graph{
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "X"}},
		Edges:     []lineage.Edge{{From: "S", To: "X", Relation: "r", Evidence: []lineage.Evidence{influence(0.5, lineage.Unverified)}}},
		Policies:  []lineage.Policy{p},
	}
	ix, _ := lineage.Build(g)
	rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	if got := reason(rep.Results[0], "X"); strings.Contains(got, "unverified") {
		t.Errorf("affected note annotated: %q", got)
	}
}

func TestInvalidSignatureNeverCounts(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	bad := lineage.InvalidSignature
	g := &lineage.Graph{
		Version:   lineage.Version,
		Artifacts: []lineage.Artifact{{ID: "S"}, {ID: "A"}, {ID: "B"}, {ID: "C"}, {ID: "E"}},
		Edges: []lineage.Edge{
			{From: "S", To: "A", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Declared, Verification: bad}}},
			{From: "S", To: "B", Relation: "r", Evidence: []lineage.Evidence{{Type: lineage.Execution, Signer: "k", Verification: bad}}},
			// A tampered high score next to a valid low one: the valid one decides.
			{From: "S", To: "C", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Influence, Score: score(0.91), Method: "m", Verification: bad},
				{Type: lineage.Influence, Score: score(0.01), Method: "m", Verification: lineage.SignatureValid}}},
			{From: "S", To: "E", Relation: "r", Evidence: []lineage.Evidence{
				{Type: lineage.Execution, Signer: "k", Verification: bad}, {Type: lineage.Declared}}},
		},
		Policies: []lineage.Policy{
			{ID: "use", Source: "S", Trigger: lineage.TriggerUse},
			{ID: "infl", Source: "S", Trigger: lineage.TriggerInfluence, Threshold: 0.05},
		},
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep := analyze(t, ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "S"}, nil)
	use, infl := rep.Results[0], rep.Results[1]
	check(t, statuses(use), map[string]Status{"A": NeedsReview, "B": NeedsReview, "C": Affected, "E": Affected})
	for _, id := range []string{"A", "B"} {
		if got := reason(use, id); got != "no valid evidence; evidence with invalid signature ignored ["+map[string]string{"A": "declared", "B": "execution"}[id]+"]" {
			t.Errorf("use %s reason %q", id, got)
		}
	}
	if got := reason(use, "E"); got != "use trigger; backed by [declared]; evidence with invalid signature ignored [execution]" {
		t.Errorf("use E reason %q", got)
	}
	check(t, statuses(infl), map[string]Status{"A": NeedsReview, "B": NeedsReview, "C": Cleared, "E": NeedsReview})
	if got := reason(infl, "C"); got != "influence 0.01 < threshold 0.05; evidence with invalid signature ignored [influence]" {
		t.Errorf("infl C reason %q", got)
	}

	// key_revoked does not count evidence whose signature failed to verify,
	// even when it names the key (#33): B and E are not reached, and the
	// report says how much was left out.
	rep = analyze(t, ix, lineage.Event{Type: lineage.KeyRevoked, Target: "k"}, nil)
	if n := len(rep.Results[0].Findings); n != 0 {
		t.Errorf("key_revoked: %d findings from invalid evidence", n)
	}
	want := "2 evidence on 2 edges name k as signer but failed signature verification (invalid_signature 2); not counted"
	if !slices.Contains(rep.Notes, want) {
		t.Errorf("key_revoked notes %q, want %q", rep.Notes, want)
	}
}
