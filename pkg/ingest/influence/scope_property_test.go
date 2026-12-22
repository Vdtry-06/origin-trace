package influence

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/impact"
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

var (
	envelopeCases = flag.Int("envelope-cases", 400, "cases of TestPropertyScopesOnlyDowngradeImport (20000 by hand)")
	envelopeSeed  = flag.Uint64("envelope-seed", 0, "run only this case of TestPropertyScopesOnlyDowngradeImport")
)

// A signature in a generated envelope, by what it verifies as under the
// scoped root.
type sigKind int

const (
	sigValid sigKind = iota
	sigRotated
	sigCompromised
	sigOutOfScope
	sigInvalid
	sigUnknown
	sigKinds
)

var sigKindNames = [...]string{"valid", "revoked rotated", "revoked compromised", "out_of_scope", "invalid", "unknown"}

// envKeys: one key per kind (unknown is not in the root), each with the
// scope that gives it its kind under the scoped root.
type envKeys struct {
	priv [sigKinds]ed25519.PrivateKey
}

func newEnvKeys(r *mrand.Rand) envKeys {
	var k envKeys
	for i := range k.priv {
		seed := make([]byte, ed25519.SeedSize)
		for j := range seed {
			seed[j] = byte(r.Uint32())
		}
		k.priv[i] = ed25519.NewKeyFromSeed(seed)
	}
	return k
}

func keyID(kind sigKind) string { return fmt.Sprintf("k%d", kind) }

// root is the trust root; with scoped false, the same root without any
// scope. Keys other than the out-of-scope one get a scope that covers
// every method, so that removing scopes changes only that key.
func (k envKeys) root(t *testing.T, scoped bool) *trust.Root {
	t.Helper()
	var keys []map[string]any
	for kind := sigValid; kind < sigUnknown; kind++ {
		der, _ := x509.MarshalPKIXPublicKey(k.priv[kind].Public())
		e := map[string]any{"keyid": keyID(kind), "algorithm": "ed25519", "status": "trusted",
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
		switch kind {
		case sigRotated, sigCompromised:
			e["status"], e["revoked_at"] = "revoked", "2026-01-01T00:00:00Z"
			e["revocation_reason"] = map[sigKind]string{sigRotated: "rotated", sigCompromised: "compromised"}[kind]
		}
		if scoped {
			if kind == sigOutOfScope {
				e["scope"] = map[string]any{"methods": []string{"other-method"}}
			} else {
				e["scope"] = map[string]any{"evidence": []string{"influence"}}
			}
		}
		keys = append(keys, e)
	}
	b, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": keys})
	r, err := trust.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// envelope signs statement st with one signature per kind in kinds.
func (k envKeys) envelope(st string, kinds []sigKind) string {
	pae := trust.PAE("application/vnd.in-toto+json", []byte(st))
	var sigs []map[string]string
	for _, kind := range kinds {
		msg := pae
		if kind == sigInvalid {
			msg = append([]byte("tampered "), pae...)
		}
		sigs = append(sigs, map[string]string{"keyid": keyID(kind), "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv[kind], msg))})
	}
	b, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json",
		"payload": base64.StdEncoding.EncodeToString([]byte(st)), "signatures": sigs})
	return string(b)
}

// envCase is one generated case: measurements of D -> M1 by different
// methods, each in an envelope with one to three signatures, and a policy.
type envCase struct {
	reports []string // statements
	kinds   [][]sigKind
	policy  lineage.Policy
}

func (c envCase) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "policy threshold %g, clear_margin %g, require_verified %t, accept_signed_before_revocation %t\n",
		c.policy.Threshold, c.policy.ClearMargin, c.policy.RequireVerified, c.policy.AcceptSignedBeforeRevocation)
	for i, st := range c.reports {
		var ks []string
		for _, k := range c.kinds[i] {
			ks = append(ks, sigKindNames[k])
		}
		fmt.Fprintf(&b, "  %s signed [%s]\n", st, strings.Join(ks, ", "))
	}
	return b.String()
}

func genEnvCase(r *mrand.Rand) envCase {
	var c envCase
	n := 1 + r.IntN(3)
	for i := range n {
		score := float64(r.IntN(101)) / 100
		res := fmt.Sprintf(`{"from":%q,"to":%q,"score":%g`, digestD, digestM1, score)
		if r.IntN(2) == 0 {
			res += fmt.Sprintf(`,"stderr":%g`, float64(r.IntN(11))/100)
		}
		rep := fmt.Sprintf(`{"version":"origin-trace/influence-report/v0","method":"m%d","measured_at":"2026-11-20T09:00:00Z","results":[%s}]}`, i, res)
		c.reports = append(c.reports, statement(rep, digestM1))
		var kinds []sigKind
		for range 1 + r.IntN(3) {
			kinds = append(kinds, sigKind(r.IntN(int(sigKinds))))
		}
		c.kinds = append(c.kinds, kinds)
	}
	c.policy = lineage.Policy{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence,
		Threshold: float64(1+r.IntN(99)) / 100, RequireVerified: r.IntN(4) != 0, AcceptSignedBeforeRevocation: r.IntN(2) == 0}
	if r.IntN(2) == 0 {
		c.policy.ClearMargin = float64(r.IntN(11)) / 100
	}
	return c
}

// statusesWith imports the case's envelopes under root and returns every
// finding's status.
func (c envCase) statusesWith(t *testing.T, k envKeys, root *trust.Root) map[string]impact.Status {
	t.Helper()
	g := baseGraph(t)
	g.Policies = []lineage.Policy{c.policy}
	for i, st := range c.reports {
		reps, _ := parseString(t, k.envelope(st, c.kinds[i]), fmt.Sprintf("r%d.jsonl", i))
		g, _ = mustImport(t, reps, root, g)
	}
	ix, issues := lineage.Build(g)
	if lineage.HasErrors(issues) {
		t.Fatal(issues)
	}
	rep, err := impact.Analyze(ix, lineage.Event{Type: lineage.DatasetRightRevoked, Target: "D"}, impact.Options{Mode: impact.ModeEvidence, Trust: root})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]impact.Status{}
	for _, f := range rep.Results[0].Findings {
		out[f.Artifact] = f.Status
	}
	return out
}

// TestPropertyScopesOnlyDowngradeImport: the property of RFC 0004 §9,
// through import. Envelopes with one to three signatures of every kind
// (valid, revoked as rotated or compromised, out of scope, invalid,
// unknown key) are imported under a scoped trust root and under the same
// root without scopes. The scoped root never clears an artifact the other
// does not, so it never turns needs_review or affected into cleared.
func TestPropertyScopesOnlyDowngradeImport(t *testing.T) {
	first, n := uint64(1), uint64(*envelopeCases)
	if *envelopeSeed != 0 {
		first, n = *envelopeSeed, 1
	}
	changed := 0
	for seed := first; seed < first+n; seed++ {
		r := mrand.New(mrand.NewPCG(seed, 0x5c09e))
		k := newEnvKeys(r)
		c := genEnvCase(r)
		scoped, plain := c.statusesWith(t, k, k.root(t, true)), c.statusesWith(t, k, k.root(t, false))
		for id, s := range scoped {
			if s == impact.Cleared && plain[id] != impact.Cleared {
				t.Fatalf("seed %d: %s is cleared with scopes, %s without\n%s\n  rerun: go test ./pkg/ingest/influence -run '^TestPropertyScopesOnlyDowngradeImport$' -envelope-seed %d",
					seed, id, plain[id], c, seed)
			}
			if s != plain[id] {
				changed++
			}
		}
	}
	t.Logf("%d cases, %d findings differ between the scoped and the unscoped root (never towards cleared)", n, changed)
}

// The two cases found by review, by hand: A revoked and B out of scope
// sign a measurement above the threshold, next to a valid one below it;
// and the same with A's signature invalid. Neither may be cleared.
func TestScopesOnlyDowngradeImportCases(t *testing.T) {
	r := mrand.New(mrand.NewPCG(1, 2))
	k := newEnvKeys(r)
	high := statement(`{"version":"origin-trace/influence-report/v0","method":"m0","measured_at":"2026-11-20T09:00:00Z","results":[{"from":"`+digestD+`","to":"`+digestM1+`","score":0.9}]}`, digestM1)
	low := statement(`{"version":"origin-trace/influence-report/v0","method":"m1","measured_at":"2026-11-20T09:00:00Z","results":[{"from":"`+digestD+`","to":"`+digestM1+`","score":0.1}]}`, digestM1)
	policy := lineage.Policy{ID: "p", Source: "D", Trigger: lineage.TriggerInfluence, Threshold: 0.5, RequireVerified: true}
	for _, c := range []struct {
		name  string
		kinds []sigKind
		want  impact.Status
	}{
		{"A revoked (compromised) + B out of scope", []sigKind{sigCompromised, sigOutOfScope}, impact.NeedsReview},
		{"A invalid + B out of scope", []sigKind{sigInvalid, sigOutOfScope}, impact.NeedsReview},
	} {
		ec := envCase{reports: []string{high, low}, kinds: [][]sigKind{c.kinds, {sigValid}}, policy: policy}
		scoped, plain := ec.statusesWith(t, k, k.root(t, true)), ec.statusesWith(t, k, k.root(t, false))
		if scoped["M1"] != c.want || plain["M1"] == impact.Cleared {
			t.Errorf("%s: M1 is %s with scopes, %s without", c.name, scoped["M1"], plain["M1"])
		}
	}
}
