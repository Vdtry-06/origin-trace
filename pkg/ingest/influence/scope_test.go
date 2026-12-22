package influence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// A signed report outside the scope of its signer is imported as
// out_of_scope, with a signer_out_of_scope warning that gives the reason.
func TestSignedReportOutOfScope(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	rootWith := func(scope map[string]any) *trust.Root {
		b, _ := json.Marshal(map[string]any{"version": trust.VersionV1, "keys": []map[string]any{{"keyid": "lab", "algorithm": "ed25519",
			"status": "trusted", "scope": scope, "public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}})
		r, err := trust.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	st := statement(report(`{"from":"`+digestD+`","to":"`+digestM1+`","score":0.31}`), digestM1)
	doc := sign(key, "lab", st, st)
	cases := []struct {
		scope map[string]any
		want  lineage.Verification
		why   string
	}{
		{map[string]any{"evidence": []string{"influence"}, "methods": []string{"ablation-retrain"}}, lineage.SignatureValid, ""},
		{map[string]any{"subjects": []string{digestM1}}, lineage.SignatureValid, ""},
		{map[string]any{"methods": []string{"tracin"}}, lineage.OutOfScope, "lab is trusted for methods tracin, not ablation-retrain"},
		{map[string]any{"evidence": []string{"execution"}}, lineage.OutOfScope, "lab is trusted for evidence execution, not influence"},
		{map[string]any{"subjects": []string{"models/*"}}, lineage.OutOfScope, "lab is trusted for subjects models/*, not " + digestM1},
		{map[string]any{"builders": []string{"https://ci"}}, lineage.OutOfScope, "the record names no builder"},
	}
	for _, c := range cases {
		reps, _ := parseString(t, doc, "s.jsonl")
		g, issues := mustImport(t, reps, rootWith(c.scope), baseGraph(t))
		evs := influenceOn(g, "D", "M1", "")
		if len(evs) != 1 || evs[0].Verification != c.want || evs[0].Signer != "lab" {
			t.Errorf("%v: %+v", c.scope, evs)
		}
		msgs := messages(issues)
		if got := strings.Contains(msgs, "signer_out_of_scope") || strings.Contains(msgs, "out of scope"); got != (c.why != "") || !strings.Contains(msgs, c.why) {
			t.Errorf("%v: issues\n%s", c.scope, msgs)
		}
	}
}
