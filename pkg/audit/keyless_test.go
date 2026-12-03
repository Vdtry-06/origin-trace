package audit

import (
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/reverify"
)

func TestEvidenceLineChecks(t *testing.T) {
	for _, c := range []struct {
		row  EvidenceRow
		want []string
	}{
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckNoTimestamp}},
			[]string{"invalid_signature", "keyless signature without a verified timestamp"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.InvalidSignature, Checks: &lineage.Checks{Signature: lineage.CheckInvalid}},
			[]string{"signature check failed"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.IdentityMismatch, Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckUntrusted}},
			[]string{"identity_mismatch", "signature valid, identity untrusted"}},
		{EvidenceRow{Type: lineage.Execution, Recorded: lineage.ValidAtSigningRevokedNow, SignedAt: "2026-12-02T03:16:30Z",
			Checks: &lineage.Checks{Signature: lineage.CheckValid, Identity: lineage.CheckRevoked}},
			[]string{"valid_at_signing_revoked_now", "identity revoked", "signed at 2026-12-02T03:16:30Z (verified timestamp)"}},
	} {
		got := evidenceLine(c.row)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%q lacks %q", got, w)
			}
		}
	}
	if got := evidenceLine(EvidenceRow{Type: lineage.Execution, Recorded: lineage.SignatureValid}); strings.Contains(got, "signed at") || strings.Contains(got, "(signature") {
		t.Errorf("no checks, yet %q", got)
	}
}

func TestKeylessLimitation(t *testing.T) {
	r := &Report{Verify: &Verify{Counts: []reverify.Count{{Result: reverify.NeedsKeyless, N: 2}}}, Settings: Settings{Reverify: true}}
	got := strings.Join(limitations(r), "\n")
	if !strings.Contains(got, "only origin-trace-keyless can verify (needs_keyless)") || !strings.Contains(got, "counted them as unverified") {
		t.Fatalf("limitations:\n%s", got)
	}
	r.Verify.Counts = []reverify.Count{{Result: reverify.OK, N: 2}}
	if got := strings.Join(limitations(r), "\n"); strings.Contains(got, "needs_keyless") {
		t.Fatalf("no keyless evidence, yet:\n%s", got)
	}
}
