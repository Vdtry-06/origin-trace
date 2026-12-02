package intoto

import (
	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// Verify checks each statement against root and sets its Verification and
// Signer:
//   - keyless (a Sigstore bundle signed with a certificate): unverified,
//     whatever the root, and no Signer: origin-trace does not verify
//     certificates (use gh attestation verify or cosign);
//   - root nil: unverified (Signer stays the claimed keyid);
//   - bare statement (no DSSE envelope): unsigned, no Signer;
//   - DSSE envelope: the best outcome over its signatures (see
//     trust.Root.Verify); Signer is the verifying trust-root key, or the
//     claimed keyid when no key verifies.
func Verify(stmts []Statement, root *trust.Root) {
	for i := range stmts {
		st := &stmts[i]
		switch {
		case st.Keyless:
			st.Verification, st.Signer = lineage.Unverified, ""
		case root == nil:
			st.Verification = lineage.Unverified
		case st.Envelope == nil:
			st.Verification, st.Signer = lineage.Unsigned, ""
		default:
			res := root.Verify(st.Envelope.PayloadType, st.Envelope.Payload, st.Envelope.Signatures)
			st.Verification, st.Signer = res.Status, res.KeyID
		}
	}
}
