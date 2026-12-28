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
//     trust.Root.VerifyClaim), with each verifying key's scope checked
//     against Claim(st); Signer is the verifying trust-root key, or the
//     claimed keyid when no key verifies. ScopeReason says why a record
//     signed by a trusted key is out_of_scope.
func Verify(stmts []Statement, root *trust.Root) {
	for i := range stmts {
		c := Claim(stmts[i])
		VerifyAs(&stmts[i], root, &c)
	}
}

// VerifyAs verifies st as Verify does, checking scopes against claim.
func VerifyAs(st *Statement, root *trust.Root, claim *trust.Claim) {
	st.ScopeReason = ""
	switch {
	case st.Keyless:
		st.Verification, st.Signer = lineage.Unverified, ""
	case root == nil:
		st.Verification = lineage.Unverified
	case st.Envelope == nil:
		st.Verification, st.Signer = lineage.Unsigned, ""
	default:
		res := root.VerifyClaim(st.Envelope.PayloadType, st.Envelope.Payload, st.Envelope.Signatures, claim)
		st.Verification, st.Signer, st.ScopeReason = res.Status, res.KeyID, res.Reason
	}
}

// VerifyEach returns the outcome of every signature of st with every key of
// root (trust.Root.VerifyEach); for a statement whose signatures VerifyAs
// does not check, the one outcome VerifyAs gives.
func VerifyEach(st Statement, root *trust.Root, claim *trust.Claim) []trust.Result {
	if st.Keyless || root == nil || st.Envelope == nil {
		VerifyAs(&st, root, claim)
		return []trust.Result{{Status: st.Verification, KeyID: st.Signer}}
	}
	return root.VerifyEach(st.Envelope.PayloadType, st.Envelope.Payload, st.Envelope.Signatures, claim)
}

// Claim is what statement st says about itself, for a trust-root scope
// (RFC 0004): SLSA provenance gives execution and integrity evidence, by
// its runDetails.builder.id, about each subject (its name, or its uri when
// it has no name). Another predicate type gives no evidence type and no
// builder, so a scope with evidence or builders never covers it.
func Claim(st Statement) trust.Claim {
	prov, err := ParseProvenance(st)
	return ClaimFrom(st, prov, err)
}

// ClaimFrom is Claim(st) for a caller that has already parsed st: prov and
// err are what ParseProvenance(st) returned. It saves parsing the
// predicate twice.
func ClaimFrom(st Statement, prov Provenance, err error) trust.Claim {
	c := trust.Claim{}
	if err == nil {
		c.Evidence = []lineage.EvidenceType{lineage.Execution, lineage.Integrity}
		c.Builder = prov.BuilderID
	} else if st.PredicateType == SLSAProvenance1 {
		c.Evidence = []lineage.EvidenceType{lineage.Execution, lineage.Integrity}
	}
	for _, s := range st.Subject {
		name := s.Name
		if name == "" {
			name = s.URI
		}
		c.Subjects = append(c.Subjects, name)
	}
	return c
}
