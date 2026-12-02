package intoto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vdtry-06/origin-trace/pkg/lineage"
	"github.com/Vdtry-06/origin-trace/pkg/trust"
)

// testdata/github-release.sigstore.jsonl is the public build provenance of
// origin-trace v0.11.0, one Sigstore bundle per line as gh attestation
// download writes it; github-api-response.json is the same attestation as the
// GitHub REST API returns it.

func TestSigstoreBundleFromGitHub(t *testing.T) {
	line := mustParse(t, "github-release.sigstore.jsonl")
	api := mustParse(t, "github-api-response.json")
	if len(line) != 1 || len(api) != 1 {
		t.Fatalf("statements: %d from the bundle line, %d from the API response", len(line), len(api))
	}
	st := line[0]
	if st.PredicateType != SLSAProvenance1 || len(st.Subject) != 6 || !st.Keyless || st.Envelope == nil {
		t.Fatalf("statement %+v", st)
	}
	if !strings.HasPrefix(st.Subject[0].Name, "origin-trace_v0.11.0_") {
		t.Errorf("subject %q", st.Subject[0].Name)
	}
	// Both forms carry the same signed payload, so the same record digest.
	if st.Digest != api[0].Digest || st.Digest != RecordDigest(st.Envelope.Payload) {
		t.Errorf("digests %s, %s", st.Digest, api[0].Digest)
	}

	// Keyless: unverified, whatever the trust root, and no signer claimed.
	root, err := trust.Load("../../trust/testdata/trust.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*trust.Root{nil, root} {
		sts := mustParse(t, "github-release.sigstore.jsonl")
		Verify(sts, r)
		if sts[0].Verification != lineage.Unverified || sts[0].Signer != "" {
			t.Errorf("root %v: %s, signer %q", r != nil, sts[0].Verification, sts[0].Signer)
		}
	}

	g, issues := ToGraphWith(line, nil, Options{SubjectKind: "artifact"})
	if lineage.HasErrors(issues) || len(g.Edges) != 6 {
		t.Fatalf("graph: %d edges, issues %v", len(g.Edges), issues)
	}
}

const bundleHead = `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",`

// envelopeWithoutKeyID is the DSSE envelope of testdata/envelope.json with
// its signatures' key IDs removed, as JSON object members (no braces).
func envelopeWithoutKeyID(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "envelope.json"))
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	for i := range env.Signatures {
		env.Signatures[i].KeyID = ""
	}
	out, _ := json.Marshal(env)
	return strings.TrimSuffix(strings.TrimPrefix(string(out), "{"), "}")
}

func TestSigstoreBundleCases(t *testing.T) {
	// Public key: the hint becomes the signature's key ID, and it is not keyless.
	pk := bundleHead + `"verificationMaterial":{"publicKey":{"hint":"ci-key"}},"dsseEnvelope":{` + envelopeWithoutKeyID(t) + `}}`
	sts, err := Parse(strings.NewReader(pk))
	if err != nil || len(sts) != 1 || sts[0].Keyless || sts[0].Envelope.Signatures[0].KeyID != "ci-key" || sts[0].Signer != "ci-key" {
		t.Fatalf("public-key bundle: %+v %v", sts, err)
	}

	// A message signature holds no attestation.
	if _, err := Parse(strings.NewReader(bundleHead + `"verificationMaterial":{"certificate":{}},"messageSignature":{}}`)); !errors.Is(err, ErrNoAttestation) {
		t.Errorf("message signature: %v", err)
	}
	for name, doc := range map[string]string{
		"unknown media type":       `{"mediaType":"application/vnd.dev.sigstore.bundle.v9+json","dsseEnvelope":{}}`,
		"no content":               bundleHead + `"verificationMaterial":{"certificate":{}}}`,
		"no verification material": bundleHead + `"dsseEnvelope":{` + envelopeWithoutKeyID(t) + `}}`,
		"bad payload":              bundleHead + `"verificationMaterial":{"certificate":{}},"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"%%%","signatures":[]}}`,
	} {
		if _, err := Parse(strings.NewReader(doc)); err == nil || errors.Is(err, ErrNoAttestation) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}
