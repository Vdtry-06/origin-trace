# Keyless signatures: origin-trace's own release

This example checks a real GitHub artifact attestation, signed keyless: the
build provenance of the origin-trace v0.12.0 release. Its signature is made
with a short-lived Sigstore certificate that GitHub Actions obtained for the
release workflow, and logged in Rekor. `origin-trace` imports it but cannot
check certificates; [`origin-trace-keyless`](../../docs/verification.md#keyless-signatures)
can.

| File | What it is |
|---|---|
| `origin-trace_v0.12.0.intoto.jsonl` | the attestation bundle attached to the v0.12.0 release, as downloaded |
| `trusted_root.json` | the public-good Sigstore trusted root (`gh attestation trusted-root`, first line), so the check runs offline |
| `trust.json` | which signer to trust: origin-trace's release workflow, on a `v*` tag, on a GitHub-hosted runner, pinned to the repository's and owner's numeric IDs |
| `graph.json` | the result of the commands below |

```console
$ origin-trace import intoto origin-trace_v0.12.0.intoto.jsonl -into graph.json
ok: 1 statements -> graph.json (13 artifacts, 12 edges)
verification: unverified=1
note: 1 statement(s) from Sigstore bundles signed keyless, recorded as unverified; check them with origin-trace-keyless verify -g graph.json -trust <trust.json> -write
$ origin-trace-keyless verify -g graph.json -trust trust.json -trusted-root trusted_root.json -write
verified 24 evidence: upgraded=24
  …
wrote graph.json
```

Each evidence keeps the `unverified` its import stored, and now has a
[`recheck`](../../docs/graph-format.md#the-last-check) that records the three
answers separately:

```json
"recheck": {
  "verification": "valid",
  "signer": "origin-trace-release",
  "checks": { "signature": "valid", "identity": "trusted" },
  "signed_at": "2026-12-02T03:16:30Z",
  "signers": ["origin-trace-release"]
}
```

- `checks.signature`: the signature, the certificate chain at the time Rekor
  logged the entry, and the log entry itself verify.
- `checks.identity`: the certificate names the workflow and repository that
  `trust.json` trusts.
- `signed_at`: when Rekor logged the signature, a time the signer cannot
  choose (unlike `claimed_at`).

Verifying again checks the recorded results against the bundle (exit 0, or 4
if the graph claims more). `origin-trace verify` cannot check these records
and says so, without failing:

```console
$ origin-trace-keyless verify -g graph.json -trust trust.json -trusted-root trusted_root.json
verified 24 evidence: ok=24
$ origin-trace verify -g graph.json -trust trust.json
verified 24 evidence: needs_keyless=24
  …
```

Change one field of `trust.json`, for example `"ref": "refs/heads/main"` or
another `source_repository_id`, and the same bundle verifies as
`identity_mismatch`: the signature is valid, but not by a signer you trust.
