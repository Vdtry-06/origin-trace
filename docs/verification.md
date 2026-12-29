# Verification

How origin-trace checks signatures on imported records, how it re-checks recorded evidence, and how to verify a release binary.

## Verifying signatures

A trust root lists the public keys you accept:

```json
{
  "keys": [
    { "keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...", "status": "trusted" },
    { "keyid": "alice-2026", "algorithm": "ed25519", "public_key_pem": "...",
      "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z" }
  ]
}
```

An optional `version` names the format: `origin-trace/trust/v0`, or `origin-trace/trust/v1` when a key or identity has a [`scope`](#scopes). A trust root without it is read as v0, and another version is an error that says to upgrade. A field this release does not know, or an unknown `status`, `revocation_reason` or `algorithm`, is an error that names it and says to upgrade origin-trace.

With `import intoto -trust trust.json`, each DSSE envelope is verified as specified by [DSSE v1.0.2](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md): the signature is checked over `PAE(payloadType, payload)`. Each imported evidence gets one `verification` status:

| `verification` | Meaning |
|---|---|
| `valid` | a `trusted` key verifies the signature |
| `revoked_key` | the signature verifies, but only with a `revoked` key |
| `invalid_signature` | the envelope names a key in the trust root, but no key verifies it (e.g. the payload was altered) |
| `unknown_key` | no key in the trust root verifies it |
| `unsigned` | a bare Statement with no DSSE envelope, or any OpenLineage run (OpenLineage has no signatures) |
| `out_of_scope` | a `trusted` key verifies the signature, but its [`scope`](#scopes) does not cover the record |
| `unverified` | imported without `-trust` |

The verifier handles keys and signatures as follows:

- ECDSA P-256 signatures are accepted both as ASN.1 DER (cosign / Sigstore style) and as raw `r||s` (the DSSE reference implementation's form).
- `keyid` is only a hint, which DSSE says "MUST NOT be used for security decisions". Every key is tried, and `signer` records the trust-root key that actually verified.
- If no `keyid` is given, `invalid_signature` and `unknown_key` cannot be told apart, and the result is `unknown_key`.
- With several signatures, the best result counts: `valid` > `revoked_key` > `out_of_scope` > `invalid_signature` > `unknown_key`. The results that keep a measurement from clearing (below) rank above those that do not. A record signed by a key out of scope and by another key whose scope covers it is `valid`; signed by a key out of scope and by a revoked key, it is `revoked_key`, so `key_revoked` finds it.
- One public key under two `keyid`s is two keys that verify the same signature, and the signature takes the better of their results in the same order: with one entry `revoked` and another `trusted` with a scope that does not cover the record, it is `revoked_key` with the revoked entry as `signer`; when the trusted entry's scope covers the record, it is `valid` with the trusted entry as `signer`, so `key_revoked` on the revoked entry does not find it: revoking one `keyid` does not revoke the key ([#124](https://github.com/Vdtry-06/origin-trace/issues/124)). Loading such a trust root prints `warning: trust root: keys A and B: the same public key: revoking one key ID does not revoke the key: …`; give each public key one entry.
- A revoked key or identity is checked against its scope too: a record outside it is `out_of_scope`, never `valid_at_signing_revoked_now`, so `accept_signed_before_revocation` does not count it.

**Evidence with an invalid signature never makes an edge affected or cleared.** `invalid_signature` means the payload no longer matches its signature: it may have been altered after signing, e.g. a score or a builder ID changed. `impact` does not count such evidence, for every evidence type and every policy, with or without `require_verified`. The note says `evidence with invalid signature ignored [...]`. It can still keep an edge from clearing: a measurement that failed its check does, and so can a record that names its input without a digest. Importing never lets a record replace another: a `valid` one stays, and a copy with another result is kept next to it.

A policy with `"require_verified": true` counts only `valid` evidence. Any other evidence leaves the edge `needs_review`. This applies to every evidence type, so unsigned `declared` or `influence` evidence never counts under such a policy.

**`impact -trust` only downgrades.** Evidence recorded as `valid` whose signer is now `revoked` in the trust root counts as `revoked_key`, or as `valid_at_signing_revoked_now` when its recorded `signed_at` is before `revoked_at` (which still counts as `revoked_key` unless a policy accepts it for a rotated signer). `impact -trust` never upgrades `unverified`, `revoked_key` or failed evidence: a recorded `signed_at` never lifts `revoked_key`, since whoever can edit the graph can write one. To upgrade, analyse with `-reverify`, or run `origin-trace-keyless verify -write`, which stores the result. Importing the attestation again with `-trust` adds the checked evidence next to the earlier copy: enough for `affected`, but a measurement whose earlier copy failed its check still does not clear. A record equal to one the graph has, except for its `recheck`, is not added and the `recheck` stays: when the import had found it `valid` and a later `verify -write` did not confirm it, importing it again from the same file with the same result changes nothing. Run `verify -write` again with the original file in place; the record counts again only when the policy counts what that check finds. No policy does when its key has been taken out of the trust root since (the check stores `invalid_signature`); a policy with `require_verified` does not when its key's scope no longer covers the record, or when its key has been revoked since, unless the policy sets `accept_signed_before_revocation` and the record was [signed before its key was revoked as `rotated`](#revoked-after-signing). For a `key_revoked` event, the trust root supplies `revoked_at`, and each affected evidence is noted as claimed before or after it (no `claimed_at` means after). The status is `needs_review` either way: `claimed_at` is self-reported, and a holder of the key can backdate it.

**Which evidence a `key_revoked` event counts.** `key_revoked:K` counts evidence when K verified its signature, or when the import stored it as claimed by K and not checked:

- K is the stored `signer` and the stored `verification` is `valid`, `revoked_key`, `valid_at_signing_revoked_now` or `out_of_scope`: K verified the signature at the import.
- K is the stored `signer` and the stored `verification` is `unverified`: the envelope claims K, and anyone can write any key ID there. The note says that the signature was not checked.
- K is one of the `signers` of the last check ([graph format](graph-format.md#the-last-check)), whatever the import stored: a record signed by two keys counts for both.

Evidence the import stored as `invalid_signature`, `unknown_key` or `unsigned` is left out, also when it names K, and the report notes say how many.

**A later check never takes evidence out of a `key_revoked` result.** When `-reverify`, or a stored `recheck`, does not confirm that K signed, the target stays `needs_review` and the note says what the check found: `names revoked key K, which the last check did not confirm (invalid_signature)`, or `(valid, signed by J)` for an envelope that claims K and is signed by J; that evidence counts for J too. *Changed in v0.27.2;* before, `-reverify` left such evidence out ([#33](https://github.com/Vdtry-06/origin-trace/issues/33)).

`verify` reports a claimed signer that turns out to be another as `upgraded`, with the reason `graph says unverified (signer K), record verifies as valid, signed by J`. It is not a discrepancy (exit 0): the graph never said that K verified it. A graph that stores `valid` with the wrong signer is a discrepancy (`content_mismatch`, exit 4). Evidence with no source record cannot be checked: after `-reverify` it is listed as a claim, with `no source record to check`, and so is `revoked_key` evidence without one.

**The `verification` stored in `graph.json` is a recorded result, not proof.** Whoever can edit the graph can edit the status. To check it against the records themselves, use [`verify`](#re-verifying-recorded-evidence).

What `origin-trace` itself does **not** verify:

- X.509 certificate chains, Sigstore certificates (Fulcio), transparency logs (Rekor) and RFC 3161 timestamps: [`origin-trace-keyless`](#keyless-signatures) does, as a separate binary. Without it, `claimed_at` is the only time a record gives, and it is never trustworthy;
- thresholds above one signature.

The keys in `examples/slsa-build/trust.json` were generated once to sign the example. Their private keys were discarded.

### Scopes

Without a scope, a trusted key or identity is trusted for everything: any record it signs is `valid`, whatever it says. A `scope` limits what it is trusted to attest ([RFC 0004](rfc/0004-identity-scopes.md)):

```json
{
  "version": "origin-trace/trust/v1",
  "keys": [
    { "keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": "...", "status": "trusted",
      "scope": { "evidence": ["execution", "integrity"],
                 "builders": ["https://ci.example.com/runners/cpu"] } },
    { "keyid": "influence-lab", "algorithm": "ed25519", "public_key_pem": "...", "status": "trusted",
      "scope": { "evidence": ["influence"], "methods": ["loo-retrain-v1"] } }
  ]
}
```

A trust root in which any entry has a scope must say `"version": "origin-trace/trust/v1"`, so that a release without scopes refuses it instead of ignoring them. Identities take a `scope` the same way.

| Dimension | Matched against, in the signed record |
|---|---|
| `evidence` | the evidence types the record gives: `execution` and `integrity` for SLSA provenance, `influence` for an influence report |
| `builders` | the provenance's `runDetails.builder.id` |
| `methods` | the influence report's `method` |
| `subjects` | **not supported in this release**: a trust root that lists it is refused (below) |

A missing dimension means any. A present one is a non-empty list of alternatives, and every present dimension must match. So a record that does not say what a dimension asks about is out of scope: a provenance has no `method` and an influence report no builder, so a key with both `builders` and `methods` covers neither kind of record. Use one key per kind. A scope that can cover no record (both `builders` and `methods`, or `builders` with an `evidence` list without `execution` or `integrity`, or `methods` with one without `influence`) is loaded, since `out_of_scope` is the safe answer, but every command that takes `-trust`, and `origin-trace-keyless`, prints a warning that names the entry: `warning: trust root: key K: scope: it lists both builders and methods, …`.

**`subjects` is not supported yet.** A trust root whose scope lists `subjects` is refused when it is loaded, by `origin-trace` and `origin-trace-keyless`, with the entry: `key "K": scope: subjects is not supported in this release: a subject name does not bind the artifact; see RFC 0004`. A subject's name is chosen by whoever signs the record, while import joins the record to an artifact by its digest (and to a place by its uri). A key limited to `models/*` could still sign about any artifact, under a name that matches. Refusing the scope is safer than ignoring it, which would trust the key for everything. Binding subjects to the artifacts of the graph is designed but deferred ([RFC 0004](rfc/0004-identity-scopes.md#11-deferred-binding-subjects-to-artifacts)).

**What `out_of_scope` does.** Import records it, with the warning `signer_out_of_scope` that names the signer and the scope. Analysis counts it as unverified: it never counts under `require_verified`, and the note gives the reason. Without `require_verified` it counts as an unsigned record would: there, excluding it would protect nothing, since removing the signature makes it an unsigned record that counts. One exception makes it more cautious than an unsigned record: an `out_of_scope` influence measurement keeps its edge from clearing whatever its score, as one with any other failed check does ([when a measurement clears an edge](propagation.md#when-a-measurement-clears-an-edge)). So adding scopes to a trust root never clears more. *Changed in v0.27.2;* before, only one that reached the threshold did, and only under `require_verified`.

**`verify`, `-reverify` and `impact -trust`.** `verify` and `-reverify` check the scope against the source record. A graph that stores `valid` for a record now out of scope is a discrepancy (`downgraded`, exit 4), with the reason, and a stored `out_of_scope` that the trust root now covers is `upgraded`. `impact -trust` and `coverage -trust` only downgrade, from what the graph records: the evidence type, the builder of execution evidence and the method of influence evidence. Execution and integrity evidence come from one provenance, and are judged together as `verify` judges that record: a key trusted for `execution` only covers neither, and both give `verify`'s reason. The builder behind integrity evidence is not in the graph: only `verify` and `-reverify` check it. `origin-trace-keyless` checks the scope of a keyless identity after the certificate matches it.

A scope is as trustworthy as the trust root file: origin-trace does not sign or distribute it.

## Keyless signatures

GitHub artifact attestations (`actions/attest`, `gh attestation`) are signed **keyless**: the workflow obtains a certificate valid for ten minutes from Sigstore's certificate authority (Fulcio), binding a fresh key to its OIDC identity (which workflow, repository and ref), and the signature is logged in a transparency log (Rekor) or timestamped by a timestamp authority. There is no long-lived key to put in `keys`. `origin-trace` imports such bundles but records them as `unverified`; `origin-trace-keyless` checks them.

`origin-trace-keyless` is a separate binary, released next to `origin-trace` with its own checksums, SBOMs and provenance. It uses [sigstore-go](https://github.com/sigstore/sigstore-go) (v1.4.2), and lives in its own Go module, `cmd/origin-trace-keyless`, so that `origin-trace` keeps using the Go standard library only. It is distributed as release binaries only: `go install` of that module is not supported. From a checkout, `make keyless` builds it into `bin/`.

```sh
origin-trace import intoto release.intoto.jsonl -into graph.json
origin-trace-keyless verify -g graph.json -trust trust.json -trusted-root trusted_root.json -write
```

[`examples/keyless`](../examples/keyless/README.md) does this with origin-trace's own v0.12.0 release.

### Trusted identities

The trust root lists the identities you accept, next to (or instead of) keys:

```json
{
  "identities": [
    {
      "id": "origin-trace-release",
      "issuer": "https://token.actions.githubusercontent.com",
      "source_repository": "https://github.com/Vdtry-06/origin-trace",
      "source_repository_id": "1478024791",
      "source_repository_owner_id": "181982701",
      "signer_workflow": "Vdtry-06/origin-trace/.github/workflows/release.yml",
      "ref": "refs/tags/v.*",
      "deny_self_hosted_runners": true,
      "status": "trusted"
    }
  ]
}
```

| Field | Checked against the certificate ([Fulcio OIDs](https://github.com/sigstore/fulcio/blob/v1.10.2/docs/oid-info.md)) |
|---|---|
| `id` | names the identity; it becomes the evidence's `signer`, and must differ from every `keyid` |
| `issuer` | the OIDC issuer (1.3.6.1.4.1.57264.1.8), exactly |
| `source_repository` | the repository the workflow ran for (…1.12), ignoring case |
| `source_repository_id`, `source_repository_owner_id` | optional: the numeric IDs (…1.15, …1.17), exactly. **Recommended**: a repository or owner name can be taken over by whoever registers it after a rename or deletion, and the certificate would carry the same name; the IDs never repeat. `gh api repos/<owner>/<repo> -q '.id, .owner.id'` prints them. `origin-trace-keyless verify` warns about every identity without `source_repository_id` |
| `signer_workflow` | optional: the workflow file that signed, `<owner>/<repo>/.github/workflows/<file>`, matched against the certificate's Subject Alternative Name. Empty means any workflow of `source_repository` |
| `ref` | a regular expression the source ref (…1.14) must match **whole**: it is anchored at both ends, so `refs/tags/v0` does not admit `refs/tags/v0.12.0`. It must be a valid expression on its own: `refs/heads/main)|(.*`, which would close the anchoring group, is refused. When the signer workflow is in the source repository, the SAN's ref must match too |
| `deny_self_hosted_runners` | optional: reject certificates whose runner environment (…1.11) is not `github-hosted`. It applies to trusted identities only: a revoked identity matches a certificate from any runner, so an entry revoked as a copy of a trusted one still catches a self-hosted runner |
| `status`, `revoked_at`, `revocation_reason` | as for keys (see [revocation](#revoked-after-signing)) |

**When several identities match one certificate, rejection wins.** A broad identity (any workflow of a repository) and a narrower one (one workflow) can both match:

1. a matching identity revoked as `compromised` always wins, even over a trusted one: trusting the whole repository must not hide that one of its workflows was compromised;
2. otherwise a trusted identity wins, so that after a rotation the new identity applies, not the old one;
3. otherwise a revoked (`rotated`) identity.

Among revoked identities, `compromised` comes before `rotated`, and for the same reason the earliest `revoked_at` wins. The order of identities in `trust.json` never matters.

A compromised identity matches only the refs its `ref` admits. **To revoke a whole workflow, set `"ref": ".*"` on its compromised entry**, even when the trusted entry it replaces named one ref: that revokes every certificate the workflow signed, on any branch or tag and on any runner. Revoke with `"ref": ".*"` unless you know which refs were compromised: a certificate for another ref escapes a narrower entry, and may match a broader trusted identity instead. `origin-trace-keyless verify` warns about every compromised identity whose `ref` is not `.*`.

The workflow and ref are matched whole on purpose. [`gh attestation verify`](https://github.com/cli/cli/blob/v2.106.0/pkg/cmd/attestation/verify/policy.go) had to anchor its own pattern after an unanchored one admitted `release.yml.attacker.yml`, and a branch named `main@refs/heads/x`.

### Trusted roots

`origin-trace-keyless` needs the certificates and keys of the Sigstore instance that signed:

- `-tuf` fetches the public-good instance's trusted root over [TUF](https://theupdateframework.io), with the TUF root that sigstore-go embeds (`-tuf-cache` sets the cache directory). This covers attestations of public GitHub repositories.
- `-trusted-root <file>` reads a [trusted root](https://github.com/sigstore/protobuf-specs/blob/v0.5.2/protos/sigstore_trustroot.proto) file, for offline checks, or the JSON Lines that `gh attestation trusted-root` prints. That output also holds GitHub's own instance, which signs attestations of **private** repositories: `-tuf` does not fetch it, so use `gh attestation trusted-root > trusted_root.jsonl` for those.

### Three separate answers

For each record from a Sigstore bundle, `origin-trace-keyless verify` keeps three questions apart and records them on the evidence:

| Field | Question | Values |
|---|---|---|
| `checks.signature` | Does the signature verify? The DSSE signature, the certificate chain **at the time a log or timestamp authority vouches for**, the log entry, and that the statement names the subject digest recorded in the graph | `valid`, `invalid`, `unverifiable_no_timestamp` |
| `checks.identity` | Is the signer trusted? The certificate against `identities`, or the bundle's key against `keys` | `trusted`, `revoked`, `untrusted` |
| `signed_at` | When was it signed? The time a transparency log entry (with its inclusion promise) or an RFC 3161 timestamp authority verified; the latest, if there are several. `claimed_at` never counts | RFC 3339, or absent |

`verification` summarizes them:

| `verification` | When |
|---|---|
| `valid` | signature valid, identity trusted |
| `identity_mismatch` | signature valid, but the certificate matches no trusted identity. The reason names which field differs |
| `revoked_key` | signature valid, identity or key revoked, and no verified `signed_at` before `revoked_at` |
| `valid_at_signing_revoked_now` | signature valid, identity or key revoked, and `signed_at` is before `revoked_at` |
| `invalid_signature` | the signature does not verify. A keyless bundle **without a verifiable timestamp** is one too, with `checks.signature: unverifiable_no_timestamp`: its certificate expired minutes after signing, and only a trusted time shows it was valid when used |
| `unknown_key` | a bundle signed with a key the trust root does not list |

A bundle signed with a key and logged in Rekor or timestamped by a TSA is checked the same way; without either it verifies, but gets no `signed_at`. The key is the one the bundle's `publicKey.hint` names. A `keyid` on the DSSE signature is only a hint, as for `import intoto`, so a bundle whose signature carries one (`"keyid": "ci"`) verifies as one without it.

### Revoked after signing

A key or identity revoked today may have signed honestly before. `revocation_reason` says which case applies:

- `compromised` (the default): the key may have signed anything, at any time. Nothing it signed counts.

**A compromised identity added later needs a new match.** Evidence that `origin-trace-keyless` checked records, as `signer`, the identity its certificate matched at that time. If you later revoke **that** identity, `impact`, `coverage` and `audit` with `-trust` apply it at once. If you instead add a **new** compromised entry (for example a narrower one for one workflow, under another `id`), it takes effect only with `-reverify` (which counts keyless evidence as `unverified`) or after `origin-trace-keyless verify -write`, which matches each certificate again. Until then, `impact` and `audit` with `-trust` print a note naming the compromised identities and how much keyless evidence they could not check.
- `rotated`: it was retired in an orderly way.

Evidence that is `valid_at_signing_revoked_now` counts as **`revoked_key` by default**. It counts as `valid` only when **both** hold:

1. the policy sets `"accept_signed_before_revocation": true`;
2. the trust root gives the key or identity `"revocation_reason": "rotated"`.

The signing time must be verified: evidence without `signed_at` (a plain DSSE envelope, a bundle without log entry or timestamp) never benefits, whatever its `claimed_at`. A signature at the very second of `revoked_at` does not count as before; `signed_at` is rounded up to the second. When a trust root revokes a signer after the graph was written, `impact` and `audit` with `-trust` re-evaluate stored evidence from its `signed_at`. `coverage` has no policy, so it never counts such evidence as valid.

### origin-trace and keyless evidence

- `import intoto` records keyless bundles as `unverified` and says to run `origin-trace-keyless verify -write`. The check goes in `recheck`, next to what the import stored ([graph format](graph-format.md#the-last-check)), so importing the bundle again changes nothing. Run `verify -write` again after importing other bundles.
- `origin-trace verify` cannot check these records. It reports them as `needs_keyless`, which is not a discrepancy (exit 0).
- `signed_at` and `checks` count only while a record backs them. Evidence with no source record keeps neither under `-reverify` or `origin-trace-keyless verify -write`, and without `-reverify` a recorded `signed_at` can only downgrade, never lift `revoked_key`.
- `impact`, `coverage` and `audit` without `-reverify` use the recorded status, like any other. With `-reverify`, records only `origin-trace-keyless` can check count as `unverified`, with a note; the audit report says so in its limitations.
- `origin-trace-keyless verify` without `-write` is the check for such graphs: exit 4 when the graph claims more than the bundles support, as for `verify`.

## Re-verifying recorded evidence

`verify` re-reads the records that evidence was imported from, instead of trusting what `graph.json` says:

```console
$ origin-trace verify -g examples/slsa-build/graph.json -trust examples/slsa-build/trust.json
verified 10 evidence: ok=10
```

Importers record two fields on each evidence:

- `source`: the attestation or report file, relative to the graph file's directory;
- `source_digest`: the `sha256` of the signed payload, or of the JSON value if the record has no DSSE envelope.

For each evidence, `verify` takes these steps:

1. Opens `source`. Files are read only inside `-base` (default: the graph's directory) through Go's `os.Root`, so `..`, absolute paths and symlinks cannot reach other files.
2. Finds the record by `source_digest`.
3. Checks every signature of the record again, with every key of the trust root, in every envelope of the file that holds it. When the import recorded that a key or identity verified the record, what that one gives now decides: if it no longer verifies it, the result is `invalid_signature`. Otherwise the best result decides.
4. Checks that the record produces **this** evidence **on this edge**. For in-toto, the dependency and subject digests must match the two ends of the edge, and `builder`, `claimed_at`, `signer` and the digests must match the record. For influence, some result of the report must give all of it: `method`, `score`, `stderr`, `claimed_at`, the `relation` and `ref` it states, and a `from` and `to` that mean the ends of the edge, looked up [as import does](importing.md#importing-influence-measurements).

| Result | Meaning | Discrepancy |
|---|---|---|
| `ok` | the record verifies as stored and produces this evidence | |
| `upgraded` | stored weaker (e.g. `unverified`), the record verifies as `valid` | |
| `status_changed` | both below `valid`, but different | |
| `downgraded` | stored `valid`, the record does not verify as `valid` | **yes** |
| `content_mismatch` | the record does not produce this evidence: wrong edge, or a field differs (e.g. an edited score) | **yes** |
| `record_not_found` | no record in the file has `source_digest` (file replaced or edited) | if stored `valid` |
| `source_missing` | the file does not exist | if stored `valid` |
| `outside_base` | the file is outside `-base`; not opened | **yes** |
| `unbacked_valid` | stored `valid` or `valid_at_signing_revoked_now`, but there is no source file (none recorded, or a URL or identifier). With `-reverify` and `verify -write` the evidence becomes `unverified`, and its `signed_at` and `checks` are dropped | **yes** |
| `skipped` | nothing to re-verify: unsigned evidence, OpenLineage run IDs, hand-written evidence that claims nothing. Also `revoked_key` with no source file, with the reason `no source record; signing claims dropped`: it stays `revoked_key`, but with `-reverify` and `verify -write` its `signed_at` and `checks` are dropped, and a `key_revoked` event lists it as a claim whose signature was not checked | |
| `needs_keyless` | the record is a Sigstore bundle signed keyless (or evidence that origin-trace-keyless checked): only `origin-trace-keyless verify` can check it. Unlike `skipped`, there is a signature to check; `impact`, `coverage` and `audit` with `-reverify` count it as `unverified`, and the audit report lists it under its limitations | |

A discrepancy means the graph claims more than its records support. `verify` then exits with `4`. `-o` writes the full report as JSON, starting with `schema: "origin-trace/verify-report/v1"`, and never changes the graph.

The stored status compared here is that of the [last check](graph-format.md#the-last-check) when there is one. So after `origin-trace-keyless verify -write` has stored a failed check, the graph no longer claims more than the record, and the next `verify` exits 0, except for `content_mismatch` and `outside_base`, which are reported every time.

**Importing a file again after it changed at the same path** leaves two pieces of evidence, and the file holds the record of one. `verify` then reports the other as `record_not_found`, a discrepancy when it was `valid`. Give each measurement or build its own path, or import into a new graph.

`impact -trust trust.json -reverify` runs `verify` first and analyses a copy of the graph with the re-verified statuses:

- An edited score or a record that is not in its file counts as `invalid_signature`, so the evidence never counts.
- Evidence whose source file is missing or outside the base, or that only `origin-trace-keyless` can check, counts as `unverified`, and so does `valid` evidence with no source.
- Evidence imported as `invalid_signature` stays so until its record verifies as `valid`.
- A measurement that the check did not confirm keeps its edge from clearing ([propagation](propagation.md#when-a-measurement-clears-an-edge)).
- Unlike `-trust` alone, `-reverify` may **upgrade** `unverified` evidence whose signature really verifies.

Discrepancies are printed to stderr.

**OpenLineage evidence is not re-verified, `from_datasets` and `to_datasets` included.** An OpenLineage record is not signed, and the graph does not keep the event files it came from (only the run ID, as `ref`), so `verify` has nothing to read it again from and reports it `skipped`. The datasets a run named an end as are as trustworthy as the rest of that evidence: whoever can edit the graph can remove a name, and so hide that a run named two versions, as they can remove the edge itself. An edit made between imports shows in the [import reports](audit.md#import-reports-and-the-graph): each holds the sha256 of the graph before and after its write, and `audit -import-report` reports the chain `stale` or `broken` when a write has no report. Re-reading OpenLineage evidence needs the graph to keep the run's events ([#136](https://github.com/Vdtry-06/origin-trace/issues/136)).

Graphs written before v0.7.0 have no `source_digest`. For their in-toto evidence, `verify` uses `ref` as the file, but only when `ref` looks like a path, and tries every statement in it. Influence evidence from those graphs cannot be re-verified.

When sources are outside the graph's directory, pass `-base`. For example, `examples/openlineage` reads `../slsa-build`:

```sh
origin-trace verify -g examples/openlineage/graph.json -trust examples/slsa-build/trust.json -base examples
```

## Verifying a release binary

Each binary has SLSA build provenance, signed through GitHub Artifact Attestations by the [release workflow](../.github/workflows/release.yml). To check that a file was built by that workflow from this repository:

```sh
gh attestation verify origin-trace_v0.3.1_linux_amd64 --repo Vdtry-06/origin-trace
sha256sum -c checksums.txt --ignore-missing
```

The first command checks the provenance signature and that the file's digest matches it. The second only checks the download against `checksums.txt`, which comes from the same release and so does not prove origin on its own.

### Offline, with the attached bundle

Releases after v0.11.0 also attach the signed provenance itself, `origin-trace_<tag>.intoto.jsonl`: one [Sigstore bundle](https://github.com/sigstore/protobuf-specs/blob/v0.5.2/protos/sigstore_bundle.proto) (`application/vnd.dev.sigstore.bundle.v0.3+json`) per line, as written by the attestation action. Its subjects are every binary and SBOM of the release. With it, verification does not need GitHub's attestation API:

```sh
gh attestation verify origin-trace_<tag>_linux_amd64 \
  --repo Vdtry-06/origin-trace \
  --signer-workflow Vdtry-06/origin-trace/.github/workflows/release.yml \
  --bundle origin-trace_<tag>.intoto.jsonl
```

The signature is a keyless Sigstore signature (a short-lived Fulcio certificate for the release workflow, logged in Rekor). `gh attestation verify` checks it, and so does [`origin-trace-keyless`](#keyless-signatures).

origin-trace reads the same file as lineage: `origin-trace import intoto origin-trace_<tag>.intoto.jsonl -into graph.json` adds the release's binaries and SBOMs, each derived from the tagged source commit. For v0.11.1 that is 13 artifacts and 12 edges. Because the signature is keyless, the evidence is recorded as `unverified` until `origin-trace-keyless verify -write` checks it ([example](../examples/keyless/README.md)).

### The keyless verifier

Releases that include `origin-trace-keyless` ship it the same way, under its own names: `origin-trace-keyless_<tag>_<os>_<arch>[.exe]`, an SBOM for each, all listed in the same `checksums.txt`, and a **separate** provenance bundle, `origin-trace-keyless_<tag>.intoto.jsonl`, whose subjects are only those files:

```sh
gh attestation verify origin-trace-keyless_<tag>_linux_amd64 \
  --repo Vdtry-06/origin-trace \
  --signer-workflow Vdtry-06/origin-trace/.github/workflows/release.yml \
  --bundle origin-trace-keyless_<tag>.intoto.jsonl
```

Its SBOM lists sigstore-go and every module it links. `origin-trace`'s SBOM stays as described below: the release workflow fails if an `origin-trace` binary links any module, and CI checks that its packages are all from the standard library.

### SBOM

Releases after v0.11.0 include, for each binary, an SBOM: `origin-trace_<tag>_<os>_<arch>[.exe].spdx.json`, in **SPDX 2.3 JSON**, generated by [Syft](https://github.com/anchore/syft) v1.57.2 in the release workflow. The SBOM is listed in `checksums.txt` and is a subject of the same build provenance, so it is checked the same way:

```sh
gh attestation verify origin-trace_<tag>_linux_amd64.spdx.json --repo Vdtry-06/origin-trace
jq -r '.spdxVersion, (.packages[] | "\(.name) \(.versionInfo)")' origin-trace_<tag>_linux_amd64.spdx.json
```

**What it covers:** the Go binary only. Syft reads the binary's embedded build information, so the SBOM lists the main module, its module dependencies (none today: origin-trace uses the Go standard library only) and the Go standard library with its version. It does not cover `case-study/` (Python, PyTorch), which is not shipped in any release, nor the GitHub Actions used to build.
