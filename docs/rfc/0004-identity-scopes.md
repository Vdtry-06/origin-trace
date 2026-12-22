# RFC 0004: Identity scopes in the trust root

| | |
|---|---|
| Status | Accepted; implemented for v0.26.0, except the forgery count of acceptance criterion 5, which waits for RFC 0003 ([§9](#9-acceptance-criteria)); `min_signers` deferred (pilot need). Open questions answered 2026-12-22 ([§10](#10-decisions)). |
| Before implementation | Done 2026-12-22: TUF §4.5 read verbatim; its row in [§7](#7-related-work) is corrected. |
| Created | 2026-12-15 |
| Depends on | [verification and trust roots](../verification.md), [graph format](../graph-format.md), [RFC 0003](0003-forgery-cost.md) |

Today a key or keyless identity in `trust.json` is trusted for **everything**. Any trusted key can sign a statement about any artifact, from any builder, of any evidence type. [RFC 0003](0003-forgery-cost.md#2-what-the-trust-model-allows-today) showed the consequence: one trusted key can fake every signed edge, so "how many identities would an attacker need" is 1 for every finding. This RFC proposes an optional **scope** per key and identity: what it is trusted to attest. It draws on in-toto layouts, TUF delegations and SLSA roots of trust ([§7](#7-related-work)). It covers the effects on `verify`, `impact` and RFC 0003, and the compatibility rules. A trust root without scopes behaves exactly as now.

## 1. Proposal

```json
{
  "version": "origin-trace/trust/v1",
  "keys": [
    {"keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": "...", "status": "trusted",
     "scope": {"evidence": ["execution", "integrity"],
               "builders": ["https://ci.example.com/runners/cpu"],
               "subjects": ["s3://example-raw", "s3://example-raw/*", "photos-clean.tar"]}},
    {"keyid": "gpu-runner-2026", "algorithm": "ed25519", "public_key_pem": "...", "status": "trusted",
     "scope": {"evidence": ["execution", "integrity"],
               "builders": ["https://ci.example.com/runners/gpu"]}},
    {"keyid": "influence-lab", "algorithm": "ed25519", "public_key_pem": "...", "status": "trusted",
     "scope": {"evidence": ["influence"], "methods": ["loo-retrain-v1"]}}
  ],
  "identities": [
    {"id": "release", "issuer": "https://token.actions.githubusercontent.com",
     "source_repository": "https://github.com/example/models", "status": "trusted",
     "scope": {"evidence": ["execution", "integrity"], "subjects": ["models/*"]}}
  ]
}
```

### 1.1 Dimensions

A scope has up to four dimensions. An absent dimension means **any**. A dimension that is present must be a non-empty list. Within a list, values are alternatives (OR). Across dimensions, all present ones must match (AND).

| Dimension | Matched against | Signed? |
|---|---|---|
| `evidence` | the evidence types the record produces: an in-toto statement gives `execution` and `integrity`, a signed influence report gives `influence` | yes: the type follows from the signed payload's `predicateType` |
| `builders` | SLSA provenance `runDetails.builder.id` | yes, inside the statement |
| `subjects` | every subject of the statement (its `name`, or its `uri` when it has no name), or every result's `to` of an influence report; **all** must match | yes |
| `methods` | an influence report's `method` | yes |

Every dimension is matched against **signed content**, never against `graph.json`, which anyone who can edit the file can change. The request also asked for a dimension on the kind of artifact (model, dataset). That kind is not in the signed record: `import intoto -subject-kind` sets it, and OpenLineage assumes it. So a scope on kind would limit mistakes, not attacks, and the RFC leaves it out ([§10](#10-decisions), decision 1).

Patterns are exact strings, or a prefix that ends in `/` followed by a single trailing `*`: `s3://example-raw/*`, `models/*`. There are no other wildcards and no character classes, so two implementations cannot disagree on what a pattern matches. A prefix pattern covers everything below its `/`, at any depth, and nothing beside it: `s3://example-raw/*` does not match `s3://example-raw-evil/x`, which a prefix without the `/` would. Any other pattern (`*` elsewhere, a `*` not after `/`, `?`, `[`) is refused when the trust root is loaded, with an error that names the entry.

**Canonical form before matching.** A subject that is a URI, and a pattern that is one, are put in the form `import` gives them ([places and uris](../importing.md#places-and-uris)) before they are compared: scheme and host lowercased, percent-encoding made canonical, default port and one trailing `/` removed. `import` keeps `.` and `..` segments in object-store URIs (`s3`, `gs`, Azure), where they are part of a key, so normalization cannot remove them there. The scope check therefore refuses them instead:

- a subject whose path has a `.` or `..` segment, or that is a URI normalization rejects (a query, a fragment, user information), matches **no prefix pattern**: only an exact pattern equal to it after normalization. `s3://example-raw/../other/x` does not match `s3://example-raw/*`;
- a subject with an escaped separator, `%2F` or `%5C` in either case, matches **no prefix pattern** either, URI or plain name: a tool that decodes it reads more segments, perhaps `..`, than the check sees (`s3://example-raw/a%2F..%2Fb`). An exact pattern can still name it. Added after the self-review of 2026-12-22;
- a pattern with a `.` or `..` segment, or one that is not normal (its normal form differs from it, apart from case of scheme and host), is refused at load;
- a subject without a scheme is not a URI (an in-toto subject name such as `models/resnet.safetensors`). It is compared byte for byte, with the same rule on `.` and `..` segments. A pattern is a URI pattern exactly when it has a scheme, and a URI pattern never matches a subject without one, nor the reverse.

The normalized pattern loses its trailing `/` as a location, so a key trusted for the prefix itself, `s3://example-raw` (as OpenLineage names a whole bucket or prefix), lists it as an exact pattern as well, as in the example above. Written with the trailing `/`, `s3://example-raw/` is not in normal form and is refused, with the form to write.

Because all present dimensions must match, a record that does not carry what a dimension asks about is out of scope: a provenance has no `method` and an influence report no builder, so a key with both `builders` and `methods` covers neither. One key per kind of record is the way to use both. Such a scope is not an error, since it only makes records `out_of_scope`, but loading it warns, naming the entry; so does `builders` with an `evidence` list that has no provenance type, and `methods` with one that has no `influence`.

### 1.2 What a step is

in-toto binds keys to **steps** of a layout. origin-trace has no layout. The nearest thing to a step that a record signs is its builder (SLSA) and, for an OpenLineage run, its job. OpenLineage events are not signed, so a job cannot be bound to a key. `builders` is therefore the step dimension. It follows SLSA's roots of trust, a map from (builder public key identity, `builder.id`) to a build level.

### 1.3 Threshold

in-toto's `threshold` asks for several pieces of link metadata per step. The proposed equivalent is **not** in the trust root. The trust root says *who* may attest *what*. A threshold says *how many*, which is a matter of policy. So:

- the impact policy gets an optional `min_signers` (default 1): an edge counts as verified only when its counted records were verified, in scope, by at least that many distinct keys or identities;
- an edge below it is `needs_review`, with the note "verified by 1 of 2 required signers".

This changes `graph.json` (a policy field), so it is listed as a second, separable part ([§5](#5-compatibility)). It can be approved or deferred independently of scopes.

## 2. A new verification result

A signature that verifies with a trusted key, over a record outside that key's scope, gets a new status, `out_of_scope`. It is the same kind of answer as `identity_mismatch` for keyless records: the signature is good, but the trust root does not vouch for this signer here.

- It is treated as unverified, like `unknown_key`: under `require_verified` it never counts towards `affected` or `cleared`, and the finding stays `needs_review`, with the reason in the report ("ci-runner-2026 is trusted for builders …, not …"). Without `require_verified`, unverified records count today, so an out-of-scope one counts as any unsigned record does. Excluding it there would not protect anything: an attacker would strip the signature, and the record would count as unsigned. Scopes, like signatures, protect under `require_verified`.
- **One exception, more cautious than an unsigned record.** Under `require_verified`, an `out_of_scope` influence measurement whose score plus its margin (as `decide` computes it) reaches the threshold keeps the edge from clearing: the edge is `needs_review`, with the note "influence 0.1 < threshold 0.5, but a measurement of 0.9 out of its signer's scope (…) keeps it from clearing". It still never makes an edge `affected`. Without this, adding scopes to a trust root could clear an artifact that the same root without scopes marks `affected` or `needs_review`: the measurement that kept it from clearing would no longer count. With it, scopes only downgrade (property test, §9). An unsigned measurement does not block a clear today (`TestRemovingHighestMeasurementMayClear`), so here `out_of_scope` is more cautious than `unsigned`. This is not a new hole: stripping the signature makes the record unsigned, so it no longer blocks, but whoever can do that can also delete the record, which has the same effect today. Whether unsigned measurements should block a clear as well is a separate question, since it changes conclusions without scopes.
- The evidence's `signer` is the key that verified the signature, as for `valid`, so `key_revoked` and RFC 0003 can name it.
- `verify` reports the reason: "key ci-runner-2026 is trusted for builders https://ci.example.com/runners/cpu, not https://evil.example.com".

## 3. Effects

| Component | Change |
|---|---|
| `import intoto` / `import influence` with `-trust` | after the signature check, the scope check; `valid` becomes `out_of_scope` when it fails |
| `origin-trace verify` | re-checks scope from the record. A graph that stores `valid` for an out-of-scope record is **downgraded**, a discrepancy (exit 4) |
| `impact -trust` (without `-reverify`) | may downgrade `valid` to `out_of_scope` from the graph's own fields: the evidence type, the builder of execution evidence, the method of influence evidence. Execution and integrity evidence are judged together, as the provenance that gives both, so the answer and its reason are `verify`'s. It can only downgrade, as today. Subjects, and the builder behind integrity evidence, are not in the graph: the full check from the record is `verify` or `-reverify` |
| `origin-trace-keyless verify` | the same scope check for identities, after the identity match |
| `coverage`, `audit` | `out_of_scope` evidence is listed with edges without a valid signature; the audit's verification counts get the new status |
| gap ranking ([RFC 0002](0002-gap-leverage.md)) | an `out_of_scope` record under `require_verified` is an `unverified` gap. Its fill is a record of the same run signed by a key or identity whose scope covers it; the action says so and gives the scope. The test that fills every gap by import covers it |
| RFC 0003 | forgery cost becomes meaningful: forge(f) is a minimum label path over the edges each identity may sign. Without scopes it stays 0 or 1. Dependence and attribution are unchanged, except that out-of-scope records do not count. With `min_signers` = k, an edge falls when fewer than k of its signers remain, so removing one identity no longer drops it |

## 4. Trust root without scopes

A key or identity without `scope` is trusted for everything, as today. A trust root in which no entry has a scope:

- keeps `version` `origin-trace/trust/v0` (or none), so releases before this change still read it;
- produces exactly today's statuses and reports. All existing tests run unchanged against it, and a property test checks it: for random graphs and unscoped trust roots, every command's output with and without the scope code is byte-identical.

## 5. Compatibility

| Change | Old release reading it | Rule |
|---|---|---|
| `scope` in `trust.json` | refuses: `trust.Load` rejects unknown fields | a trust root with any scope is written as `origin-trace/trust/v1`. An old release then says "trust root format origin-trace/trust/v1 is not read by this release …; upgrade". This release reads v0 and v1 |
| `out_of_scope` in `graph.json` | refuses with the existing "unknown value … upgrade" error (`verification` is a closed enum) | written only when the trust root has scopes, so graphs verified against unscoped roots stay readable by old releases |
| `out_of_scope` in verify and audit reports | schema additions | additive under the same schema names, as their compatibility rule allows |
| `min_signers` in a policy (§1.3) | refuses (unknown field) | the part to approve or defer on its own |

No existing field changes meaning, and no exit code changes.

## 6. Cost

A scope check is a few string comparisons per verified record, after a signature check that dominates `verify` today (about half its CPU time, [perf notes](../perf/notes.md#verify-each-record-once-in-parallel)). Re-verification at 100K and 1M is expected to stay within the spread of the current numbers. That is an expectation, to be measured once with scopes on every key.

*Measured on 2026-12-22, once each, on the `origin-perf` graph of 100,000 nodes at density 1.5 (150,218 edges, 300,436 evidence, one key), on Windows 11: `verify` took 2.96 s with the trust root as generated and 2.78 s with that key scoped to `evidence` and `builders`. The difference is within the spread of a single run. `subjects` was not measured: the generated subject names have no `/`, so no prefix pattern can cover them.

## 7. Related work

| Source | What it has | What this RFC takes |
|---|---|---|
| in-toto spec v1.0.0 (2023-06-02), §4.3.1 | a layout step's `pubkeys`: "the keys that can sign the link metadata that corresponds to this step"; `threshold`: "how many pieces of link metadata must be provided to verify this step"; the layout is signed by the project owner and expires (§4.3, §5.2) | keys bound to what they may attest; the threshold as `min_signers`. The spec text read does not say that threshold links must come from distinct keys or agree; this RFC requires distinct signers explicitly |
| in-toto §4.3.3 artifact rules (MATCH, ALLOW, DISALLOW, REQUIRE, CREATE, DELETE, MODIFY) | which materials and products a step may have | the idea of `subjects` patterns. The rule language is not adopted: the lineage graph already chains steps by digest |
| TUF specification, version 1.0.37 (last modified 8 October 2026), §4.5 "File formats: targets.json and delegated target roles", read verbatim on 2026-12-22 | a delegated role has `name`, `keyids`, `threshold`, `terminating`, and `paths` or `path_hash_prefixes` ("exactly one of them should be set"). `paths` is "a list of strings, where each string is a PATHPATTERN describing a path that the delegated role is trusted to provide". PATHPATTERN "supports the Unix shell pattern matching convention for paths" (`*`, `?`), and "a path separator in a path SHOULD NOT be matched by a wildcard". Clients "MUST check that a target is in one of the trusted paths of all roles in a delegation chain". For thresholds, "each SIGNATURE which is counted towards the THRESHOLD MUST have a unique KEYID" (§5.3, step 4) | a key trusted only for listed names, as `subjects`. Three differences, on purpose: (1) TUF patterns are shell globs whose `*` should not cross a separator; here a pattern is an exact string or a prefix with one trailing `*`, which crosses `/` (`s3://example-raw/*` covers nested objects), so that two implementations cannot disagree (§1.1); (2) there is no delegation chain, so no `terminating` and no order of roles: a trust root is one flat list; (3) no `path_hash_prefixes`, which split targets among roles for load, not for trust. `min_signers` counting distinct signers matches TUF's unique KEYID rule |
| SLSA v1.1 "Verifying artifacts", step 1 | roots of trust as "a map from (builder public key identity, `builder.id`) to (SLSA Build level)"; checking the expected builder "to prevent an adversary from building the correct code on an unintended platform" | the `builders` dimension |
| Sigstore keyless identities, as origin-trace reads them | issuer, repository, signer workflow, ref ([trusted identities](../verification.md#trusted-identities)) | identities already restrict *who*. Scopes add *what* |

**Already known**: everything in §1 has a counterpart above. **Possibly new**: nothing claimed. **Not enough evidence**: whether pilot teams would maintain scopes. A scope that is too narrow turns valid records into `out_of_scope` and findings into `needs_review`. The pilot kit should report how often that happens before scopes are recommended.

## 8. What it does not do

- It does not sign or distribute `trust.json`. A scope is as trustworthy as the file, as keys are today. Signing the trust root, and protecting against rollback (in-toto points to TUF for this), is a separate question.
- It does not bind OpenLineage jobs to keys: the events are unsigned.
- It does not adopt in-toto's step chaining or artifact rules.

## 9. Acceptance criteria

1. **Unscoped equals today.** Every existing test passes unchanged, and the property test of §4 holds. *As implemented:* every existing test and golden file passes unchanged; a root without scopes gives the same signature results with and without a claim (`TestUnscopedRootIgnoresClaim`) and the same analysis whether it says v0, v1 or no version (`TestUnscopedRootVersionsAgree`). Added on 2026-12-22: on the same random graph, a root with scopes never clears more than the same root without them and never turns a finding into `cleared` (`TestPropertyScopesOnlyDowngrade`, 20,000 graphs, half under `require_verified`), and the gap ranking agrees with filling each gap in the graph under scoped roots (`TestPropertyGapLeverageScoped`).
2. **Each dimension.** Fixtures in `pkg/trust/testdata`: a record in scope, and one out of scope for each dimension, for keys and for keyless identities. Each gets the expected status at import, in `verify` (including the downgraded discrepancy) and in `impact -trust`.
3. **Patterns.** Exact and `/*` matching. Anything else in a pattern (`*` elsewhere, `*` not after `/`, `?`, `[`, a `.` or `..` segment, a pattern that is not normal) is a load error that names the entry. Under `s3://example-raw/*`: `s3://example-raw/a/b` and `S3://EXAMPLE-RAW/a` match; `s3://example-raw-evil/x`, `s3://example-raw/../other/x`, `s3://example-raw/./a` and `s3://example-raw/a?x=1` do not; `s3://example-raw` matches only an exact pattern; `s3://example-raw/a%2Fb` and `s3://example-raw/a%2fb` are the same subject, and neither matches a prefix pattern (an escaped separator).
4. **Compatibility.** A scoped root is refused by the current release's reader with the version message. An unscoped root written by the new release is byte-identical to today's format.
5. **RFC 0003.** On `examples/slsa-build` with scopes binding each runner to its builder, a record of the GPU step signed by `ci-runner-2026` becomes `out_of_scope`, and forge(model) = 2. *Implemented in part:* the record becomes `out_of_scope` at import, the model is `needs_review` under `require_verified` with the reason, and a graph edited back to `valid` is a `verify` discrepancy (`TestScopeSLSABuild`). forge(model) = 2 is checked when RFC 0003 is implemented.
6. **Cost.** Measured once at 100K with scopes on every key (§6).

## 10. Decisions

Answered on 2026-12-22.

1. **No kind dimension.** The kind of an artifact is not signed content (§1.1).
2. **`min_signers` is deferred** until a pilot needs it. §1.3 stays as the design; a policy with `min_signers` stays an unknown field.
3. **All subjects must match.** One subject outside the scope makes the whole record `out_of_scope`, since a signature covers the whole statement.
4. **Import, do not refuse.** An out-of-scope record is imported with `out_of_scope`, treated as unverified (§2), and the report says why, so that `coverage` and `audit` can show it.
5. **Prefix patterns end in `/`** (§1.1). Any other pattern is refused at load.
6. **Canonical URIs before matching** (§1.1): normalized as `import` does, and a `.` or `..` segment, which object-store URIs keep, matches no prefix pattern.
7. **An out-of-scope measurement keeps an edge from clearing** under `require_verified` (§2), so that scopes only downgrade, with no exception. Decided 2026-12-22, after the property test found that treating it exactly as unverified could clear more.
8. **Gap kind.** An out-of-scope record is an `unverified` gap (§3), as decision 4 treats it as unverified.
