# Graph format (`graph.json`)

This page describes `origin-trace/v0`, the lineage document read by `validate`, `impact` and `dot` and written by `import`. The Go definitions are in [`pkg/lineage/model.go`](../pkg/lineage/model.go). A field this release does not know is an error that names the field and says to upgrade, and so is an unknown value of an enumerated field (evidence `type`, `verification`, `outcome`, `checks`, a policy's `trigger` and `accept_evidence`): reading past it could give a wrong result, for example an edge counted as bound by digest when a newer field says it is not. Releases before v0.21.0 print only the JSON error. The file is UTF-8 JSON; a UTF-8 byte order mark at its start is ignored, and a UTF-16 file is refused ([file encoding](importing.md#file-encoding)). `origin-trace validate` reports **errors**, which make the graph unusable for `impact` and `dot`, and **warnings**, which do not. The rules are listed per field below and summarised in [Validation](#validation).

```json
{
  "version": "origin-trace/v0",
  "artifacts": [ /* Artifact */ ],
  "edges":     [ /* Edge */ ],
  "policies":  [ /* Policy, optional */ ]
}
```

`version` is the format. This release reads `origin-trace/v0`, and every import writes it. A missing `version` is read as `origin-trace/v0` with a warning. Any other value (another major version such as `origin-trace/v1`, or an unknown string) is an error: the graph is not analysed, and `import` does not rewrite it, because reading another format as v0 could misread its fields. New fields of v0 are always optional (`omitempty`), so a graph written by an older release still reads; the graphs of every earlier release's examples are kept in [`pkg/impact/testdata/compat`](../pkg/impact/testdata/compat) and checked in CI.

**Canonical order.** Every write (`import`, `origin-trace-keyless verify -write`) puts the graph in one order, so the file depends on what the graph holds, not on the order it was imported in:

- artifacts by `id`; in each artifact, `aliases` as strings and `name_joins` by `source`, `dataset`, `uri`;
- edges by `from`, then `relation`, then `to`;
- the evidence of each edge by `type`, `ref`, `source_digest`, `from_digest`, `to_digest`, `method`;
- policies by `id`; a policy's own lists stay as written.

Artifact and policy `id`s are unique, so they never tie. Two edges, or two evidence records on one edge, with the same key are ordered by their JSON encoding. Fields keep the order shown on this page, the file is indented by two spaces and ends with a newline, and `<`, `>` and `&` in strings are written as `<`, `>` and `&`, as Go's `encoding/json` does. A graph written before v0.21.0 is put in this order the next time an import writes it. An artifact keeps the `name`, `uri` and declared `kind` of the first record that gave one, so records that disagree on them, and joins by name, can still give a graph that depends on import order ([limits](limits.md)).

## Artifact

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Unique ID. Empty or duplicate → error. Artifacts imported from in-toto get `<alg>:<first 12 hex chars of the digest>`, e.g. `sha256:2329964a2db7`. Datasets imported from OpenLineage get `<namespace>/<name>`, unchanged, e.g. `s3://bucket/path`, except that a `postgres://` namespace has its scheme and host lowercased ([joining warehouse tables](importing.md#joining-warehouse-tables)); or `<namespace>/<name>@<datasetVersion>` when they carry a `version` facet, unless their `originTrace_digest` facet matches an artifact already in the graph. |
| `kind` | string | no | Free text, e.g. `dataset`, `model`, `artifact`. `dot` draws `dataset` as a cylinder; coverage evaluates `model` and `dataset`. `import intoto` writes `artifact` unless `-subject-kind` / `-dependency-kind` are given. |
| `kind_assumed` | bool | no | `true` when `kind` is a default an importer gave rather than a kind someone declared: `import openlineage` writes `dataset` with it, and `import intoto` for a table it creates without `-dependency-kind dataset`. A declared kind replaces an assumed one ([importing](importing.md#importing-in-toto--slsa-provenance)). Omitted when false; a graph without it (any graph written before v0.16.0) has only declared kinds. Releases before v0.16.0 refuse a graph that has it, as they refuse any field they do not know. |
| `name` | string | no | Human-readable name (imported: the descriptor's `name`, else its `uri`). |
| `digest` | string | no | `<alg>:<lowercase hex>`, e.g. `sha256:…`, `sha3_256:…`, `gitCommit:…`. Another form is a warning. Integrity evidence is checked against it. |
| `version` | string | no | One version of a dataset that changes over time, e.g. an OpenLineage `datasetVersion` (a table snapshot). Self-reported: only `digest` binds content. Set together with `series`, or neither → error. Added in v0.11.0; older graphs simply lack it. |
| `series` | string | no | The dataset across its versions, e.g. `<namespace>/<name>`. Versions of one series are grouped, never linked by an edge. An event or policy whose target is a series applies to every version of it, plus an unversioned artifact with that ID if there is one. A series may not be the ID of a version → error. |
| `aliases` | string[] | no | IDs of other versions of the same `series` whose content (digest) is this artifact's. Same content is the same artifact, but every version a producer declared stays addressable: an event or policy on an alias applies to this artifact. Needs a `series`; an alias that is also an artifact ID, a series, or another artifact's alias → error. |
| `uri` | string | no | Where a record says the artifact lives, normalized (RFC 3986 §6.2.2–6.2.3: lowercase scheme and host, canonical percent-encoding of the path as written, only unreserved characters decoded; no dot segments except in object-store keys; no default port; one trailing `/` removed unless the path ends in `//`; see [importing](importing.md#joining-by-uri)). Normalization changed after v0.13.0 (#32). Written by `import intoto` from a descriptor's `uri`. For a Postgres table joined by name (v0.14.0), it is the table `postgres://{host}:{port}/{database}.{schema}.{table}` with lowercase scheme and host and nothing else changed (port kept), also on its versions; OpenLineage never writes it for a table ([joining warehouse tables](importing.md#joining-warehouse-tables)). Never holds user information, except an Azure container name (`wasbs`, `wasb`, `abfs`, `abfss`): a URI with any other user information, possibly a credential, is not recorded. A location is a name: only `digest` binds content. Added in v0.12.0. |
| `name_joins` | object[] | no | Records joined to this artifact **by URI alone**, without a digest: `{"source": "openlineage", "dataset": "<namespace>/<name>", "uri": "<normalized uri>"}`. For a warehouse table (v0.14.0), `dataset` is the OpenLineage ID (`<namespace>/<name>` or `…@<version>`) and `uri` the table. A join by name is weaker than a join by digest; `coverage` lists such artifacts and `audit` marks them. Each `uri` must equal the artifact's `uri` → else error. Added in v0.12.0. |

## Edge

An edge states that `to` was derived, at least in part, from `from`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `from`, `to` | string | yes | Artifact IDs. An unknown ID, a self-edge or a cycle is an error. |
| `relation` | string | yes | Free text, e.g. `trained_on`, `merged_from`. in-toto imports use `built_from`; OpenLineage imports use `<job namespace>/<job name>`. The relation is a label: `impact` never reads it to decide how an event propagates (that comes from the evidence). Empty or missing → error. |
| `evidence` | Evidence[] | no | Empty or missing is a warning. Descendants reached only through such an edge become `needs_review`. |

**Edge key.** Output names an edge by its key, `from -[relation]-> to`: the `edge` of each hop in `impact` and `audit`, coverage items, provenance conflicts, `verify` findings and validation messages. When `from`, `relation` or `to` contains ` -[`, `]-> ` or `"`, all three parts are written as Go-quoted strings instead, as in `"x -[r]-> y" -["r"]-> "z"`. A key in the plain form never starts with `"`, so each key stands for exactly one `(from, relation, to)`. Two edges with the same `from`, `relation` and `to` have the same key.

## Evidence

| Field | Type | Applies to | Meaning |
|---|---|---|---|
| `type` | enum | all | `declared`, `integrity`, `execution` or `influence`. See below. |
| `ref` | string | all | Pointer to the underlying record (attestation file, report URL, OpenLineage `runId`). |
| `signer` | string | all | Key ID behind the record. When `verification` is `valid`, `revoked_key` or `valid_at_signing_revoked_now`, it is the trust-root key or identity (`id`) that verified the signature. Otherwise it is the key ID the record claims. |
| `builder` | string | `execution` | The system that ran the build, e.g. SLSA `runDetails.builder.id`. On other types it is ignored, with a warning. |
| `verification` | enum | all | Result of the signature check recorded at import. See below. Omitted means nothing was recorded, which counts as `unverified`. |
| `claimed_at` | string (RFC 3339) | all | The time **the attestation states for itself**, e.g. SLSA `runDetails.metadata.finishedOn`. **Self-reported and unverified**: a holder of the signing key can choose any value, including a backdated one. |
| `outcome` | enum | `execution` | Set when the run that recorded the edge **did not complete**: `failed` (OpenLineage `FAIL`), `aborted` (`ABORT`), `no_end` (no `COMPLETE`, `FAIL` or `ABORT` event), `conflicting_end` (more than one of them) or `streaming` (a `STREAMING` or `SERVICE` job, whose terminal events are not reliable). The run read the input; the output may hold none, part or all of what it wrote. Omitted means the run completed, or the record does not say. `claimed_at` is not set with it. An edge whose evidence, influence aside, all has an `outcome` is **needs review at most** ([propagation](propagation.md#runs-that-did-not-complete)). Another value, or `outcome` on another evidence type, is an error. Added in v0.20.0; earlier releases refuse a graph that has it. |
| `by_name` | bool | `execution`, `integrity` | `true` when the record names the edge's input **without a digest** (a warehouse table): it says where the input was read, not what it held. Written by `import intoto`; `verify` checks it against the record. An edge whose evidence, influence aside, is all `by_name` is **needs review at most, never affected and never cleared** ([propagation](propagation.md#inputs-named-without-a-digest)). Set on another evidence type, or with `from_digest`, is an error. Added in v0.20.0; earlier releases refuse a graph that has it. |
| `checks` | object | Sigstore bundles | Written by `origin-trace-keyless verify -write` only: the separate answers behind `verification`. `signature`: `valid`, `invalid` or `unverifiable_no_timestamp` (a keyless signature with no verified time, so its certificate cannot be checked). `identity`: `trusted`, `revoked` or `untrusted`; present exactly when `signature` is `valid`. See [keyless signatures](verification.md#three-separate-answers). |
| `signed_at` | string (RFC 3339) | Sigstore bundles | When the signature was made, as a transparency log or RFC 3161 timestamp authority **verified** it (the latest such time, rounded up to the second). Unlike `claimed_at`, the signer cannot choose it. Written by `origin-trace-keyless verify -write` only. |
| `from_digest`, `to_digest` | string | `integrity` | Digests the record commits to. At least one is required, and each must equal the artifact's `digest`. |
| `score` | number in [0,1] | `influence` | Measured influence of `from` on `to`. Required for `influence`, and outside [0,1] is an error. On other types it is ignored, with a warning. **Its meaning depends on `method`**: scores from different methods are not comparable. |
| `method` | string | `influence` | How influence was measured, e.g. `ablation-retrain`, `tracin`. Policies select methods with `influence_methods`. |
| `stderr` | number in [0,1] | `influence` | Standard error of `score`, if the method reports one. Outside [0,1] is an error; on other types it is ignored, with a warning. An edge is cleared only when score + max(`clear_margin`, 2 × `stderr`) < threshold. |
| `source` | string | all | File the evidence was imported from (attestation bundle or influence report), relative to the graph file's directory, `/` separators. Written by `import intoto` and `import influence`; read by `verify`. |
| `source_digest` | string | all | `sha256:<hex>` of the record inside `source`: the signed DSSE payload, or the JSON value of a record without an envelope. Another form is an error; set without `source`, a warning. |

### Evidence types

| Type | Supports |
|---|---|
| `declared` | Someone states the relation; nothing else backs it. |
| `integrity` | Content digests bind the input and/or the output to the record. |
| `execution` | An attested run consumed the input. |
| `influence` | A measurement of how much the input changed the output. |

The types are independent. Execution (the input was read) does not imply influence (the input changed the output).

### Verification statuses

| Value | Meaning |
|---|---|
| `valid` | A `trusted` key in the trust root verifies the DSSE signature. |
| `revoked_key` | The signature verifies, but only with a `revoked` key. |
| `invalid_signature` | The envelope names a key in the trust root, but no key verifies the signature (for example, the payload was altered). |
| `unknown_key` | No key in the trust root verifies the signature. |
| `unsigned` | The record carries no signature: a bare in-toto Statement imported with a trust root, or any OpenLineage run. |
| `unverified` | Imported without a trust root, or a keyless Sigstore bundle not yet checked by `origin-trace-keyless`. |
| `identity_mismatch` | The signature verifies, with a certificate whose identity matches no trusted identity in the trust root. Needs `checks`. |
| `valid_at_signing_revoked_now` | The signature verifies, its signer is revoked now, and `signed_at` is before `revoked_at`. Needs `checks` and `signed_at`. **Counts as `revoked_key`** unless the policy sets `accept_signed_before_revocation` and the trust root's `revocation_reason` is `rotated`. |

`checks`, `signed_at` and the last two statuses were added in v0.17.0. Releases before it refuse a graph that has any of them, as they refuse any field or status they do not know.

**Evidence with `verification: invalid_signature` never counts.** This applies to every evidence type, whatever the policy, including policies without `require_verified`: its content may have been altered after signing. `impact` skips it and the note ends with `evidence with invalid signature ignored [<types>]`. `key_revoked` neither counts it nor lists it as remaining support, even when it names the revoked key as signer.

**Importing never replaces a `valid` record with a non-valid one.** If the same record is imported again and the new copy is not `valid`, the valid evidence is kept and the import warns. The same record means: in-toto, the same type, `ref` and digests; influence, the same `method` and `ref` on the same edge. This covers records altered, signed by an unknown key, or imported without `-trust`.

`verification` is a **recorded result, not proof**: whoever can edit `graph.json` can edit it. `impact -trust` can only downgrade it (`valid` → `revoked_key` when the signer is now revoked, or `valid_at_signing_revoked_now` when `signed_at` is before `revoked_at`). It never upgrades a status; re-import with `-trust` to do that. `origin-trace verify` checks the stored status, and the evidence's fields and edge, against the record at `source` / `source_digest`, and exits with `4` when the graph claims more than the record supports. `impact -reverify` analyses with the re-verified statuses, upgrades included.

## Policy

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Policy ID. Empty or duplicate → error. |
| `source` | string | yes | Artifact the policy is attached to, or a dataset `series`: then the policy applies to every version of it. A policy attached to one version applies only to that version. |
| `trigger` | enum | yes | `use`: any derivation carries the policy. `influence`: only edges whose influence score ≥ `threshold`. |
| `threshold` | number in (0,1] | for `influence` | Minimum influence score. |
| `accept_evidence` | EvidenceType[] | no | Evidence types that count. Empty means all. An `influence` trigger must accept `influence`. |
| `require_verified` | bool | no | Count only evidence whose `verification` is `valid`. |
| `accept_signed_before_revocation` | bool | no | Also count `valid_at_signing_revoked_now` evidence as `valid`, but only when the trust root gives its signer `"revocation_reason": "rotated"`. A `compromised` signer (the default) never counts. Without this field, such evidence counts as `revoked_key`. |
| `influence_methods` | string[] | no | Influence trigger only. Count only influence evidence whose `method` is listed; empty means every method. **Recommended**, because a threshold chosen for one method says nothing about scores from another. |
| `clear_margin` | number in [0,1] | no | Influence trigger only. A measurement clears an edge only when score + max(`clear_margin`, 2 × `stderr`) < `threshold`; closer scores leave it `needs_review`. Default 0, which gives a warning on influence-trigger policies: in the [benchmark](benchmark.md), noisy measurements near the threshold cleared truly affected artifacts when there was no margin. |
| `obligations`, `restrictions`, `permissions` | string[] | no | Free text carried into reports. |

**Consequence of `require_verified`.** It applies to every evidence type. Unsigned evidence, such as `declared` statements or `influence` reports, therefore never counts under such a policy. An `influence`-trigger policy with `require_verified` leaves edges `needs_review` until the influence measurement itself is signed and verified.

## Events (`impact -e <type>:<target>`)

| Type | Target | Rule |
|---|---|---|
| `dataset_right_revoked` | dataset ID | Propagate the target's attached policies (default: a `use` policy). |
| `derived_right_revoked` | artifact ID | Same as above. |
| `artifact_revoked` | artifact ID | Built-in `use` policy: anything derived from the artifact is affected. |
| `key_revoked` | key ID | Edges with evidence whose `signer` is the key → target `needs_review`. What counts depends on `verification`: `valid` and `revoked_key` count (the key verified the signature); `unverified` counts with a note that the signer is only claimed, and how to check it (`-trust <trust.json> -reverify`); `invalid_signature`, `unknown_key` and `unsigned` do not count, because their `signer` is only the key ID the record claims, and the report notes how many were left out. With `-trust`, each counted piece of evidence is noted as claimed before or after the key's `revoked_at`; missing `claimed_at` is assumed after. |

## Edge verdicts and artifact statuses

Under a policy, each edge gets one verdict:

| Verdict | When |
|---|---|
| propagate (`affected`) | `use` trigger and at least one accepted, valid evidence; or `influence` trigger and score ≥ threshold. Never on an edge whose evidence, influence aside, is all `by_name` (the input is known by name only), nor on one recorded only by runs that did not complete (`outcome`): those give `needs_review` instead. A `by_name` edge is never `cleared` either |
| review (`needs_review`) | no accepted evidence (evidence with `invalid_signature` never counts; `require_verified` also excludes anything not `valid`), or `influence` trigger without a measurement |
| block (`cleared`) | `influence` trigger and, for every accepted measurement, score + max(`clear_margin`, 2 × `stderr`) < threshold. A score below the threshold but within the margin gives `needs_review` ("too close to clear"). The note ends in `(unverified)` when the decisive (highest-score) influence evidence is not `valid`. |

An artifact's status is the best path from the source, where each path is as strong as its weakest edge: `max` over paths of `min` over edges, ordered `cleared < needs_review < affected`.

## Validation

| Check | Severity |
|---|---|
| Artifact `id` empty or duplicate | error |
| Edge with an unknown `from` / `to`, a self-edge, or an empty `relation` | error |
| Cycle anywhere in the graph | error |
| Unknown evidence `type` or `verification`; `claimed_at` or `signed_at` not RFC 3339 | error |
| `checks.signature` not one of its values; `checks.identity` missing when the signature is `valid`, or set when it is not; `identity_mismatch` or `valid_at_signing_revoked_now` without `checks`; `valid_at_signing_revoked_now` without `signed_at` | error |
| `influence` evidence without `score`; `score` or `stderr` outside [0,1] | error |
| `integrity` evidence with no digest, or a digest that differs from the artifact's | error |
| `version` set to anything other than `origin-trace/v0` | error |
| Policy `id` empty or duplicate; unknown `source`, `trigger` or `accept_evidence` type; `influence` trigger without a threshold in (0,1] or not accepting `influence`; `influence_methods` on another trigger or containing an empty method; `clear_margin` outside [0,1] or on another trigger | error |
| `version` missing (read as `origin-trace/v0`) | warning |
| Artifact `digest` not `<alg>:<lowercase hex>` | warning |
| Edge without evidence | warning |
| `influence` trigger without `clear_margin` ("no clear_margin: noisy measurements near the threshold can clear affected artifacts") | warning |
| `score` or `stderr` on non-influence evidence; `builder` on non-execution evidence | warning |
| `outcome` not one of its values, or on evidence that is not `execution` | error |
| `by_name` on evidence that is not `execution` or `integrity`, or with `from_digest` | error |

## Influence reports

`origin-trace import influence` reads influence reports and adds each result as `influence` evidence on an existing edge. The JSON Schema is [`schemas/influence-report.json`](schemas/influence-report.json).

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | `origin-trace/influence-report/v0` |
| `method` | yes | Measurement method → `evidence.method` |
| `measured_at` | yes | RFC 3339 → `evidence.claimed_at` (self-reported) |
| `results[].from`, `results[].to` | yes | Artifact ID or full digest `<alg>:<hex>`. The edge `from → to` must exist. |
| `results[].relation` | no | Picks the edge when several connect the pair |
| `results[].score` | yes | In [0,1] → `evidence.score`. Meaning depends on `method`. |
| `results[].stderr` | no | In [0,1] → `evidence.stderr`: standard error of the score |
| `results[].ref` | no | → `evidence.ref`; default: the report file |

Evidence on one edge with the same `method` and `ref` is replaced on import; other measurements are kept, and `impact` uses the highest accepted score. A signed report is the `predicate` of an in-toto Statement v1 with `predicateType` `https://github.com/Vdtry-06/origin-trace/influence-report/v0`, in a DSSE envelope; its evidence gets `signer` and `verification` as for in-toto attestations. A bare report is `unsigned`.

## Example

```json
{
  "version": "origin-trace/v0",
  "artifacts": [
    { "id": "D", "kind": "dataset", "digest": "sha256:1d9f0c7a" },
    { "id": "M", "kind": "model",   "digest": "sha256:51c0de77" }
  ],
  "edges": [
    { "from": "D", "to": "M", "relation": "trained_on", "evidence": [
      { "type": "execution", "ref": "train.intoto.jsonl", "signer": "ci-runner-2026",
        "builder": "https://ci.example.com/runners/gpu", "verification": "valid",
        "claimed_at": "2026-11-02T18:40:00Z" },
      { "type": "integrity", "ref": "train.intoto.jsonl", "signer": "ci-runner-2026",
        "verification": "valid", "from_digest": "sha256:1d9f0c7a", "to_digest": "sha256:51c0de77" },
      { "type": "influence", "score": 0.31, "method": "ablation-retrain" }
    ]}
  ],
  "policies": [
    { "id": "lic-D", "source": "D", "trigger": "use", "require_verified": true }
  ]
}
```

Under `lic-D`, M is `affected`, because the execution and integrity evidence are `valid`. The unsigned influence evidence does not count toward `require_verified`.
