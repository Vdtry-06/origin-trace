# Graph format (`graph.json`)

This page describes `origin-trace/v1`, the lineage document read by `validate`, `impact` and `dot` and written by `import`. The Go definitions are in [`pkg/lineage/model.go`](../pkg/lineage/model.go). A field this release does not know is an error that names the field and says to upgrade, and so is an unknown value of an enumerated field (evidence `type`, `verification`, `outcome`, `checks`, a policy's `trigger` and `accept_evidence`): reading past it could give a wrong result, for example an edge counted as bound by digest when a newer field says it is not. Releases before v0.21.0 print only the JSON error. The file is UTF-8 JSON; a UTF-8 byte order mark at its start is ignored, and a UTF-16 file is refused ([file encoding](importing.md#file-encoding)). `origin-trace validate` reports **errors**, which make the graph unusable for `impact` and `dot`, and **warnings**, which do not. The rules are listed per field below and summarised in [Validation](#validation).

```json
{
  "version": "origin-trace/v1",
  "artifacts": [ /* Artifact */ ],
  "edges":     [ /* Edge */ ],
  "left_out_edges": [ /* Edge, optional */ ],
  "policies":  [ /* Policy, optional */ ]
}
```

`version` is the format. This release writes `origin-trace/v1` and reads `origin-trace/v1` and `origin-trace/v0` ([format v0](#format-v0)). A missing `version` is read as `origin-trace/v0` with a warning. Any other value is an error: the graph is not analysed, because reading another format could misread its fields. New fields of v1 are optional (`omitempty`). The graphs of every earlier release's examples are kept in [`pkg/impact/testdata/compat`](../pkg/impact/testdata/compat) and checked in CI.

**Canonical order.** Every write (`import`, `origin-trace-keyless verify -write`) puts the graph in one order, so the file depends on what the graph holds, not on the order it was imported in:

- artifacts by `id`; in each artifact, `names` by `name`, `basis`, `source`, `uri`, and `series` by `series`, `version`, `basis`, `source`;
- edges by `from`, then `relation`, then `to`;
- `left_out_edges` in the same way;
- the evidence of each edge by `type`, `ref`, `source_digest`, `from_digest`, `to_digest`, `method`;
- policies by `id`; a policy's own lists stay as written.

Artifact and policy `id`s are unique, so they never tie. Two edges, or two evidence records on one edge, with the same key are ordered by their JSON encoding. Fields keep the order shown on this page, the file is indented by two spaces and ends with a newline, and `<`, `>` and `&` in strings are written as `<`, `>` and `&`, as Go's `encoding/json` does. A graph written before v0.21.0 is put in this order the next time an import writes it. **The graph does not depend on the order of the imports either**: IDs come from what records give (a digest, a version, a place), and when records disagree on a name, a kind or a uri, the rule that picks one does not look at which came first ([identity](identity.md#import-order)).

## Artifact

An artifact is one of three things ([identity](identity.md)):

- **content**: something with a digest. Its ID is `<alg>:<first 12 hex chars>` of its first digest in the order `sha256`, `sha512`, … ([algorithms](importing.md#importing-in-toto--slsa-provenance)), e.g. `sha256:2329964a2db7`. It is found by any of its digests. It has no `uri` of its own: a uri a record gives with the digest makes it a version, without a label, of the place there.
- **a place**: a dataset, file, object or table that a record names without a digest. Its ID is its name: the normalized uri of a file or object, the table `postgres://{host}:{port}/{database}.{schema}.{table}`, or else OpenLineage `<namespace>/<name>`. It never takes a digest: a place holds other content over time.
- **a version without content**: a version a record names (`<place>@<version>`, from an OpenLineage version facet or an `originTrace_datasetVersion` annotation) before any record gives its digest. Once one does, the version is that content.

A hand-written ID, or one kept from [format v0](#format-v0), stays as it is.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Unique ID, as above. Empty or duplicate → error. |
| `kind` | string | no | Free text, e.g. `dataset`, `model`, `artifact`. `dot` draws `dataset` as a cylinder; coverage evaluates `model` and `dataset`. `import intoto` writes `artifact` unless `-subject-kind` / `-dependency-kind` are given. When records give one artifact several kinds, a declared kind goes before an assumed one, an assumed one before `artifact`; two declared kinds: `model`, then `dataset`, then byte order, with a warning ([kinds](identity.md#kinds)). |
| `kind_assumed` | bool | no | `true` when `kind` is a default an importer gave rather than a kind someone declared: `import openlineage` writes `dataset` with it, and `import intoto` for a table it names without `-dependency-kind dataset`. Omitted when false; a graph without it (any graph written before v0.16.0) has only declared kinds. |
| `name` | string | no | Human-readable name: the smallest (byte order) of those records gave (a descriptor's `name`, or its `uri` without user information when it has no `name`). One that was not chosen stays in `names`, unless it is a `series` of the artifact. |
| `digests` | object | no | The content's digests by algorithm, in-toto DigestSet names, lowercase hex: `{"sha256": "…", "sha512": "…"}`. Every accepted digest any record gave. Integrity evidence is checked against them. A value that is not lowercase hex is a warning. |
| `uri` | string | no | The location of a place, normalized (RFC 3986 §6.2.2–6.2.3: lowercase scheme and host, canonical percent-encoding of the path as written, only unreserved characters decoded; no dot segments except in object-store keys; no default port; one trailing `/` removed unless the path ends in `//`; see [importing](importing.md#places-and-uris)). For a Postgres table, the table, with lowercase scheme and host and nothing else changed (port kept). Never holds user information, except an Azure container name (`wasbs`, `wasb`, `abfs`, `abfss`). A location is a name: only a digest binds content. |
| `names` | Name[] | no | The names records know the artifact by, each with what joined it (below). |
| `series` | Membership[] | no | The places the artifact is a version of, each with the version a record names, if any (below). Versions of one place are grouped, never linked by an edge. |

**Name** (`names[]`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | The record's name for the artifact: a descriptor's `name`, an OpenLineage `<namespace>/<name>`, an ID the artifact had before two artifacts were found to be one. |
| `basis` | string | yes | What joins that name to the artifact: `digest` (the record gives the content's digest), `uri` (the record names the place by its location or table, without a digest: a join by name, weaker than one by digest; `coverage` lists it under `artifacts_joined_by_name` and `audit` marks it), `name` (the record names it otherwise). An open list: lowercase letters, digits and `_`; an unknown value reads as `name`. |
| `source` | string | yes | The kind of record: `intoto`, `openlineage`, `id` (an earlier ID), `name` (since v0.27.3: an earlier `name` that no other entry keeps), `graph_v0` ([format v0](#format-v0)). An open list. |
| `uri` | string | for basis `uri` | The location or table both share. It must be the artifact's `uri` or a place the artifact is a version of → else error. |

**Membership** (`series[]`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `series` | string | yes | The place: its ID. It may not be the ID of a version → error. |
| `version` | string | no | The version a record names, e.g. an OpenLineage `datasetVersion` (a table snapshot). Omitted when a record gives the place and the content but no version (an in-toto descriptor's `uri`). Self-reported: only a digest binds content. One version is one artifact: two contents for one `series@version` is an import error. |
| `basis`, `source` | string | yes | As for a name. |

An event or policy whose target is a place applies to the place and every version of it; one on `place@version` applies to that version ([events](#events-impact--e-typetarget)). Several labelled versions on one artifact are versions a producer declared with the same content: every one stays addressable.

## Edge

An edge states that `to` was derived, at least in part, from `from`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `from`, `to` | string | yes | Artifact IDs. An unknown ID, or a self-edge or a cycle in `edges`, is an error. |
| `relation` | string | yes | Free text, e.g. `trained_on`, `merged_from`. in-toto imports use `built_from`; OpenLineage imports use `<job namespace>/<job name>`. The relation is a label: `impact` never reads it to decide how an event propagates (that comes from the evidence). Empty or missing → error. |
| `evidence` | Evidence[] | no | Empty or missing is a warning. Descendants reached only through such an edge become `needs_review`. |

**Edge key.** Output names an edge by its key, `from -[relation]-> to`: the `edge` of each hop in `impact` and `audit`, coverage items, provenance conflicts, `verify` findings and validation messages. When `from`, `relation` or `to` contains ` -[`, `]-> ` or `"`, all three parts are written as Go-quoted strings instead, as in `"x -[r]-> y" -["r"]-> "z"`. A key in the plain form never starts with `"`, so each key stands for exactly one `(from, relation, to)`. Two edges with the same `from`, `relation` and `to` have the same key.

**Edges left out for a cycle.** `left_out_edges` holds the edges that import keeps out of `edges` because they lie on a cycle and every record on them names the input without a digest or is of a run that did not complete ([importing](importing.md#uncertain-edges-on-a-cycle)). They have the same fields. They are recorded lineage: `impact` follows them, needs review at most ([propagation](propagation.md#edges-left-out-for-a-cycle)), `key_revoked` and `verify` read their evidence, and `coverage` lists them. Absent when there is none. *Added in v0.27.1;* earlier releases refuse a graph that has the field.

Since v0.27.3, `left_out_edges` also holds the self-edges (`from` equal to `to`): an edge whose two ends are one artifact, whatever its evidence ([identity](identity.md#a-join-can-be-wrong)). In v0.27.3, import wrote one only when later records joined the two ends; since v0.27.4, also when one record gives both ends the same digest, version or name. Earlier releases refuse a graph that has one (`self-derivation`).

## Evidence

| Field | Type | Applies to | Meaning |
|---|---|---|---|
| `type` | enum | all | `declared`, `integrity`, `execution` or `influence`. See below. |
| `ref` | string | all | Pointer to the underlying record (attestation file, report URL, OpenLineage `runId`). |
| `signer` | string | all | Key ID behind the record. When `verification` is `valid`, `out_of_scope`, `revoked_key` or `valid_at_signing_revoked_now`, it is the trust-root key or identity (`id`) that verified the signature. Otherwise it is the key ID the record claims. |
| `builder` | string | `execution` | The system that ran the build, e.g. SLSA `runDetails.builder.id`. On other types it is ignored, with a warning. |
| `verification` | enum | all | Result of the signature check recorded at import; a later one is in `recheck`. See below. Omitted means nothing was recorded, which counts as `unverified`. |
| `claimed_at` | string (RFC 3339) | all | The time **the attestation states for itself**, e.g. SLSA `runDetails.metadata.finishedOn`. **Self-reported and unverified**: a holder of the signing key can choose any value, including a backdated one. |
| `outcome` | enum | `execution` | Set when the run that recorded the edge **did not complete**: `failed` (OpenLineage `FAIL`), `aborted` (`ABORT`), `no_end` (no `COMPLETE`, `FAIL` or `ABORT` event), `conflicting_end` (more than one of them) or `streaming` (a `STREAMING` or `SERVICE` job, whose terminal events are not reliable). The run read the input; the output may hold none, part or all of what it wrote. Omitted means the run completed, or the record does not say. `claimed_at` is not set with it. An edge whose evidence, influence aside, all has an `outcome` is **needs review at most** ([propagation](propagation.md#runs-that-did-not-complete)). Another value, or `outcome` on another evidence type, is an error. Added in v0.20.0; earlier releases refuse a graph that has it. |
| `from_datasets`, `to_datasets` | array of strings | `execution` | On an OpenLineage record: the datasets (series) the run named the edge's input, and its output, as, when that end is a version of **more than one** dataset (one content in two tables). Written only then: a graph with no such end has neither. Without them, such an end counts as named as each of its datasets, `not recorded` ([importing](importing.md#dataset-versions)). An import fills an empty one in when it gives an end a second dataset, from the graph before it; it never changes one with a value ([import order](importing.md#repeating-an-import-and-import-order)). Sorted, each name once. A name that is not a series of that end, a list that is not sorted or names a dataset twice, or the field on evidence that is not an OpenLineage record (an `execution` record that is `unsigned` and has no `source` or `source_digest`), is an error. Not signed, and not checked by `verify` ([verification](verification.md#re-verifying-recorded-evidence)). Added in v0.27.0; earlier releases refuse a graph that has it. |
| `by_name` | bool | `execution`, `integrity` | `true` when the record names the edge's input **without a digest** (a warehouse table): it says where the input was read, not what it held. Written by `import intoto`; `verify` checks it against the record. An edge whose evidence, influence aside, is all `by_name` is **needs review at most, never affected and never cleared** ([propagation](propagation.md#inputs-named-without-a-digest)). Set on another evidence type, or with `from_digest`, is an error. Added in v0.20.0; earlier releases refuse a graph that has it. |
| `checks` | object | Sigstore bundles | Written by `origin-trace-keyless verify -write` only: the separate answers behind `verification`. `signature`: `valid`, `invalid` or `unverifiable_no_timestamp` (a keyless signature with no verified time, so its certificate cannot be checked). `identity`: `trusted`, `revoked` or `untrusted`; present exactly when `signature` is `valid`. See [keyless signatures](verification.md#three-separate-answers). |
| `signed_at` | string (RFC 3339) | Sigstore bundles | When the signature was made, as a transparency log or RFC 3161 timestamp authority **verified** it (the latest such time, rounded up to the second). Unlike `claimed_at`, the signer cannot choose it. Written by `origin-trace-keyless verify -write` only. |
| `from_digest`, `to_digest` | string | `integrity` | Digests the record commits to. At least one is required, and each must be one of the artifact's `digests`. |
| `score` | number in [0,1] | `influence` | Measured influence of `from` on `to`. Required for `influence`, and outside [0,1] is an error. On other types it is ignored, with a warning. **Its meaning depends on `method`**: scores from different methods are not comparable. |
| `method` | string | `influence` | How influence was measured, e.g. `ablation-retrain`, `tracin`. Policies select methods with `influence_methods`. |
| `stderr` | number in [0,1] | `influence` | Standard error of `score`, if the method reports one. Outside [0,1] is an error; on other types it is ignored, with a warning. An edge is cleared only when score + max(`clear_margin`, 2 × `stderr`) < threshold. |
| `source` | string | all | File the evidence was imported from (attestation bundle or influence report), relative to the graph file's directory, `/` separators. Written by `import intoto` and `import influence`; read by `verify`. |
| `source_digest` | string | all | `sha256:<hex>` of the record inside `source`: the signed DSSE payload, or the JSON value of a record without an envelope. Another form is an error; set without `source`, a warning. |
| `recheck` | object | all | What the last check of the record after its import found. See [below](#the-last-check). Written by `origin-trace-keyless verify -write` only. Added in v0.27.2; earlier releases refuse a graph that has it. |

### The last check

`verification`, `signer`, `checks` and `signed_at` stay as the import stored them. A later check does not write over them: it puts what it found in `recheck`.

| Field | Required | Meaning |
|---|---|---|
| `verification` | yes | The status the check found, one of the [statuses](#verification-statuses). |
| `signer`, `checks`, `signed_at` | no | As the fields of the same name on the evidence, from the check. |
| `signers` | no | Every key or identity in the trust root that verified a signature of the record, in this check or an earlier one, whatever its status. Sorted. A name once written stays. |

When evidence has a `recheck`, its `verification`, `signer`, `checks` and `signed_at` are the ones that hold: `impact`, `coverage`, `audit`, `stats` and `verify` all read them instead of the stored ones. The stored ones still count for `key_revoked` ([verification](verification.md#verifying-signatures)). No `recheck` means that the record was not checked since its import, or that the check found what the import stored. `impact -reverify` does the same in memory and writes nothing.

When an import makes two edges one and both hold the same evidence with a different `recheck`, one copy stays, with the `signers` of both and the status `unverified`, until the next check.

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
| `out_of_scope` | A `trusted` key or identity verifies the signature, but its `scope` in the trust root does not cover the record ([scopes](verification.md#scopes)). Counts as `unverified`, except that an `out_of_scope` influence measurement keeps its edge from clearing. |
| `identity_mismatch` | The signature verifies, with a certificate whose identity matches no trusted identity in the trust root. Needs `checks`. |
| `valid_at_signing_revoked_now` | The signature verifies, its signer is revoked now, and `signed_at` is before `revoked_at`. Needs `checks` and `signed_at`. **Counts as `revoked_key`** unless the policy sets `accept_signed_before_revocation` and the trust root's `revocation_reason` is `rotated`. |

`checks`, `signed_at`, `identity_mismatch` and `valid_at_signing_revoked_now` were added in v0.17.0, and `out_of_scope` in v0.26.0. A release older than one of them refuses a graph that has it, as it refuses any field or status it does not know.

**Evidence with `verification: invalid_signature` never supports a result.** This applies to every evidence type, whatever the policy, including policies without `require_verified`: its content may have been altered after signing. `impact` skips it and the note ends with `evidence with invalid signature ignored [<types>]`. It can only make a result more cautious: an influence measurement with an invalid signature keeps its edge from clearing ([propagation](propagation.md#when-a-measurement-clears-an-edge)), and so does a record that names its input without a digest. For `key_revoked`, see [which evidence counts](verification.md#verifying-signatures).

**An import never replaces a record, valid or not.** A copy of a record that differs in anything from the one in the graph, its `verification` included, is kept next to it ([importing](importing.md#repeating-an-import-and-import-order)). *Changed in v0.27.2;* before, a later copy replaced an earlier one unless that one was `valid` and the later was not.

`verification` is a **recorded result, not proof**: whoever can edit `graph.json` can edit it. `impact -trust` can only downgrade it (`valid` → `revoked_key` when the signer is now revoked, or `valid_at_signing_revoked_now` when `signed_at` is before `revoked_at`; `valid` → `out_of_scope` when the graph shows the record is outside its signer's scope). It never upgrades a status; `-reverify` does that. `origin-trace verify` checks the stored status, and the evidence's fields and edge, against the record at `source` / `source_digest`, and exits with `4` when the graph claims more than the record supports. `impact -reverify` analyses with the re-verified statuses, upgrades included.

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

A target is an artifact ID, a place (it applies to the place and every version of it), `place@version`, a full digest `<alg>:<hex>`, or a name a record knows the artifact by (`names`); a name of a place applies as the place does. A Postgres target typed with an uppercase scheme or host means the lowercase table, and also what a record gave the text as typed as a name.

| Type | Target | Rule |
|---|---|---|
| `dataset_right_revoked` | dataset ID | Propagate the target's attached policies (default: a `use` policy). |
| `derived_right_revoked` | artifact ID | Same as above. |
| `artifact_revoked` | artifact ID | Built-in `use` policy: anything derived from the artifact is affected. |
| `key_revoked` | key ID | Edges with evidence whose `signer` is the key → target `needs_review`. What counts depends on `verification`: `valid` and `revoked_key` count (the key verified the signature); `unverified` counts with a note that the signer is only claimed, and how to check it (`-trust <trust.json> -reverify`); `invalid_signature`, `unknown_key` and `unsigned` do not count, because their `signer` is only the key ID the record claims, and the report notes how many were left out. A later check takes no evidence out: the stored `signer` and `verification` still count when a `recheck` failed, and so does every key in `recheck.signers`. With `-trust`, each counted piece of evidence is noted as claimed before or after the key's `revoked_at`; missing `claimed_at` is assumed after. |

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
| Edge with an unknown `from` / `to`, a self-edge outside `left_out_edges`, or an empty `relation` | error |
| Cycle in `edges` | error |
| An edge of `left_out_edges` that is sure and not a self-edge, that is also in `edges` or listed twice, or that lies on no cycle of the recorded edges; or that fails a check for edges | error |
| Unknown evidence `type` or `verification`; `claimed_at` or `signed_at` not RFC 3339 | error |
| `checks.signature` not one of its values; `checks.identity` missing when the signature is `valid`, or set when it is not; `identity_mismatch` or `valid_at_signing_revoked_now` without `checks`; `valid_at_signing_revoked_now` without `signed_at` | error |
| `influence` evidence without `score`; `score` or `stderr` outside [0,1] | error |
| `integrity` evidence with no digest, or a digest that is not one of the artifact's | error |
| `version` set to anything other than `origin-trace/v1` or `origin-trace/v0` | error |
| A name without `name`, `basis` or `source`; basis `uri` without `uri`, or with a `uri` that is neither the artifact's nor a place it is a version of | error |
| A membership without `series`, `basis` or `source`; a `series` that is the ID of a version, or also a `series@version` | error |
| Policy `id` empty or duplicate; unknown `source`, `trigger` or `accept_evidence` type; `influence` trigger without a threshold in (0,1] or not accepting `influence`; `influence_methods` on another trigger or containing an empty method; `clear_margin` outside [0,1] or on another trigger | error |
| `version` missing (read as `origin-trace/v0`) | warning |
| An artifact digest that is not lowercase hex | warning |
| Edge without evidence | warning |
| `influence` trigger without `clear_margin` ("no clear_margin: noisy measurements near the threshold can clear affected artifacts") | warning |
| `score` or `stderr` on non-influence evidence; `builder` on non-execution evidence | warning |
| `outcome` not one of its values, or on evidence that is not `execution` | error |
| `by_name` on evidence that is not `execution` or `integrity`, or with `from_digest` | error |
| `from_datasets` or `to_datasets` on evidence that is not an OpenLineage record (`execution`, `unsigned`, no `source` or `source_digest`), not sorted, naming a dataset twice, or naming a dataset that end is not a version of | error |

## Influence reports

`origin-trace import influence` reads influence reports and adds each result as `influence` evidence on an existing edge. The JSON Schema is [`schemas/influence-report.json`](schemas/influence-report.json).

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | `origin-trace/influence-report/v0` |
| `method` | yes | Measurement method → `evidence.method` |
| `measured_at` | yes | RFC 3339 → `evidence.claimed_at` (self-reported) |
| `results[].from`, `results[].to` | yes | Artifact ID or full digest `<alg>:<hex>` (any digest of the artifact); also a version `place@version`, or an ID it had before (in a graph in format v0, or before artifacts were joined). Of the OpenLineage names that differ from the ID, those of a file (`file//data/a.csv` for `file:///data/a.csv`, `hdfs://h:8020//d/x` for `hdfs://h:8020/d/x`) are accepted when a record gave exactly one artifact that name, and the path has no character that a uri encodes and no `%`. Others are not: `s3://b//k` and `s3://b/k/` are not `s3://b/k`, since S3 keys `/k`, `k/` and `k` are three objects (`import openlineage` records the three, without the digest facet, as one artifact all the same, so a report on `s3://b/k` counts for all of them: [places and uris](importing.md#places-and-uris)). Since v0.27.3 any other name that a record gave (an in-toto subject's name, or the `namespace/name` of content) is refused: any record can give that name to something else, and the measurement would go there. An ID made from a digest is not kept: when a record adds a digest of a preferred algorithm, the ID changes, and a report that uses the old one is refused. A full digest does not change. An earlier ID that two artifacts had is an error, unless it is the ID of one. A full digest means the artifact that has it, whatever other artifact has that text as its ID or a name ([importing](importing.md#importing-influence-measurements)). The edge `from → to` must exist. |
| `results[].relation` | no | Picks the edge when several connect the pair |
| `results[].score` | yes | In [0,1] → `evidence.score`. Meaning depends on `method`. |
| `results[].stderr` | no | In [0,1] → `evidence.stderr`: standard error of the score |
| `results[].ref` | no | → `evidence.ref`; default: the report file |

Import keeps every measurement and replaces none ([importing](importing.md#importing-influence-measurements)); `impact` uses the highest score it counts, and an edge clears only when all agree. A signed report is the `predicate` of an in-toto Statement v1 with `predicateType` `https://github.com/Vdtry-06/origin-trace/influence-report/v0`, in a DSSE envelope; its evidence gets `signer` and `verification` as for in-toto attestations. A bare report is `unsigned`.

## Format v0

Releases before v0.22.0 wrote `origin-trace/v0`. This release reads it and converts it in memory: `digest` becomes `digests`; `version` and `series` (strings), and the `aliases` of an artifact (other versions with its content), become `series` memberships; `name_joins` (`{"source", "dataset", "uri"}`) become names with basis `uri`. Format v0 did not record the kind of record behind a version, an alias or a join, so those carry source `graph_v0`. Each artifact keeps its ID, except where format v1 gives the same thing another ID, so that a later import finds it:

- a dataset at a uri (an OpenLineage file or object without a digest or a version), which format v0 named `namespace/name` (`file//data/train.csv`), takes its normalized uri (`file:///data/train.csv`), and each of its versions without content `uri@version`;
- content whose ID was its uri takes the ID of its digest.

The old ID stays a name of the artifact (basis `name`, source `graph_v0`), so an event on it still finds it, and edges and policies follow. Content with a uri becomes a version, without a version, of the place at that uri, as `import` records it now.

`impact`, `coverage`, `audit`, `verify` and `validate` give the same results on a v0 graph as v0.21.0 did, with one exception: an event reaches every artifact its target names. A v0 graph can hold one version of a dataset in two artifacts (`version_in_two_artifacts`); v0.21.0 applied an event on that version to one of them, this release to both.

`import` and `origin-trace-keyless verify -write` refuse to write into a v0 graph (exit 1), with a hint: run `origin-trace migrate <graph.json> -o <new graph.json>` first ([commands](commands.md)). `migrate` writes a new file and leaves the old one as it is.

**A migrated graph keeps format v0's joins.** Format v0 joined some records that format v1 keeps apart (an OpenLineage dataset at a uri and the content an attestation names there, for example), and the conversion does not split them. `migrate` says how many artifacts hold such names, versions or joins, `coverage` counts them under `artifacts_from_graph_v0`, and the audit lists them among its limitations. Importing the source records again into a new graph gives format v1's result, which can differ: in [`examples/uri-join`](../examples/uri-join/README.md), an event on the Postgres table makes the model `affected` in the migrated graph and `needs_review` in the graph imported again. When the records are at hand, import them again.

## Example

```json
{
  "version": "origin-trace/v1",
  "artifacts": [
    { "id": "D", "kind": "dataset", "digests": { "sha256": "1d9f0c7a" } },
    { "id": "M", "kind": "model",   "digests": { "sha256": "51c0de77" } }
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
