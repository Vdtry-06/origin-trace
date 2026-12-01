# origin-trace

**Evidence-typed lineage and revocation impact analysis for AI artifacts.**

When a dataset's usage right is withdrawn, which models have to be retrained, unlearned or re-reviewed? And on what evidence?

Most lineage tools answer by walking ancestry: every descendant is "affected". That also flags models that only *read* the data, and it does not record *why* a model is flagged. origin-trace takes a different approach:

- every derivation edge carries **typed evidence**: `declared`, `integrity`, `execution`, `influence`;
- every policy has a **trigger**: `use` (any derivation counts, as with typical licences) or `influence` (only measurable influence above a threshold counts, as with consent or unlearning obligations);
- every revocation event is one of four **types**: `key_revoked`, `artifact_revoked`, `dataset_right_revoked`, `derived_right_revoked`.

The result for each descendant is `affected`, `needs_review` or `cleared`, plus the exact path and the evidence that decided it.

**`cleared` only holds within the graph.** It means "no influence along any path the graph records". If the lineage is incomplete, for example a training run was never recorded or a dataset reached a model through a route nobody logged, the tool cannot know. Run [`coverage`](#coverage-what-the-graph-does-not-back) to see what the graph does not back.

**Does this beat ancestry?** Only under some conditions, and only on synthetic data so far. The [benchmark](docs/benchmark.md) compares both approaches on generated ML-pipeline graphs.

- **Where it helps:** evidence-based analysis matches ancestry's recall with fewer artifacts flagged when influence measurements cover many edges and their noise is small, or covered by a clearing margin. Its precision gain over ancestry is larger when many edges are read-only (the job read the data, but the data did not influence the result).
- **Where it does not help:**
  - **Sparse measurements:** evidence-based analysis then sends almost everything to manual review, and the result looks like ancestry.
  - **Noisy measurements with no clearing margin:** a measurement that falls below the threshold by chance clears an artifact that is truly affected, so recall drops below ancestry's.
  - **Missing lineage, or a trusted signer who lies:** no evidence model fixes these.

Even where the analysis helps, most of the saving becomes `needs_review` work, not automatic decisions. The benchmark's *Limitations* section applies to all of these numbers.

> **Scope, honestly stated.** origin-trace is an integration layer over existing standards (in-toto / SLSA attestations, OpenLineage, W3C PROV, ODRL concepts). It is not a new provenance standard. It verifies DSSE signatures against a trust root of raw public keys (ECDSA P-256, Ed25519). It does **not** check X.509 certificate chains, Sigstore (Fulcio / Rekor) or trusted timestamps. See [Verifying signatures](#verifying-signatures) and the [roadmap](#roadmap).

## Install

```sh
go install github.com/Vdtry-06/origin-trace/cmd/origin-trace@latest
```

Single static binary, zero dependencies outside the Go standard library.

Prebuilt binaries for Linux, macOS and Windows (amd64, arm64) are attached to each [GitHub release](https://github.com/Vdtry-06/origin-trace/releases), with a `checksums.txt` (SHA-256).

### Verifying a release binary

Each binary has SLSA build provenance, signed through GitHub Artifact Attestations by the [release workflow](.github/workflows/release.yml). To check that a file was built by that workflow from this repository:

```sh
gh attestation verify origin-trace_v0.3.1_linux_amd64 --repo Vdtry-06/origin-trace
sha256sum -c checksums.txt --ignore-missing
```

The first command checks the provenance signature and that the file's digest matches it. The second only checks the download against `checksums.txt`, which comes from the same release and so does not prove origin on its own.

## Example

[`examples/model-lineage/graph.json`](examples/model-lineage/graph.json):

```
D (dataset) ──trained_on──▶ M1 ──merged_from──▶ M2 ──distilled_from──▶ M4
M0 ──fine_tuned_from──▶ M1        M3 ──merged_from──▶ M2
D ──read_during_preprocessing──▶ M6   (influence measured: 0.0)
D ──trained_on (declared only)──▶ M7
```

D has two policies: a non-commercial licence (`use` trigger) and a consent obligation (`influence` trigger, threshold 0.05, `clear_margin` 0.02). The owner withdraws the right to use D:

```console
$ origin-trace impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D
event: dataset_right_revoked D   mode: evidence
note:  2 models have no recorded inputs and cannot be evaluated: M0, M3

policy lic-D (trigger=use)  affected=4 needs_review=1 cleared=0
  AFFECTED      M1  use trigger; backed by [execution,integrity,influence]
  AFFECTED      M2  use trigger; backed by [integrity]
  AFFECTED      M4  use trigger; backed by [execution,influence]
  AFFECTED      M6  use trigger; backed by [execution,influence]
  NEEDS_REVIEW  M7  evidence [declared] not accepted by policy

policy consent-D (trigger=influence, threshold=0.05)  affected=1 needs_review=3 cleared=1
  AFFECTED      M1  influence 0.31 >= threshold 0.05
  NEEDS_REVIEW  M2  evidence [declared,integrity] not accepted by policy
  NEEDS_REVIEW  M4  evidence [declared,integrity] not accepted by policy
  NEEDS_REVIEW  M7  evidence [declared] not accepted by policy
  CLEARED       M6  influence 0 + margin 0.02 < threshold 0.05 (unverified)
```

Compare with the ancestry baseline (`-mode ancestry`), which marks all five descendants affected under both policies.

The same data shows why the evidence types must stay separate. M6 *read* D (execution evidence), so the licence applies. Ablation shows D did not *influence* M6, so the consent obligation does not. `(unverified)` marks a clearance that rests on an influence measurement whose `verification` is not `valid`. Here the ablation report is unsigned, so check it before relying on the clearance.

The note is about M0 and M3. They are models whose own inputs the graph does not record: M0 is a base model, and M3 was fine-tuned elsewhere. If D had been used to train either of them, nothing in this graph could show it. The note does not change any result; it says where the analysis cannot see.

## Commands

| Command | Purpose |
|---|---|
| `origin-trace validate <graph.json>` | Schema, references, acyclicity, digest consistency |
| `origin-trace impact -g <graph> -e <type>:<target> [-mode evidence\|ancestry] [-policy ID] [-trust trust.json] [-o text\|json]` | Revocation impact analysis |
| `origin-trace import intoto <attestation>... -into <graph.json> [-trust trust.json] [-o <out.json>]` | Build or extend a graph from in-toto / SLSA provenance |
| `origin-trace import openlineage <events>... -into <graph.json> [-o <out.json>]` | Build or extend a graph from OpenLineage run events |
| `origin-trace import influence <report>... -into <graph.json> [-trust trust.json] [-o <out.json>]` | Add influence measurements to existing edges |
| `origin-trace verify -g <graph> -trust <trust.json> [-base dir] [-o report.json]` | Re-verify recorded evidence against its source files |
| `origin-trace coverage -g <graph> [-trust trust.json] [-reverify [-base dir]] [-o text\|json]` | List what the graph does not back with evidence |
| `origin-trace dot <graph.json>` | Graphviz export (`\| dot -Tsvg > lineage.svg`) |

The graph format is documented in [`docs/graph-format.md`](docs/graph-format.md).

Exit code `3` means the event affects something; `4` means `verify` found a discrepancy. You can use both as CI gates.

## Importing in-toto / SLSA provenance

`import intoto` builds the graph from attestations, so you don't have to write the JSON by hand. It reads [in-toto Statements v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) whose predicate is [SLSA Provenance v1](https://slsa.dev/spec/v1.0/provenance) (`https://slsa.dev/provenance/v1`). It accepts them in these forms:

- bare Statements;
- [DSSE envelopes](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md);
- JSON Lines [bundles](https://github.com/in-toto/attestation/blob/main/spec/v1/bundle.md) (`.intoto.jsonl`).

```console
$ cd examples/slsa-build
$ origin-trace import intoto provenance.intoto.jsonl -into graph.json -trust trust.json
ok: 2 statements -> graph.json (6 artifacts, 5 edges)
verification: valid=2
```

The import maps each part of the attestation as follows:

| Attestation | Graph |
|---|---|
| `subject[]` | artifact |
| `buildDefinition.resolvedDependencies[]` | artifact, plus an edge dependency → subject with relation `built_from` |
| the attested run | `execution` evidence; `ref` = attestation file, `builder` = `runDetails.builder.id` |
| subject and dependency digests | `integrity` evidence (`from_digest`, `to_digest`) |
| the signature check | `verification` and `signer` on both evidence types (see below) |
| `runDetails.metadata.finishedOn` | `claimed_at`: the time the attestation states for itself, **not verified** |

The import follows these rules:

- **Matching is by digest only**, never by name. `sha256` is preferred. Other secure algorithms and git object IDs are also accepted. `md5`, plain `sha1` and unknown algorithms are ignored, as the [DigestSet spec](https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md) requires.
- New artifacts get the ID `<alg>:<first 12 hex chars>`. The full digest goes in `digest`, and the subject's `name` (or `uri`) goes in `name`.
- A dependency with no accepted digest is skipped with a warning, because nothing would bind it to the build.
- In a bundle, lines that are not in-toto attestations are ignored. Statements with other predicate types (SBOMs, scans, …) are skipped with a warning. A malformed attestation is an error: bad base64, wrong `_type`, or a subject without a digest.
- Merging is idempotent: importing the same files twice gives the same graph. Evidence from the same attestation is updated in place, so importing again with `-trust` replaces an earlier result. The merged graph is validated before it is written. `-into` is created if missing and replaced on success, unless `-o` is given.

**Without `-trust`, imported evidence is `unverified`.** It shows only what the attestation states. Anyone who can write an attestation can claim any digests, so its `integrity` evidence proves nothing until the signature is verified.

## Importing OpenLineage

`import openlineage` reads OpenLineage [RunEvents](https://openlineage.io/spec/2-0-2/OpenLineage.json) (spec 2-0-2) from data pipelines such as Airflow, Spark and dbt. A file can hold one event, JSON Lines (as the file transport writes them) or a JSON array.

```console
$ cd examples/openlineage
$ origin-trace import openlineage events.jsonl -into graph.json
ok: 4 events, 2 runs -> graph.json (8 artifacts, 7 edges)
runs: complete=1 failed=1 skipped=0; static events skipped=0
```

| OpenLineage | Graph |
|---|---|
| dataset `namespace` + `name` | artifact `namespace/name` (kind `dataset`), names kept exactly as sent |
| every input × output of a run that reached `COMPLETE` | edge input → output, relation `job.namespace/job.name` |
| the run | `execution` evidence: `ref` = `runId`, `claimed_at` = the `COMPLETE` event's `eventTime`, `verification` = `unsigned` |
| `originTrace_digest` dataset facet | match an artifact with the same digest, e.g. one imported from in-toto |

The import follows these rules:

- **Events are merged per run.** The [run cycle](https://openlineage.io/docs/spec/run-cycle) says events of one run are accumulative, so inputs and outputs are collected from every event with the same `runId` (`START`, `RUNNING`, `OTHER`, `COMPLETE`). Import all events of a run together.
- **Only runs that reached `COMPLETE` create edges.** The following runs are skipped with a warning:
  - runs that end in `FAIL` or `ABORT`;
  - runs without a terminal event;
  - runs with conflicting terminal events;
  - `STREAMING` / `SERVICE` jobs, whose terminal events the spec says are not reliable.
- **Static lineage is skipped:** `DatasetEvent` and `JobEvent`.
- **Every input × output pair becomes an edge.** This is true at the level of the run: the run read the input and wrote the output. `columnLineage` is not used to remove pairs, since it cannot show that an input did *not* contribute.
- **No standard facet carries a content digest.** origin-trace therefore reads a custom dataset facet, `originTrace_digest`, holding an in-toto DigestSet. Its schema is [`docs/facets/originTrace_digest.json`](docs/facets/originTrace_digest.json):

  ```json
  "facets": { "originTrace_digest": {
    "_producer": "https://github.com/example/pipeline",
    "_schemaURL": "https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest.json#/$defs/OriginTraceDigestDatasetFacet",
    "sha256": "840bef31…" } }
  ```

**OpenLineage shows that a job *read* an input, not that the input *influenced* the output.** Edges from OpenLineage therefore never carry `influence` evidence. They also carry no signer: OpenLineage defines no signatures, so `require_verified` policies never count them.

**`namespace/name` names a table, not a version.** Every version of a table that is rewritten over time is the same artifact, so affected sets can be larger than the truth but do not miss anything. This also means a run that writes a table an earlier run read can close a cycle. The import then fails, naming the runs and datasets involved. A dataset already in the graph under its name with a different digest is also an error. Versioned dataset IDs are on the roadmap.

## Importing influence measurements

`import influence` adds measured influence, e.g. from retraining without a dataset (ablation) or from training-data attribution, as `influence` evidence on edges that **already exist**. The format is the origin-trace influence report ([schema](docs/schemas/influence-report.json)):

```json
{
  "version": "origin-trace/influence-report/v0",
  "method": "ablation-retrain",
  "measured_at": "2026-11-20T09:00:00Z",
  "results": [
    { "from": "sha256:1d9f0c7a", "to": "sha256:7a7b7c7d", "score": 0.0 },
    { "from": "M1", "to": "M2", "relation": "merged_from", "score": 0.193, "ref": "runs/m2.json" }
  ]
}
```

```console
$ cd examples/influence
$ origin-trace import influence influence-report.intoto.jsonl -into graph.json -trust trust.json
ok: 2 results from 1 reports -> graph.json (8 artifacts, 7 edges)
verification: valid=1
```

The import follows these rules:

- **Edges must exist.** Influence is evidence for a derivation the graph already records, so a result without a direct `from → to` edge is an error and nothing is written. If several edges connect the pair, `relation` picks one. Influence across several hops is not supported.
- **`from` / `to` are artifact IDs or full digests.** A value that is one artifact's ID and another artifact's digest is an error.
- **`score` must be in [0,1].** Its **meaning depends on `method`**: 0.2 by ablation and 0.2 by an attribution method are not the same quantity. Set `influence_methods` on influence-trigger policies, so a threshold only compares scores from the methods it was chosen for.
- **`stderr` is optional** (in [0,1]): the standard error of the score, if the method reports one. Together with the policy's `clear_margin`, it decides when a low score is far enough below the threshold to clear an edge (see [How propagation works](#how-propagation-works)).
- **Several measurements on one edge are kept.** Each is identified by method and `ref` (default: the report file). Importing the same report again replaces its evidence, so the import is idempotent, except that a `valid` measurement is never replaced by one that is not `valid`. A report whose signature is invalid gets an `INVALID SIGNATURE` warning. `impact` uses the highest accepted score, so one measurement above the threshold is enough.
- **Signing.** A report can be signed as the predicate of an in-toto Statement v1 with `predicateType` `https://github.com/Vdtry-06/origin-trace/influence-report/v0`, in a DSSE envelope, so standard in-toto tools can sign it. With `-trust` it is verified as described in [Verifying signatures](#verifying-signatures). A bare report is `unsigned`.
- **Warnings on signed reports.** A signed report that names an artifact by ID gets a warning, because the signature then binds a name, not content. So does a `to` digest that is not in the Statement's subject.

`measured_at` becomes `claimed_at`: self-reported, not verified. The [example](examples/influence) shows a policy decision changing from `needs_review` to `affected` and to `cleared` after an import. Its numbers come from a toy scikit-learn ablation and are an illustration only.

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

With `import intoto -trust trust.json`, each DSSE envelope is verified as specified by [DSSE v1.0.2](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md): the signature is checked over `PAE(payloadType, payload)`. Each imported evidence gets one `verification` status:

| `verification` | Meaning |
|---|---|
| `valid` | a `trusted` key verifies the signature |
| `revoked_key` | the signature verifies, but only with a `revoked` key |
| `invalid_signature` | the envelope names a key in the trust root, but no key verifies it (e.g. the payload was altered) |
| `unknown_key` | no key in the trust root verifies it |
| `unsigned` | a bare Statement with no DSSE envelope, or any OpenLineage run (OpenLineage has no signatures) |
| `unverified` | imported without `-trust` |

The verifier handles keys and signatures as follows:

- ECDSA P-256 signatures are accepted both as ASN.1 DER (cosign / Sigstore style) and as raw `r||s` (the DSSE reference implementation's form).
- `keyid` is only a hint, which DSSE says "MUST NOT be used for security decisions". Every key is tried, and `signer` records the trust-root key that actually verified.
- If no `keyid` is given, `invalid_signature` and `unknown_key` cannot be told apart, and the result is `unknown_key`.
- With several signatures, the best result counts: `valid` > `revoked_key` > `invalid_signature` > `unknown_key`.

**Evidence with an invalid signature never counts.** `invalid_signature` means the payload no longer matches its signature: it may have been altered after signing, e.g. a score or a builder ID changed. `impact` ignores such evidence for every evidence type and every policy, with or without `require_verified`. The note says `evidence with invalid signature ignored [...]`. Importing also never lets a non-valid record replace a `valid` one with the same identity: the valid one is kept and the import warns.

A policy with `"require_verified": true` counts only `valid` evidence. Any other evidence leaves the edge `needs_review`. This applies to every evidence type, so unsigned `declared` or `influence` evidence never counts under such a policy.

**`impact -trust` only downgrades.** Evidence recorded as `valid` whose signer is now `revoked` in the trust root counts as `revoked_key`. `impact -trust` never upgrades `unverified` or failed evidence. To upgrade, import the attestation again with `-trust`. For a `key_revoked` event, the trust root supplies `revoked_at`, and each affected evidence is noted as claimed before or after it (no `claimed_at` means after). The status is `needs_review` either way: `claimed_at` is self-reported, and a holder of the key can backdate it.

**The `verification` stored in `graph.json` is a recorded result, not proof.** Whoever can edit the graph can edit the status. To check it against the records themselves, use [`verify`](#re-verifying-recorded-evidence).

What is **not** verified:

- X.509 certificate chains;
- Sigstore (Fulcio certificates, Rekor inclusion);
- trusted timestamps (RFC 3161), so `claimed_at` is never trustworthy;
- thresholds above one signature.

The keys in `examples/slsa-build/trust.json` were generated once to sign the example. Their private keys were discarded.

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
3. Checks the signature again.
4. Checks that the record produces **this** evidence **on this edge**. For in-toto, the dependency and subject digests must match the two ends of the edge, and `builder`, `claimed_at`, `signer` and the digests must match the record. For influence, `from` and `to` must match the edge, and `method`, `score`, `stderr` and `claimed_at` must match the record.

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
| `unbacked_valid` | stored `valid`, but there is no source file (none recorded, or a URL or identifier) | **yes** |
| `skipped` | nothing to re-verify: unsigned evidence, OpenLineage run IDs, hand-written evidence that claims nothing | |

A discrepancy means the graph claims more than its records support. `verify` then exits with `4`. `-o` writes the full report as JSON and never changes the graph.

`impact -trust trust.json -reverify` runs `verify` first and analyses a copy of the graph with the re-verified statuses:

- An edited score or a record that cannot be found counts as `invalid_signature`, so the evidence never counts.
- Evidence with no source counts as `unverified`.
- Unlike `-trust` alone, `-reverify` may **upgrade** `unverified` evidence whose signature really verifies.

Discrepancies are printed to stderr.

Graphs written before v0.7.0 have no `source_digest`. For their in-toto evidence, `verify` uses `ref` as the file, but only when `ref` looks like a path, and tries every statement in it. Influence evidence from those graphs cannot be re-verified.

When sources are outside the graph's directory, pass `-base`. For example, `examples/openlineage` reads `../slsa-build`:

```sh
origin-trace verify -g examples/openlineage/graph.json -trust examples/slsa-build/trust.json -base examples
```

## Coverage: what the graph does not back

`coverage` lists the gaps that limit what an analysis can conclude:

```console
$ origin-trace coverage -g examples/model-lineage/graph.json
coverage: 8 artifacts (7 models, 1 datasets), 7 edges
valid means: stored, not re-verified

declared_only_edges                  2/7  28.6%   edges with only declared evidence, or none
edges_without_valid_signed_evidence  7/7  100.0%  edges with no evidence whose verification is valid
artifacts_without_digest             0/8  0.0%    artifacts with no digest
datasets_without_version             0/1  0.0%    datasets with no digest (the digest is the version)
models_without_inputs                2/7  28.6%   models with no incoming edge: their inputs are not recorded
models_without_signed_provenance     5/7  71.4%   models with inputs, none backed by signed provenance (execution evidence that is valid)

models_without_inputs:
  M0
  M3
…
```

| Metric | What it means |
|---|---|
| `declared_only_edges` | edges backed only by someone's statement, or by nothing |
| `edges_without_valid_signed_evidence` | edges with no evidence whose `verification` is `valid` (`invalid_signature` never counts) |
| `artifacts_without_digest` | artifacts whose content is not pinned |
| `datasets_without_version` | datasets without a digest. The digest serves as the version; a separate `version` field is planned with versioned dataset IDs |
| `models_without_inputs` | models with no incoming edge. This is the clearest sign of missing lineage: nothing revoked upstream can ever reach them in the analysis |
| `models_without_signed_provenance` | models that have inputs, none of them backed by a valid `execution` record |

The model and dataset metrics look at `kind` = `model` / `dataset` exactly; other kinds are counted separately. "Valid" means the status stored in the graph by default, downgraded for revoked keys with `-trust`, or re-verified from the source records with `-trust -reverify`. `-o json` gives the same report as JSON. `coverage` only reports, and exits `0`.

`impact` points at the same gaps:

- A report on a graph with models that have no recorded inputs starts with a note: `N models have no recorded inputs and cannot be evaluated: …`.
- A `cleared` artifact gets a caveat when **any** path from the revoked source to it crosses a declared-only edge or an artifact without a digest: `note: cleared within an incompletely evidenced graph: …` (`caveat` in JSON). In that case the clearance rests on unbacked parts of the graph.

Neither note changes a status or the exit code.

## How propagation works

For each edge, the policy gives a verdict:

| Verdict | When |
|---|---|
| propagate | `use` trigger and at least one accepted, valid evidence; or `influence` trigger and score ≥ threshold |
| review | no accepted evidence, or `influence` trigger without a measurement |
| block | `influence` trigger and score + max(`clear_margin`, 2 × `stderr`) < threshold, for every accepted measurement. A score below the threshold but within that margin is `review` ("too close to clear"). |

`cleared` is relative to the paths the graph records; see [Coverage](#coverage-what-the-graph-does-not-back). An artifact's status is the best path from the source, and each path is only as strong as its weakest edge (`max` over paths of `min` over edges, ordered `cleared < needs_review < affected`). Integrity evidence whose digests no longer match the artifact is ignored. Under a `require_verified` policy, evidence whose `verification` is not `valid` is not accepted either.

| Event | Rule |
|---|---|
| `dataset_right_revoked`, `derived_right_revoked` | Propagate the source's attached policies (default: `use`) |
| `artifact_revoked` | Built-in `use` policy: anything derived from a withdrawn artifact is affected |
| `key_revoked` | Edges with evidence signed by the key → target `needs_review`. With `-trust`, each evidence is noted as claimed before or after the key's `revoked_at`. Revoking a key does not by itself revoke a usage right |

## Benchmark

[`docs/benchmark.md`](docs/benchmark.md) compares evidence-typed analysis with ancestry on synthetic ML-pipeline graphs, sweeping evidence quality: measurement coverage and noise, declared-only, false, missing and tampered edges, and the threshold. It reports recall first, because a missed artifact is worse than extra remediation. It also lists the configurations where evidence does **not** beat ancestry. The data is synthetic and the influence model is an assumption; see its *Limitations* section. To regenerate it:

```sh
go run ./cmd/origin-bench -seed 1 -graphs 20 -queries 5 -out docs   # or: make bench
```

## Roadmap

- [x] Import in-toto / SLSA Provenance v1 (statements, DSSE envelopes, `.intoto.jsonl` bundles)
- [x] Import OpenLineage RunEvents (merged per run, COMPLETE runs only); match in-toto artifacts through the `originTrace_digest` facet
- [x] Import influence reports (bare or signed); `influence_methods` on policies
- [ ] Versioned OpenLineage dataset IDs (`namespace/name@version`); use `columnLineage` to annotate edges
- [ ] Influence across several hops (e.g. dataset → distilled model)
- [x] Verify DSSE signatures against a trust root (ECDSA P-256, Ed25519); `require_verified` policies
- [x] Re-verify recorded evidence from its source attestation or report (`verify`, `impact -reverify`)
- [x] Coverage report of evidence gaps; caveats on `cleared` and a note on models without recorded inputs
- [ ] X.509 / Sigstore (Fulcio, Rekor) verification and trusted timestamps
- [ ] ODRL import for policy expression; multi-policy combination and conflict reporting
- [ ] C2PA manifest ingest (ingredients → edges)
- [x] Synthetic benchmark vs. the ancestry baseline ([docs/benchmark.md](docs/benchmark.md))
- [ ] Benchmark on real lineage with retraining as ground truth

## License

[Apache-2.0](LICENSE)
