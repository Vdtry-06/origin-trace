# Propagation

How a revocation event travels through the graph, a worked example, and when this beats ancestry.

## Concepts

- every derivation edge carries **typed evidence**: `declared`, `integrity`, `execution`, `influence`;
- every policy has a **trigger**: `use` (any derivation counts, as with typical licences) or `influence` (only measurable influence above a threshold counts, as with consent or unlearning obligations);
- every revocation event is one of four **types**: `key_revoked`, `artifact_revoked`, `dataset_right_revoked`, `derived_right_revoked`.

The result for each descendant is `affected`, `needs_review` or `cleared`, plus the exact path and the evidence that decided it.

**Influence is experimental.** Only a measured influence below the threshold clears an edge, so every `cleared` result rests on an influence measurement. A per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source, and in the [case study](case-study.md) it cleared correctly only in narrow conditions ([limits](limits.md)). `impact` adds a note when a result is cleared, and `audit` labels such results *CLEARED (influence, experimental)*. In the JSON of both, a cleared finding has `"basis": "influence"`; other findings have no `basis`. Check a clearance before relying on it.

## How propagation works

For each edge, the policy gives a verdict:

| Verdict | When |
|---|---|
| propagate | `use` trigger and at least one accepted, valid evidence; or `influence` trigger and score ≥ threshold |
| review | no accepted evidence, or `influence` trigger without a measurement |
| block | `influence` trigger and score + max(`clear_margin`, 2 × `stderr`) < threshold, for every accepted measurement, and [no measurement in doubt](#when-a-measurement-clears-an-edge). A score below the threshold but within that margin is `review` ("too close to clear"). |

`cleared` is relative to the paths the graph records; see [Coverage](coverage.md#coverage-what-the-graph-does-not-back). An artifact's status is the best path from the source, and each path is only as strong as its weakest edge (`max` over paths of `min` over edges, ordered `cleared < needs_review < affected`). Integrity evidence whose digests no longer match the artifact is ignored. Under a `require_verified` policy, evidence whose `verification` is not `valid` is not accepted either.

| Event | Rule |
|---|---|
| `dataset_right_revoked`, `derived_right_revoked` | Propagate the source's attached policies (default: `use`) |
| `artifact_revoked` | Built-in `use` policy: anything derived from a withdrawn artifact is affected |
| `key_revoked` | Edges with evidence signed by the key → target `needs_review`. Evidence whose check failed at the import (`invalid_signature`, `unknown_key`, `unsigned`) does not count even if it names the key; `unverified` evidence counts with a note that its signer is only claimed; a later check takes none out ([which evidence counts](verification.md#verifying-signatures)). With `-trust`, each evidence is noted as claimed before or after the key's `revoked_at`. Revoking a key does not by itself revoke a usage right |

**Dataset versions.** When the target of an artifact event is a dataset `series` (for OpenLineage, the table name `namespace/name`), the event applies to every version of it, plus an unversioned artifact of that ID if the graph has one: each is a source, and every path starts at one of them. The report lists them as `sources`. A target `name@version` applies to that version only (if that version has the same content as another, it is an `alias` of it, and the event applies to that artifact, with a note); a version the graph does not have is an error, not an empty result. The policies consulted are those attached to the target, to each of its versions, and, for a single version, to its series; a policy attached to one version starts only from that version, and applies to it under each of its keys: it still does after a record gives the version a digest, and so another ID. A source that none of these policies starts from (another version of the table, say) is analysed with the default `use` policy, as an event on it alone would be, unless `-policy` names one policy. *Changed in v0.27.3;* before, such a source was not analysed when another had a policy. See [dataset versions](importing.md#dataset-versions).

### When a measurement clears an edge

An edge clears only on a measurement the policy counts, and only when every measurement on the edge allows it:

- **They agree.** Every measurement by a method the policy accepts, counted or not, has its score plus margin below the threshold. So under `require_verified`, an unsigned measurement of 0.9 does not make the edge affected, and does keep it from clearing ([#119](https://github.com/Vdtry-06/origin-trace/issues/119)).
- **None is in doubt.** No measurement on the edge, by any method and with any score, has a check that failed: `invalid_signature`, `unknown_key`, `revoked_key`, `out_of_scope` or `identity_mismatch`, or `valid_at_signing_revoked_now` unless the policy accepts it. And none has a [last check](graph-format.md#the-last-check) that could not confirm it: its file was missing, say. A measurement that is `unsigned`, or `unverified` because nothing has checked it, is not in doubt; whether it counts is for `require_verified`.

Otherwise the edge is `needs_review`, and the note names the measurement: `influence 0.1 < threshold 0.5, but a measurement of 0.9 (unsigned) keeps it from clearing`, or `… (invalid_signature) leaves it in doubt`. Neither rule makes an edge affected. Which measurement was imported first, or states the later time, plays no part: import keeps them all ([importing](importing.md#importing-influence-measurements)), and a graph where one no longer holds is built again without it.

*Changed in v0.27.2.* Before, of the measurements a policy did not count, only an `out_of_scope` or `revoked_key` one that reached the threshold kept an edge from clearing, under `require_verified`. On one graph, this rule only moves results from cleared to needs review.

### Clearing with no margin

When the policy sets no `clear_margin` and a measurement has no `stderr`, or `stderr` 0, the margin is 0, and any score below the threshold clears, however noisy it is. On the [benchmark](benchmark.md) at noise sd 0.05 and τ = 0.1, this reports truly affected artifacts as `cleared` (69 under the `bottleneck` ground truth), and a margin of 0.05 removes them ([#116](https://github.com/Vdtry-06/origin-trace/issues/116)). Loading such a graph warns "no clear_margin".

Reports also mark each cleared finding that rests on such an edge: it would not be cleared if every edge cleared while one of its accepted measurements had no margin were `needs_review` instead. One measurement with no margin is enough, even when another on the same edge has a `stderr` and gives the larger score + margin. `impact` prints the note *cleared with no margin: …* under the finding, and its JSON adds `"no_clear_margin": true`; the audit report marks it *Cleared with no margin* in Markdown and HTML and adds the same field in JSON. A note counts these findings. The status itself and the exit code do not change. A finding below such an edge but reached only through an artifact cleared with a margin is not marked: it is cleared either way.

### Events on one version of a table

The table-level artifact `name` (no version) stands for every version. Something derived from it may have used any version: an OpenLineage job that sent no version facet, or a build that names a warehouse table without `originTrace_datasetVersion` ([joining warehouse tables](importing.md#joining-warehouse-tables)). No path from `name@v1` is not evidence that `v1` was not used.

So when the event is on `name@v1` and the graph has the table-level artifact `name`:

- `name@v1` and what derives from it are analyzed as above;
- every descendant of `name` is **needs review at least**. It can still be affected through an explicit path from `name@v1`, but it is never cleared and never left out. The decisive hop's note says why: `name has no version: which version was used is not known (the event is on name@v1)`;
- `name` itself is not a finding, and no edge is added to the graph: this is part of the analysis only;
- the report has a note naming the table.

A result with only `needs_review` exits 3, like any other result that needs action.

*Changed in v0.14.0.* Before, an event on one version did not reach what derived from the table-level artifact. For example, in [`examples/openlineage-versions`](../examples/openlineage-versions/README.md) the event on `@103` exited 0; it now marks the weekly report needs review and exits 3.

### Runs that did not complete

An OpenLineage run that ended `FAIL` or `ABORT`, that has no terminal event, conflicting ones, or that is a streaming job, read its inputs and may have written its outputs: the output may hold none, part or all of it. `import openlineage` records its edges with an `outcome` on the execution evidence ([importing](importing.md#importing-openlineage)). `impact` counts an edge as **needs review at most**, never affected, when its evidence includes a record with an `outcome` and no counted execution or integrity record of a completed run; the hop's note says `recorded only by runs that did not complete (outcome failed), so needs_review at most`. One completed run of the same job with the same input and output makes the edge count as usual again; `declared` evidence does not. An influence measurement still clears the edge: it measures the data, not the run. Ancestry mode reports every descendant affected, as always.

*Changed in v0.20.0.* Before, such runs gave no edge: what derives from their outputs started from nothing, and an event on their inputs did not reach it.

### Runs that name two versions of one dataset

An OpenLineage run writes one version of an output and reads one version of an input. When its events name two or more versions of one dataset, as output or as input, `import openlineage` keeps an edge to each and warns ([importing](importing.md#dataset-versions)). One of the run's records is wrong, or the run wrote or read several versions; the records do not say which. So `impact` counts each such edge as **needs review at most**, never affected, when its evidence includes a record of that run and no counted execution or integrity record of a completed run that does not contradict itself. The hop's note names the run, the dataset and the versions, for example `run R names 2 versions of S as output (A, B): it wrote one, or its records are wrong, so needs_review at most`. A signed attestation of the run that lists the version, or the event of another completed run of the same job with the same input and output, lifts the cap. A run that did not complete, `declared` evidence, or another run that also names two versions does not. Which dataset the run named an end as comes from `to_datasets` and `from_datasets`. Without them (a graph written before v0.27.0), a version of several datasets counts as named as each, so no conflict is missed. Only OpenLineage records set the cap: an attestation names content by digest, signed. An influence measurement still clears the edge, unless an end of it [has several keys](#artifacts-with-several-keys). If the run did write the version, the influence was measured low; if not, there was none. Ancestry mode reports every descendant affected, as always.

The cap depends on records on other edges: a record of the run's other version caps an edge that did not change. The gap report asks for the record that lifts it (`two_versions`, see [audit](audit.md#gaps-to-fill-first)), and [property 5](properties.md#5-a-run-that-names-two-versions-of-one-dataset-gives-at-most-needs_review) gives the argument.

*Changed in v0.27.0.* Before, each edge counted as usual, so both versions were affected by an event on the run's input ([#126](https://github.com/Vdtry-06/origin-trace/issues/126)).

### Artifacts with several keys

An artifact can have several keys: digests in two algorithms, a version label and a digest, or an ID it had before two artifacts were joined. The record that joined them may be wrong ([identity](identity.md#a-join-can-be-wrong)), so in evidence mode:

- **an influence measurement does not clear an edge with such an end.** It would give **needs review** instead: the report names one key, and the graph does not record which. This includes an OpenLineage dataset with both a version facet and the digest facet. The gap report lists the edge as `several_keys`, which nothing that can be imported fills;
- **a source with several keys is a finding too,** needs review, when a recorded edge leads to it from the event's sources or from what the event reaches, or when the event reaches its table. In ancestry mode it is affected when an edge leads to it from an affected artifact. The hop's note says why. The same holds for a source that the target names only by a name, a uri, or a dataset it is no labelled version of. [Table scope](#paths-that-reach-a-version-or-a-table) passes through such a source: what derives from it, or from a version of it, is needs review at least when it would be if it were no source;
- **a policy that names several sources of the event,** one of them by its ID, with several keys, or only by a name or a uri, lists a source that derives from another one, needs review: if the record behind that is wrong, only one of them has the policy. So does an event on a Postgres table typed in upper case, when a record uses that text as the name of something else;
- **a table that was joined** keeps its versions ([below](#paths-that-reach-a-version-or-a-table)). Which part of it a record without a version is about is not known, so no gap is ranked for it;
- **a policy attached to another key** than the one the event names clears nothing for that event. Nor does a policy on a dataset or a uri when the event names, by its digest, content written there without a version label: use the dataset as the target, or put the policy on the digest.

A policy is on an artifact, whichever of its keys, names or uris the policy's `source` uses, and applies to an event that names the artifact in another way. A policy on a full digest, for example, also applies when the event uses the short ID, and can then clear what it clears for an event on the digest. A policy on a table, when the event is on several artifacts and only some of them are versions of that table, starts from all of them, and clears nothing.

*Changed in v0.27.3.* Before, such an edge could clear, a source was never a finding, and a policy could be ignored, and the default `use` policy taken, when its `source` and the event named the artifact differently. With `-policy`, `impact` then exited 1 (`policy "p" is not attached to …`); now it runs, and can exit 0.

### Inputs named without a digest

A build's input named without a digest is known by name only. Import intoto records it for a warehouse table ([joining warehouse tables](importing.md#joining-warehouse-tables)), and marks the execution and integrity evidence of the edge `by_name`. The name says where the build read; it does not say that the content it read is the content an event concerns. So `impact` counts an edge as **needs review at most**, never affected and never cleared, when its evidence includes a `by_name` record and no counted execution or integrity record of a completed run that binds the input by digest. The hop's note says `input named without a digest (by table name or uri), so needs_review at most and never cleared`. An execution or integrity record of a completed run on the same edge that binds the input by digest lifts the cap; a run that did not complete, or `declared` evidence, does not. Nor does a record of the same type and `ref` as one marked `by_name`: one attestation that names its input both ways does not lift its own cap (since v0.27.2). The rule reads the evidence only; the edge's `relation` plays no part. It applies in evidence mode; ancestry mode reports every descendant affected, as always. `verify` checks `by_name` against the source record: a graph that drops it claims more than the record, and verify exits 4. A graph imported before v0.20.0 has no `by_name`: `verify` exits 4 with `by_name missing`, says that releases before v0.20.0 did not write the field, and asks to import the attestations into a new graph: importing one again into the same graph adds the record with `by_name` and keeps the old copy, which `verify` goes on to report.

Any evidence on the edge sets a cap, whether or not the policy counts it. Evidence with an invalid signature does not set it, and never lifts one; but a record with an invalid signature that names the input without a digest still keeps the edge from being `cleared` (it does not make `affected` less). A record is never stronger invalid than valid: one of a run that did not complete, which does not block `cleared` when valid, has no effect when invalid. So `impact -reverify`, which marks a record whose source file was replaced as `invalid_signature`, does not clear what plain `impact` reports as `needs_review`. A cap is lifted only by **counted** evidence, the evidence the decision itself counts: valid for the edge (an integrity record whose digests do not match is not), of a type the policy accepts, and verified when the policy sets `require_verified`. So a policy that counts only influence measurements still sees that the input was named without a digest, and does not clear the edge.

Why this cap also blocks **cleared**, and the one for [runs that did not complete](#runs-that-did-not-complete) does not: a measurement says how much some content influenced the output. On an input known by name only, nothing says which content was measured, nor that it is the content the event concerns, so it cannot clear. A run that did not complete read inputs whose content is known as on any edge; what is uncertain is only whether its output holds what it wrote, so a measurement of that output still means what it says. More in [identity](identity.md#what-a-name-cannot-show).

*Changed in v0.20.0.* Before, such an edge counted like any other, so a model trained on a table named by a signed build was affected by an event on the table.

### Paths that reach a version or a table

The same holds when a path, not the event, reaches a version or a table:

- a path reaches `name@v1`, and the graph has `name` without a version: every descendant of `name` is **needs review at least**, with the note `name has no version: which version was used is not known (the event reaches name@v1)`;
- a path reaches `name` without a version, and the graph has versions of it: every descendant of each version is **needs review at least**, since the event may concern any version. The note on the first hop is `name@v1 is a version of name, which the event reaches without a version: which version the event concerns is not known`.

Further:

- Only a version or table that is affected or needs review brings this in; a cleared one does not.
- What this marks can reach another table that is in the graph both ways, so the analysis repeats until nothing more is brought in. The result does not depend on how many rounds it took, and the same graph and event always give the same report, byte for byte.
- The report has a note for each such table. `coverage` lists them under `tables_with_and_without_version`, and an import warns (`table_with_and_without_version`) when it first puts a table in the graph both ways.

A place that is not a table works the same way: content that an attestation names at a location is a version, without a label, of the place there, so an event that reaches the OpenLineage dataset at that location (the place) makes what derives from the content needs review at least ([places and uris](importing.md#places-and-uris)). *Changed in v0.22.0;* before, the two were joined into one artifact by URI, and what derived from the content was affected.

*Changed in v0.20.0.* Before, only an event on a version did this. A path that reached a version, or the table, stopped there, and what derived from the other side was not reported. For example, an event on a raw export in the `examples/openlineage-versions` graph of v0.11.0 or v0.12.0, which holds `sales.orders` both ways, now also marks the weekly report needs review.

## Edges left out for a cycle

Import keeps an edge apart, in `left_out_edges`, when it lies on a cycle and no record on it is sure ([importing](importing.md#uncertain-edges-on-a-cycle)). Such an edge is recorded lineage, so an event follows it:

- in evidence mode it gives **needs review at most**, whatever its evidence. A measurement below the threshold can still clear it where the usual rules allow (never on an input named without a digest). In ancestry mode it counts as any other edge;
- table scope crosses it as it crosses any edge;
- in evidence mode, the hop's note says that the edge is left out for a cycle;
- a cleared artifact that such an edge leads to from the event has a caveat that says so;
- a run that names two versions of a dataset is found also when one of the versions is only on such an edge.

An edge from an artifact to itself is in `left_out_edges` too ([importing](importing.md#uncertain-edges-on-a-cycle)). It leads to no other artifact. It matters when the event is on that artifact and the artifact has a digest: the step can lead to a copy, so the artifact is **needs review** itself ([a join can be wrong](identity.md#a-join-can-be-wrong)). It matters too for a table that a run updates in place without naming a version or a digest: an event on one version of the table then reaches what derives from its other versions ([paths that reach a version or a table](#paths-that-reach-a-version-or-a-table)).

With these edges the graph has cycles, and a status is still the best path over all recorded edges, each as strong as its weakest edge. A path names no artifact twice, except that one that starts at a table or a version whose use is not known can end there. *Added in v0.27.1.*

## Worked example

[`examples/model-lineage/graph.json`](../examples/model-lineage/graph.json):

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
note:  1 cleared result rests on influence measurements, which are experimental: a per-edge score does not compose over several steps, so check a clearance before relying on it (docs/limits.md)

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

## Evidence vs. ancestry

**Does this beat ancestry?** Only under some conditions, and only on synthetic data so far. The [benchmark](benchmark.md) compares both approaches on generated ML-pipeline graphs.

- **Where it helps:** evidence-based analysis matches ancestry's recall with fewer artifacts flagged when influence measurements cover many edges and their noise is small, or covered by a clearing margin. Its precision gain over ancestry is larger when many edges are read-only (the job read the data, but the data did not influence the result).
- **Where it does not help:**
  - **Sparse measurements:** evidence-based analysis then sends almost everything to manual review, and the result looks like ancestry.
  - **Noisy measurements with no clearing margin:** a measurement that falls below the threshold by chance clears an artifact that is truly affected, so recall drops below ancestry's.
  - **Missing lineage, or a trusted signer who lies:** no evidence model fixes these.

Even where the analysis helps, most of the saving becomes `needs_review` work, not automatic decisions. The benchmark's *Limitations* section applies to all of these numbers.

### Benchmark

[`benchmark.md`](benchmark.md) compares evidence-typed analysis with ancestry on synthetic ML-pipeline graphs, sweeping evidence quality: measurement coverage and noise, declared-only, false, missing and tampered edges, and the threshold. It reports recall first, because a missed artifact is worse than extra remediation. It also lists the configurations where evidence does **not** beat ancestry. The data is synthetic and the influence model is an assumption; see its *Limitations* section. To regenerate it:

```sh
go run ./cmd/origin-bench -seed 1 -graphs 20 -queries 5 -out docs   # or: make bench
```
