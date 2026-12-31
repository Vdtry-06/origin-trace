# Coverage

`cleared` only holds within the graph: it means "no influence along any path the graph records". Coverage shows what the graph does not back.

## Coverage: what the graph does not back

`coverage` lists the gaps that limit what an analysis can conclude:

```console
$ origin-trace coverage -g examples/model-lineage/graph.json
coverage: 8 artifacts (7 models, 1 datasets), 7 edges
valid means: stored, not re-verified

declared_only_edges                  2/7  28.6%   edges with only declared evidence, or none
edges_without_valid_signed_evidence  7/7  100.0%  edges with no evidence whose verification is valid
artifacts_without_digest             0/8  0.0%    artifacts with no digest
datasets_without_version             0/1  0.0%    datasets with neither a digest nor a recorded version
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
| `datasets_without_version` | datasets with neither a digest nor a `version` (for example an OpenLineage table without the version facet): nothing identifies which version was used. A `version` alone is self-reported; such a dataset still appears under `artifacts_without_digest` |
| `models_without_inputs` | models with no incoming edge. This is the clearest sign of missing lineage: nothing revoked upstream can ever reach them in the analysis |
| `models_without_signed_provenance` | models that have inputs, none of them backed by a valid `execution` record |
| `artifacts_joined_by_name` | artifacts a record names by URI alone (`names` with basis `uri`), not by digest: an OpenLineage dataset, a warehouse table or a file an in-toto build names without a digest. Naming a location does not say which content was there. |
| `provenance_conflicts` | edges into an artifact that has signed provenance, from an input the signed record does not mention, recorded by a source that identifies the artifact by digest (see below). Shown in text only when there is one; JSON always has it |
| `provenance_unchecked_name_joins` | the same kind of edge, recorded only by sources that know the artifact by name (or whose kind cannot be told): not compared (see below). Shown in text only when there is one; JSON always has it |
| `name_joins_without_version` | warehouse tables that an in-toto dependency names without a digest and without `originTrace_datasetVersion`: the build read some version of the table, which one is not recorded. An event on one version marks what derives from such a table needs review ([joining warehouse tables](importing.md#joining-warehouse-tables)). Shown in text only when there is one; JSON always has it (since v0.14.0) |
| `datasets_same_name_different_namespace` | Postgres datasets whose `{database}.{schema}.{table}` the graph also holds under another namespace: another port, another host, or a host spelled in another case by a graph from an earlier release. If both namespaces name the same server, lineage recorded under one is not followed from the other. Only reported: nothing is merged and no exit code changes. Versions of one table share their namespace and do not count on their own. Total is the number of Postgres datasets. Shown in text only when there is one; JSON always has it, as the last metric. The [audit report](audit.md) lists it among the gaps on the event's paths when the event reaches such a table ([host case](importing.md#joining-warehouse-tables)) |
| `tables_with_and_without_version` | tables the graph holds both without a version and with versions, for example from OpenLineage events with and without the version facet. Lineage recorded on the table and lineage recorded on a version do not meet; impact marks what derives from either side needs review at least when an event reaches the other ([propagation](propagation.md#paths-that-reach-a-version-or-a-table)). Shown in text only when not empty |
| `digest_algorithm_unmatched` | artifacts known by a content digest in another algorithm than most of the graph (the main algorithm is the one most artifacts use; a tie goes to `sha256`, then the order of accepted algorithms). Git object IDs (`gitCommit`, `gitTree`, `gitBlob`, `gitTag`) are left out: a build lists its source repository by commit next to its files, and a commit is never the content a file digest names. A record that names content by `sha512` alone gets another artifact than one that named it by `sha256` first, and lineage stops between the two ([identity](identity.md#by-digest)). Only reported: nothing is joined. The audit states this limitation whenever the metric is not empty, since the artifact split off is not on the event's paths. Shown in text only when there is one; JSON always has it |
| `artifacts_from_graph_v0` | artifacts that hold a name, a version or a join by URI carried over from a graph in format v0 (`source: graph_v0`, see [migrate](commands.md)): format v0's import rules made them, and importing the source records again into a new graph may join them otherwise and give other statuses. Shown in text only when not empty; the audit lists it among its limitations. |
| `runs_with_two_versions` | OpenLineage runs whose events name two or more versions of one dataset, as output or as input ([importing](importing.md#dataset-versions)). A run writes one version of an output and reads one version of an input, so a record is wrong or the run wrote or read several; the records do not say which. Every version keeps its edges. Items are the runs; the text lists each run, side, dataset and versions, and so does `runs_with_two_versions` in JSON. A version that is a version of more than one dataset, on evidence that does not record which the run named (a graph written before v0.27.0), counts for each and is marked `dataset not recorded` (`not_recorded` in JSON): such an entry may be no conflict at all. Total is the number of OpenLineage runs. Shown in text only when there is one; JSON always has the metric, as the last one (since v0.27.0) |

Edges [left out for a cycle](importing.md#uncertain-edges-on-a-cycle) are listed apart, under `left_out_edges`, when there are any, with the edges whose two ends records joined into one artifact ([identity](identity.md#a-join-can-be-wrong)). `declared_only_edges` and `edges_without_valid_signed_evidence` do not count them; the metrics about models, provenance and runs read them too. `audit` lists those on the event's paths as gaps named `left_out_edges`. *Added in v0.27.1.*

The model and dataset metrics look at `kind` = `model` / `dataset` exactly; other kinds are counted separately. "Valid" means the status stored in the graph by default, downgraded for revoked keys with `-trust`, or re-verified from the source records with `-trust -reverify`. `-format json` gives the same report as JSON, starting with `schema: "origin-trace/coverage/v1"` (`-o` names a file to write it to; before v0.21.0, `-o json` was the format, which still works for one minor release with a warning). `coverage` only reports, and exits `0`.

`impact` points at the same gaps:

- A report on a graph with models that have no recorded inputs starts with a note: `N models have no recorded inputs and cannot be evaluated: …`.
- A `cleared` artifact gets a caveat when **any** path from the revoked source to it crosses a declared-only edge or an artifact without a digest: `note: cleared within an incompletely evidenced graph: …` (`caveat` in JSON). In that case the clearance rests on unbacked parts of the graph.

Neither note changes a status or the exit code.

## Provenance conflicts

A signed build attestation lists the inputs of its output; another source, typically an OpenLineage run, may record an input it does not list. `provenance_conflicts` reports each such input. It does not say which source is right: **not mentioned is not denied**. A build may list only some of its inputs, and an orchestrator may record a read that did not go into the build.

- **A signed record** is an in-toto attestation, identified by its `source_digest` (by its `ref` in graphs older than v0.7.0), with `execution` evidence whose verification is valid on an edge into the output. "Valid" follows the same rule as the other metrics (stored, downgraded by `-trust`, or re-verified with `-reverify`). An unsigned or unverified attestation defines no scope.
- **The inputs it mentions** are the sources of the edges into the output that carry any evidence from that record.
- **Every other edge into the output** is looked at on its own, with its evidence (influence measurements aside: they record no input; an edge with nothing else is not listed, `declared_only_edges` does):
  - it is a **conflict** when at least one piece of that evidence comes from a source that identifies the output **by digest**, the same scope as the signed record;
  - otherwise, when every source of the input knows the output by name only (a URI join) or its kind cannot be told, it is **not compared**: it goes to `provenance_unchecked_name_joins` instead. Whether two records that share only a name describe the same content is not known; reporting it as a conflict could be wrong, and a missed comparison stays visible in that list.
- Two signed records for one output that list different inputs each produce a conflict for the other's inputs, whatever name joins the output also has.

Each entry lists the evidence for the input (type, verification, ref or source, and the inferred kind of source) and the signed records that do not mention it. `provenance_unchecked_name_joins` has the same entries. Text output shows either list only when it is not empty; JSON always has both (`provenance_conflicts`, `provenance_unchecked_name_joins`).

### Which source evidence comes from

The graph does not record which importer wrote a piece of evidence, so the kind of source is **inferred** from the fields each importer writes:

| Evidence | Inferred source | Identifies the output by |
|---|---|---|
| `execution` or `integrity` with a `source_digest` | in-toto attestation (every one imported since v0.7.0) | digest |
| `execution`, `verification: unsigned`, neither `source` nor `source_digest` (the `ref` is a run ID) | OpenLineage run | digest, unless the output has a name with basis `uri` from `openlineage` (or from `graph_v0`: format v0 wrote only `openlineage`): then name only |
| `declared` | declaration (an unsigned statement) | digest when the output has a digest and no name with basis `uri`; otherwise name only |
| anything else, including in-toto evidence from before v0.7.0 (no `source_digest`) | unknown | not known: not compared |

**Limit:** this is an inference. A hand-written graph can imitate the fields of any importer, and evidence written by another tool may be classified as one of these. Graphs written by origin-trace's own importers are classified as the table says.

```console
provenance_conflicts:
  Y -[airflow/train]-> M: recorded by [execution unsigned ref run-1 (openlineage)]; not mentioned by the signed record train.intoto.jsonl (sha256:aaaa…) signed by ci
  Z -[declared]-> M: recorded by [declared (unsigned statement)]; not mentioned by the signed record train.intoto.jsonl (sha256:aaaa…) signed by ci
  (not mentioned is not denied: origin-trace does not decide which record is right)
```

Neither list changes a status, edge or exit code. `audit` shows them under *Coverage → Provenance conflicts* and *Provenance not compared (joined by name)*, counts a listed edge on the event's paths among the gaps on the paths, and adds a limitation when there is a conflict.
