# Importing lineage

origin-trace builds and extends a lineage graph from three kinds of record. See the [graph format](graph-format.md) for the fields they produce.

## File encoding

Every JSON or JSON Lines file origin-trace and origin-trace-keyless read must be UTF-8: graphs, trust roots, trusted roots, OpenLineage events, attestations, influence reports, import reports and the source records `verify` reads again.

- **A UTF-8 byte order mark** at the start of the file is ignored. Notepad and PowerShell's `Out-File -Encoding utf8` write one. In JSON Lines it can only be at the start of the first line. Digests are unaffected: an audit report records the sha256 of each input file as it is, mark included.
- **A UTF-16 file** is refused, with exit 1 and `<file> is UTF-16; save it as UTF-8`. Windows PowerShell 5.1 writes UTF-16 with `>`; use `| Out-File -Encoding utf8 <file>` there, or PowerShell 7. A source record that `verify` reads again is the exception: like any record it cannot read, it is reported as `record_not_found`, with the same message.

Files origin-trace writes are UTF-8 without a byte order mark.

## Repeating an import, and import order

These hold for every importer and are checked in CI (`cmd/origin-trace/determinism_test.go`):

- **Importing the same files again leaves `graph.json` unchanged, byte for byte.** For OpenLineage this needs all events of a run to be imported together, each time: an import replaces the run's record with what its events say, so importing again only one of two files that hold events of one run can change the graph. The other exception is an input or output whose `uri` is the short ID that one of its own digests gives (`sha256:` and 12 digits): when another record gives it a digest of a preferred algorithm, whether that `uri` stays in `series` depends on the order, and importing everything again can add it.
- **The order of imports does not change `graph.json`**, within one importer or between importers: importing `a` then `b`, `b` then `a`, or both in one command gives the same file, byte for byte ([canonical order](graph-format.md)). IDs come from a digest, a version or a place, never from the record that came first. Two conditions: import all events of a run together ([#136](https://github.com/Vdtry-06/origin-trace/issues/136): a run's events split over imports can give another `claimed_at` or `outcome`, or fewer edges); and write influence reports so that each result can mean only one edge ([below](#importing-influence-measurements), [#162](https://github.com/Vdtry-06/origin-trace/issues/162)). An order can also be refused, with nothing written, for example when an influence report comes before the record of the edge it measures ([property 3](properties.md#3-the-order-of-import-does-not-change-the-graph) lists the cases). *Changed in v0.27.2:* attestations and measurements no longer need a `ref` of their own. *Changed in v0.22.0 (graph format v1);* before, an OpenLineage dataset joined to an in-toto artifact kept the ID it had first.
- **An import adds.** What it changes in the evidence and edges an earlier import wrote:
  - **evidence is added next to what is there, and never replaces it.** Evidence from an attestation or an influence report is left out only when the edge already has evidence equal to it in every field, so importing a file again the same way changes nothing. A copy that differs in anything (another signature result, another file, another score) is kept next to the first. So importing a file again with `-trust` adds the checked copy and keeps the earlier one. When an import makes two edges one, that edge has the evidence of both. *Changed in v0.27.2;* before, a later copy of a record could replace an earlier one;
  - **an OpenLineage run has one record on an edge:** importing its events again replaces that record with what they say now;
  - **`from_datasets` and `to_datasets` are filled in:** when an import makes an end of an edge a version of a second dataset (a table copied into another, or a file an attestation names at that content), an OpenLineage record already on the edge that has none gets the one dataset that end was a version of **in the graph before that import**: before, it had only that name, so the run named it so. Only an empty field is filled, never one with a value; a later record of the same run keeps the datasets of both. An end that was already a version of two datasets, in a graph written before v0.27.0, gets no field: which one the run named is not recorded ([dataset versions](#dataset-versions));
  - **an uncertain edge moves** between `edges` and `left_out_edges`, with all its evidence, when the import closes or ends a cycle it lies on, or makes it sure ([uncertain edges on a cycle](#uncertain-edges-on-a-cycle)). *Since v0.27.1;* v0.20.0 to v0.27.0 dropped such an edge;
  - **edges follow a join:** when a record says that two artifacts are one, their edges are put on that one artifact, edges that become the same are merged, and an edge between the two is kept in `left_out_edges`, from the artifact to itself, with a `self_edge_kept` warning. The record that joined them may be wrong, and the edge is then a step from one thing to another. *Changed in v0.27.3;* before, that edge was dropped. Since v0.27.4 a step whose two ends one record gives the same digest, version or name (a copy, a table updated in place) is kept in the same way.
- See [identity and joins](identity.md) for every rule that decides when two records name one artifact, and how the order of import affects event targets.
- **The order of importers does not change kinds.** OpenLineage has no notion of a model, so `import openlineage` gives its datasets the kind `dataset` *by assumption*, recorded as `"kind_assumed": true`. A kind declared with `-subject-kind` or `-dependency-kind` goes before an assumed one, whichever was imported first ([kinds](#importing-in-toto--slsa-provenance)). Before this, importing OpenLineage first left a signed model as a `dataset`, and the model metrics silently counted no model ([#56](https://github.com/Vdtry-06/origin-trace/issues/56)).
- All events of one OpenLineage run must be in the same import: a run is only imported once its events include a terminal event.
- **Concurrent imports into one graph wait for each other.** `import` locks the file it writes (`-o`, else `-into`) by creating `<graph>.lock`, holding its pid, host and start time, and removes it when done, also on error and on Ctrl-C / SIGTERM. A second import into the same graph waits up to 10 seconds, then fails with exit 1 and a message naming the lock file and its holder. Reading is not locked: the graph is replaced atomically, so a reader sees the old graph or the new one. A lock left by a process that was killed (`kill -9`, power loss) stays, and the next import fails with exit 1, naming the lock file and the pid, host and start time of the process that held it: check that no `origin-trace` with that pid runs on that host, then delete the lock file. A killed import never leaves a partial graph: `graph.json` is the old graph or the complete new one (tested by killing an import just before and just after it replaces the file). It may leave its temporary file, `.graph.json.tmp-*` next to the graph, which can be deleted. The lock is reliable on a local file system; on a network file system it is only as reliable as that file system's exclusive create.

## Import reports

Each `import` takes `-report <file>`: a JSON file of what the import read, added and left out, and why. It counts:

- records read: statements, events or reports;
- OpenLineage runs: complete, failed, skipped, and static events;
- artifacts and edges before and after the import, how many were created, and how many existing edges gained evidence;
- the verification status of each imported record;
- what was skipped and every warning and error, **by reason code**;
- `graph`: the sha256 of the graph file's bytes before the import (`before`; `"none"` when the import created the graph) and after it (`after`, the file written, which is `-o` when given). A failed import has no `after`; one that could not read the graph has no `before`. With these, `audit` checks that the reports given lead to the graph it audits ([audit](audit.md#import-reports-and-the-graph)). A digest is not the graph, but it lets whoever has the report check a guess of the graph's exact bytes: keep reports with the team (the [pilot](pilot.md#import-reports-and-stats) sends only `stats.json`).

The reason codes are listed in [Issue codes](#issue-codes) below; for example `openlineage_run_failed`, `intoto_not_provenance`, `intoto_dependency_recorded_by_uri`. In [the schema](schemas/import-report-v2.json) (`origin-trace/import-report/v2`; the reports of releases before v0.24.0 are [v1](schemas/import-report-v1.json), without `graph`, and are still read), codes and verification statuses are an open list, any string of lowercase letters, digits and underscores, so that a report from a newer release, which may add codes, still validates: readers should count a code they do not know rather than refuse the report. The report holds no ID, name, URI, namespace, kind, file path or message, so it can be shared; the console output, which names what it warns about, cannot.

The report is written even when the import fails, with `"outcome": "error"` and an `error_kind`: `read`, `parse`, `trust`, `invalid_graph`, `write` or `lock`. The error message is not in it. Nothing changes in the graph then, and the exit code is the import's. `-report` may not name the graph or an input (exit 2).

`origin-trace audit -import-report <file>...` lists what the imports left out, by reason, in the report's Imports section and limitations ([audit](audit.md)). `origin-trace stats -import-report <file>...` adds reports up. A code it does not know, from a report written by a newer release, is counted under `other` (since v0.21.0; earlier releases refuse the report). A field or a schema version it does not know is refused with a message that says to upgrade origin-trace, as for a graph. `stats` copies no digest. See [running a pilot](pilot.md#import-reports-and-stats), including why counts are not anonymization.

## Importing in-toto / SLSA provenance

`import intoto` builds the graph from attestations, so you don't have to write the JSON by hand. It reads [in-toto Statements v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) whose predicate is [SLSA Provenance v1](https://slsa.dev/spec/v1.0/provenance) (`https://slsa.dev/provenance/v1`). It accepts them in these forms:

- bare Statements;
- [DSSE envelopes](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md);
- JSON Lines [bundles](https://github.com/in-toto/attestation/blob/main/spec/v1/bundle.md) (`.intoto.jsonl`).

```console
$ cd examples/slsa-build
$ origin-trace import intoto preprocess.intoto.jsonl -into graph.json -trust trust.json -subject-kind dataset
ok: 1 statements -> graph.json (3 artifacts, 2 edges)
verification: valid=1
$ origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model
ok: 1 statements -> graph.json (6 artifacts, 5 edges)
verification: valid=1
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

- **Content is matched by digest only**, never by name. `sha256` is preferred. Other secure algorithms and git object IDs are also accepted. `md5`, plain `sha1` and unknown algorithms are ignored, as the [DigestSet spec](https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md) requires. A descriptor's every accepted digest goes in `digests`, and any of them finds the artifact later.
- Content gets the ID `<alg>:<first 12 hex chars>` of its first digest in the order `sha256`, `sha512`, … (the list above). The descriptor's `name` is kept in `names` (basis `digest`); the artifact's `name` is the smallest that records gave, where a descriptor without a `name` gives its `uri` without user information. The others stay in `names`, so an event can still use them.
- **Kinds.** Artifacts get the kind `artifact` unless `-subject-kind` or `-dependency-kind` says otherwise; they apply to every statement of one import. Coverage evaluates only `model` and `dataset` artifacts, so set kinds where you know them. A bundle that mixes kinds must be split and its files imported separately. When records give one artifact several kinds, in any order:
  - a declared kind goes before a kind an import assumed (`"kind_assumed": true`: the `dataset` of every OpenLineage dataset, and of a table `import intoto` names without `-dependency-kind dataset`), and that before the default `artifact`. The import that declares a kind over an assumed one prints a warning: `artifact … : kind "dataset", assumed on import, changed to declared kind "model"`;
  - two declared kinds that differ: `model` is kept, then `dataset`, then the first in byte order, with a warning;
  - a graph written before `kind_assumed` existed does not record which kinds were assumed, so all its kinds count as declared. If a signed model kept the kind `dataset` there (the warning says so), rebuild the graph from its records.
- **A dependency with no accepted digest** is recorded by name when it has a `uri`: as the place at that uri ([dependencies without a digest](#dependencies-without-a-digest)) or as a warehouse table ([joining warehouse tables](#joining-warehouse-tables)). Its edge is `by_name`: needs review at most. Without a uri, or with `-join-by-uri=false`, it is skipped with a warning.
- **Sigstore bundles are read directly**: the file that `gh attestation download` writes (one bundle per line), or a GitHub API response with `attestations[].bundle` ([bundle spec](https://github.com/sigstore/protobuf-specs/blob/v0.5.2/protos/sigstore_bundle.proto), media types `application/vnd.dev.sigstore.bundle.v0.3+json` and `…+json;version=0.1` to `0.3`). The DSSE envelope inside is imported like any other. A bundle signed with a public key is checked against the trust root, using the bundle's key hint as the key ID. A bundle signed **keyless**, with a short-lived Fulcio certificate as GitHub artifact attestations are, is recorded as `unverified`, and the import prints a note: `origin-trace` does not verify certificates. Check it with the separate `origin-trace-keyless verify -write`, which records the result in the graph ([keyless signatures](verification.md#keyless-signatures)). Importing the bundle again keeps a `valid` it recorded. A bundle with a message signature instead of an envelope holds no attestation and is ignored.
  Only `bundle` is read from an API response. **Before keeping a GitHub API response as a file** (a fixture, an archive, a ticket), remove `bundle_url`: it is a pre-signed Azure SAS URL whose `sig=` parameter is a credential, valid until it expires. `gh attestation download` writes only the bundles and is safe to keep.
- A descriptor's normalized `uri` makes its content a version, without a label, of the place at that uri (`series`; see [places and uris](#places-and-uris)). The content itself has no `uri`.
- In a bundle, lines that are not in-toto attestations are ignored. Statements with other predicate types (SBOMs, scans, …) are skipped with a warning. A malformed attestation is an error: bad base64, wrong `_type`, or a subject without a digest.
- Merging is idempotent: importing the same files twice gives the same graph. Importing them again with `-trust` adds the checked evidence next to the earlier copy ([what an import changes](#repeating-an-import-and-import-order)); to have only the checked copy, import into a new graph, or run `impact` with `-reverify`. The merged graph is validated before it is written. `-into` is created if missing and replaced on success, unless `-o` is given.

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
| dataset `namespace` + `name` | a place (kind `dataset`, assumed: `"kind_assumed": true`): ID the normalized uri when `namespace` plus `name` is a path ([places and uris](#places-and-uris)), else `namespace/name`, kept exactly as sent except user information in the namespace (see below) and the scheme and host of a `postgres://` namespace. A `namespace/name` that differs from the ID stays a name of it |
| `version` dataset facet ([DatasetVersionDatasetFacet](https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json)) | a version of the place: ID `<place>@<datasetVersion>`, with a `series` membership (the place, the `datasetVersion`) |
| every input × output of a run | edge input → output, relation `job.namespace/job.name` |
| the run | `execution` evidence: `ref` = `runId`, `verification` = `unsigned`, and `claimed_at` = the `COMPLETE` event's `eventTime`, or for a run that did not complete, `outcome` instead |
| `originTrace_digest` dataset facet | the content with that digest (ID `<alg>:<first 12 hex>`), the same artifact as any record that gives one of its digests, e.g. an in-toto descriptor; a version of the dataset's place, labelled with its `datasetVersion` if it has one |

The import follows these rules:

- **Events are merged per run.** The [run cycle](https://openlineage.io/docs/spec/run-cycle) says events of one run are accumulative, so inputs and outputs are collected from every event with the same `runId` (`START`, `RUNNING`, `OTHER`, `COMPLETE`). Import all events of a run together: a later import of more events of a run does not join them with what an earlier import recorded for it ([#136](https://github.com/Vdtry-06/origin-trace/issues/136)). An input of one import and an output of another are not paired, and an edge an earlier import recorded with an outcome keeps it.
- **Runs that did not complete create edges too, marked.** A run with inputs and outputs that did not reach `COMPLETE` read its inputs and may have written part of its outputs. Its edges are recorded, the execution evidence gets an `outcome`, and the import warns (`openlineage_run_not_complete`). `impact` counts such an edge needs review at most ([propagation](propagation.md#runs-that-did-not-complete)). *Changed in v0.20.0;* before, these runs were skipped. The outcomes:
  - `failed` and `aborted`: the run ended in `FAIL` or `ABORT`;
  - `no_end`: no terminal event; import all events of a run together;
  - `conflicting_end`: conflicting terminal events;
  - `streaming`: a `STREAMING` / `SERVICE` job, whose terminal events the spec says are not reliable.

  Such a run without an input or an output is still skipped, with its own code (`openlineage_run_failed`, `openlineage_run_no_end`, …). An edge that only such runs record and that lies on a cycle is kept apart, in `left_out_edges`, with a warning (`cycle`), so that it does not make the import fail ([uncertain edges on a cycle](#uncertain-edges-on-a-cycle)). When an earlier import saw the run complete, a later import of part of its events keeps the completed record. The `runs:` line counts runs by how they ended: `failed` ended `FAIL` or `ABORT`, `skipped` has no usable end or is a streaming job, whether or not it gave edges.
- **Static lineage is skipped:** `DatasetEvent` and `JobEvent`.
- **User information is removed from namespaces before anything is built from them.** A namespace like `s3://<token>@bucket` or `postgres://user:password@host:5432` can carry a credential in its authority. It is removed from every dataset and job namespace before IDs, relations and messages are built, so the artifact is `s3://bucket/…` and the credential never reaches `graph.json`, a warning, or an audit report. For Azure's `wasbs`, `wasb`, `abfs` and `abfss`, the user part is the container name and is kept; a password is never kept. A warning names the cleaned namespace. A namespace without user information is used byte for byte, so IDs do not change.
- **Every input × output pair becomes an edge.** This is true at the level of the run: the run read the input and wrote the output. `columnLineage` is not used to remove pairs, since it cannot show that an input did *not* contribute.
- **No standard facet carries a content digest.** origin-trace therefore reads a custom dataset facet, `originTrace_digest`, holding an in-toto DigestSet. Its schema is [`docs/facets/originTrace_digest/1-0-0.json`](facets/originTrace_digest/1-0-0.json), which is never edited after release; the unversioned [`originTrace_digest.json`](facets/originTrace_digest.json) is kept so that existing links work. `origin-trace facet digest` and the Python helper write it ([generating the facet](#generating-the-predicate-and-the-facet)):

  ```json
  "facets": { "originTrace_digest": {
    "_producer": "https://github.com/example/pipeline",
    "_schemaURL": "https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest/1-0-0.json#/$defs/OriginTraceDigestDatasetFacet",
    "sha256": "840bef31…" } }
  ```

**OpenLineage shows that a job *read* an input, not that the input *influenced* the output.** Edges from OpenLineage therefore never carry `influence` evidence. They also carry no signer: OpenLineage defines no signatures, so `require_verified` policies never count them.

### Dataset versions

`namespace/name` names a table, not a version. When a producer sends the standard version facet ([DatasetVersionDatasetFacet 1-0-1](https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json), checked at OpenLineage 1.55.0), each version becomes its own artifact:

```json
"facets": { "version": {
  "_producer": "https://github.com/example/pipeline",
  "_schemaURL": "https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json#/$defs/DatasetVersionDatasetFacet",
  "datasetVersion": "3" } }
```

- The artifact ID is `<place>@<datasetVersion>`, the place as above (`namespace/name` for a table). The artifact records a `series` membership: the place and the `datasetVersion`. The facet is read on inputs and outputs alike, and from any event of the run.
- **Versions of one table are grouped by `series`, not linked by an edge.** OpenLineage does not say whether a version was derived from the previous one (a table can be appended to, or overwritten). When a job reads `T@2` and writes `T@3`, that run is a real edge `T@2 → T@3` with its own evidence, so a table that updates itself no longer forms a cycle.
- **An event on the table name applies to every version.** `-e dataset_right_revoked:namespace/name` reaches every version of the table, and an unversioned artifact of that name if the graph has one; a usage right covers every snapshot. `-e …:namespace/name@3` reaches that version only, and a version that is not in the graph is an error (exit 1), not an empty result. A policy whose `source` is the table name applies to every version.
- A `datasetVersion` that is empty is treated as absent, with a warning. One that is missing, `null` or not a string is an error, since the spec requires a string.
- **One content can be a version of two datasets** (a table copied into another). The evidence of a run then records which of them the run named each end of its edge as: `from_datasets` and `to_datasets` ([graph format](graph-format.md#evidence)), written only for such an end, so a graph without one is as before. A run that wrote `t` with content `a`, when another run copies `a` into `u`, names one version of `u`, not two. Without the field (a graph written before v0.27.0), such an end counts as named as each of its datasets, and the warning and `coverage` mark it `dataset not recorded`: a conflict is never missed, and one of these may be none. Importing the run's events into a new graph records it.
- **A run that names two versions of one dataset** keeps both: its edges go to each version it wrote, or from each version it read, and the import warns (`openlineage_run_dataset_two_versions`), naming each version with the events that named it (type and `eventTime`), or "recorded by an earlier import". Split across imports, the result is the same as in one import when every event of the run names the same datasets, with the same facets except for one dataset, an input or an output but not both, whose version changes (each event names one), and every import that holds events of the run holds a `COMPLETE` event of it, all with one `eventTime`, and no `FAIL` or `ABORT` event. Otherwise it can differ: each import takes the outcome and `claimed_at` from its own events, and does not pair its inputs with the outputs of another import ([#136](https://github.com/Vdtry-06/origin-trace/issues/136)). A run writes one version of an output, so one of its records is wrong, or the run wrote several (it appends, say); the records do not say which. `impact` counts the run's edges at those versions needs review at most, until a record that does not contradict itself lifts the cap ([propagation](propagation.md#runs-that-name-two-versions-of-one-dataset)). `coverage` counts such runs (`runs_with_two_versions`), and the audit says so in its limitations. A version is named by its digest, its `datasetVersion` or both, read from one event: a digest in one event and a `datasetVersion` in another are two versions, since nothing says they are one content; give both facets in the same event to make them one. *Changed in v0.27.0:* before, two `datasetVersion`s were an error and nothing was written, and of two digests in one import the first was kept without a warning, while two imports kept both ([#126](https://github.com/Vdtry-06/origin-trace/issues/126)).
- **One ID, one dataset.** `(ns, name "b@c", no version)` and `(ns, name "b", version "c")` would both get `ns/b@c`: a place and a version under one ID. That is an error that prints both, in any order.
- With an `originTrace_digest` facet, the version is that content: **same content, same artifact**, whichever record came first.
  - `t@2` with the digest of `t@1` is the same artifact as `t@1`. It holds both versions in `series`, so `-e …@2` and `-e …@1` both reach it.
  - A version given two different digests, by two events or by an event and an attestation, is an error that names both, in any order: one version holds one content.
  - Versions of two tables with the same digest are one artifact, a version of both tables.
- `version` is self-reported. Only a digest binds content, so a version without a digest still appears under `artifacts_without_digest` in [coverage](coverage.md).

**Without the version facet**, every version of a rewritten table is the same artifact. Affected sets can then be larger than the truth. If the graph also holds versions of the same table, from events with the facet, the table and its versions are separate artifacts: when an event reaches one side, what derives from the other is needs review at least ([propagation](propagation.md#paths-that-reach-a-version-or-a-table)), the import warns, and `coverage` lists the table under `tables_with_and_without_version`. A run that writes a table an earlier run read can close a cycle; the import then fails, naming the runs and datasets involved and suggesting the version facet. A dataset with the digest facet but no version facet is that content, a version without a label of its place: runs that write different content there give different versions, and an event on the place reaches each of them as needs review.

### Places and uris

A dataset in a file or object store is a **place**: its location. Per the [naming conventions](https://openlineage.io/docs/spec/naming), its `namespace` plus `name` is a path: `s3://{bucket}`, `gs://{bucket}`, `hdfs://{host}:{port}`, `wasbs://{container}@{account}…`, `file://{host}`, and `file` with an absolute path. The place's ID is that path, normalized. An in-toto descriptor's `uri` names the same place, so the two importers agree on it, in either order:

- an OpenLineage dataset without the digest facet is the place itself (ID its uri; its `namespace/name`, when it differs, stays a name of it);
- an in-toto descriptor **with** a digest is content written there: a version, without a label, of the place. The two are never one artifact: a place holds other content over time;
- an in-toto dependency **without** a digest is the place itself, by name ([below](#dependencies-without-a-digest)).

An event on the place reaches the place and every version of it; what derives from a version is needs review at least, because the event does not say which version it concerns ([propagation](propagation.md#paths-that-reach-a-version-or-a-table)). Warehouses (`postgres://`, Snowflake, BigQuery, …) name tables, not paths; Postgres tables are places too, named as described in [Joining warehouse tables](#joining-warehouse-tables).

- **Normalization.** A uri is normalized before it is used as an ID, following [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) §6.2.2–6.2.3:
  - scheme and host in lowercase (in-toto already requires this of `ResourceURI`);
  - canonical percent-encoding, applied to the path as written: only escapes of unreserved characters (`A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_`, `~`) are decoded, other escapes get uppercase hex, and reserved characters stay as written. So `a%2fb` and `a%2Fb` are the same path, but `a%2Fb` (one key containing a `/`) is not `a/b`, and `a%281%29` is not `a(1)`. Characters not allowed in a URI (a space, non-ASCII) are percent-encoded;
  - `.` and `..` segments removed, **except** for object stores (`s3`, `gs`, `wasb`, `wasbs`, `abfs`, `abfss`), where they are ordinary characters of a key: `s3://b/a/../c` and `s3://b/c` are different objects;
  - default ports removed.

  One rule goes beyond RFC 3986: one trailing `/` is removed, because object stores and OpenLineage name `bucket/prefix` and `bucket/prefix/` alike. A path ending in `//` is kept as is (`prefix//` has an empty last segment; it is not `prefix`). A URI with a query or a fragment is not a place.

  When in doubt, two locations are kept apart: a missed join shows in `coverage`, a wrong one would not. Two rules do not follow this, and can record different objects as one artifact ([#199](https://github.com/Vdtry-06/origin-trace/issues/199)):
  - one trailing `/` is removed, as said above, though `k` and `k/` are two keys of an object store;
  - `import openlineage` puts exactly one `/` between namespace and name, and reads the name as a path that may already be percent-encoded. So for datasets without the digest facet, the names `k` and `/k` are one artifact in `s3`, `gs`, `wasbs`, `hdfs` and `file://<host>`, and there and in `file` so are `a b` and `a%20b`. Names with one more slash (`//k`, `k//`) stay apart, and so do names in `abfss` and `wasb`, which are not read as uris.

  An influence report on such an artifact counts for every object it stands for, and can clear there.

  *Changed after v0.13.0 ([#32](https://github.com/Vdtry-06/origin-trace/issues/32)).* Earlier versions decoded every escape, so `a%2Fb` joined `a/b`; removed more than one trailing `/` over repeated imports (`a//` became `a`); removed dot segments for object stores; and treated an escaped reserved character as its literal form (`%28` as `(`). Each of these now joins less, never more.
- **Credentials.** User information in a URI can be a token (`https://<token>@github.com/…`). It is kept only for Azure's `wasbs`, `wasb`, `abfs` and `abfss`, where it is the container name, and never with a password. For any other scheme, a URI with user information is not recorded, with a warning that names the location with the user information removed. When a descriptor has no `name`, its URI becomes the artifact's `name` only in that redacted form (no user information, query or fragment). The import never writes the credential to `graph.json` or prints it, and so it never reaches an audit report.
- **A name is weaker than a digest.** A record that names a place says where, not what. [Coverage](coverage.md) lists the artifacts a record names by uri alone under `artifacts_joined_by_name`, and the [audit report](audit.md) marks each one *Named by URI alone (a name, not a digest)*. Emit `originTrace_digest` to name the content instead.
- *Changed in v0.22.0 (graph format v1).* Before, an OpenLineage dataset and the in-toto content at its uri were joined into one artifact by URI (`name_joins`), so an event on the dataset made what derives from the content affected; now it makes it needs review. `-join-by-uri` no longer joins anything by uri: on `import intoto` it decides whether dependencies without a digest are recorded by name ([dependencies without a digest](#dependencies-without-a-digest)); on `import openlineage` it only turns on the warning for a dataset named like a warehouse table but not as the conventions name it.

[`examples/uri-join`](../examples/uri-join/README.md) shows the OpenLineage example and the signed SLSA build meeting at a place.

### Joining warehouse tables

A table in a warehouse has no file to hash, so a build that reads one often names it only by URI, with no digest. Before v0.14.0, `import intoto` skipped such a dependency (`no digest with an accepted algorithm`), and an event on the table never reached the model. Now, when `-join-by-uri` is on (the default), a `resolvedDependencies` entry with no digest whose `uri` names a **Postgres** table is recorded as that table, by name.

Name-based provenance can establish a dependency claim, but cannot establish content identity. The join says that the signed build names this table (and version); it does not show which rows the build read, nor that a version's content is what OpenLineage recorded under that version.

- **Which tables.** The URI must name the table exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) do (read 2026-12-03, docs version 1.55.0): namespace `postgres://{host}:{port}` plus `/` plus name `{database}.{schema}.{table}`. So:
  - the port is required and kept, even 5432: the conventions write `{port}`, and OpenLineage's integrations emit it;
  - the name has exactly three non-empty parts of letters, digits, `_`, `$` and `-`. A quoted Postgres identifier can hold a `.` or any other character; such tables are not joined, since the three parts would be ambiguous and an escaped character may be written differently on each side;
  - no user information, query or fragment;
  - only the scheme and host are lowercased, as RFC 3986 and in-toto's `ResourceURI` require. The database, schema and table keep their case: a quoted Postgres identifier is case-sensitive, and the conventions say nothing about case.

  A file or object without a digest is the place at its uri ([below](#dependencies-without-a-digest)). Any other URI without a digest is skipped, with the reason in the warning. An OpenLineage dataset whose `postgres://` namespace and name do not follow the convention gets a warning when imported, since a dependency cannot be joined to it.
- **Host case in OpenLineage namespaces.** Integrations do not spell the host alike: Airflow's provider lowercases it, while dbt-ol copies it from the profile as written. So one table can arrive as `postgres://DB.Example.com:5432` and `postgres://db.example.com:5432`. `import openlineage` lowercases the scheme and host of every `postgres://` dataset namespace before building IDs, since RFC 3986 makes both case-insensitive. The port, database, schema and table are kept as written. Each rewritten namespace gets one warning: `namespace postgres://DB.Example.com:5432 normalized to postgres://db.example.com:5432`. Without this, the two spellings were two artifacts, and an event on the table did not reach what was derived under the other spelling, with nothing in the report to say so ([#54](https://github.com/Vdtry-06/origin-trace/issues/54)).
  - `impact` and `audit` apply the same rule to an event target, with a note: `-e dataset_right_revoked:postgres://DB.Example.com:5432/shop.public.orders` is on the lowercase table. When a record gave the text as typed to something as a name, the event is on that too, and one of the two that derives from the other is listed as needs review.
  - A graph written by an earlier release may still hold the uppercase spelling. Importing into it warns (`the graph has datasets under namespace …, written by an older release`) and changes nothing in it; nothing is merged automatically. Import the OpenLineage events again into a new graph to merge them.
  - Other differences in the namespace, such as another port (`:5432` and `:5433`) or another host name for the same server, may name another server, so they are never merged. `coverage` lists Postgres tables with the same `{database}.{schema}.{table}` under more than one namespace as `datasets_same_name_different_namespace`.
- **Which version.** The table is a scope: an OpenLineage dataset with a [version facet](#dataset-versions) is the artifact `namespace/name@version`, and the table without a version is the artifact `namespace/name`.
  - A dependency with the annotation `originTrace_datasetVersion` is joined to that version:

    ```json
    {"uri": "postgres://db.example.com:5432/shop.public.orders",
     "annotations": {"originTrace_datasetVersion": "2026-11-29"}}
    ```

    `origin-trace predicate slsa -dep <table uri> -dataset-version <table uri>=<version>` writes it. This annotation is an **origin-trace convention**, not part of SLSA or in-toto. A `ResourceDescriptor`'s `annotations` may hold any field ([in-toto spec](https://github.com/in-toto/attestation/blob/main/spec/v1/resource_descriptor.md)); producer and consumer have to agree on its meaning, and this is the meaning origin-trace reads. A value that is not a non-empty string is warned about and ignored.
  - A dependency without it is joined to the table-level artifact. Which version the build read is then not known. An event on one version marks what derives from the table **needs review** (see [propagation](propagation.md#events-on-one-version-of-a-table)), and `coverage` lists the table under `name_joins_without_version`.

  Leaving the annotation out never makes a result less cautious: the fallback is the table, which every version's event reaches.
- **The record.** The dependency is the table (ID the table, kind `dataset`, the table as its `uri`) or the version (ID `table@version`, or the content's ID once a record gives that version's digest). OpenLineage names the same table and versions, so both importers give one artifact, in either order. The build's name for it is kept in `names` with basis `uri`.
  - The integrity evidence of such an edge binds only the model's digest (`to_digest`); the dependency has none. `verify` checks that the signed record names the table, and the version when there is one.
  - The edge's execution and integrity evidence is marked `by_name`, and `impact` counts such an edge as **needs review at most**, never affected and never cleared, with the version or without: the build names the table, not its content ([propagation](propagation.md#inputs-named-without-a-digest)). *Changed in v0.20.0;* before, the edge could make the model affected. A graph imported by an earlier release has no `by_name`: import the attestations again.
- **When it is skipped:** the uri does not name a table as the conventions do (the warning says why), or `-join-by-uri=false`, as before v0.14.0.
- **Other warehouses.** MySQL, Snowflake, BigQuery and Redshift have naming conventions, but no test events to check them against yet. They are not joined. Iceberg and Delta are not either.
- **Test data.** Postgres support is tested on events recorded from real Airflow and dbt runs (Airflow 3.4.0 with apache-airflow-providers-openlineage 2.21.0, dbt-core 1.12.8 with openlineage-dbt 1.55.0, Postgres 18.7), kept byte for byte: [`pkg/ingest/openlineage/testdata/real`](../pkg/ingest/openlineage/testdata/real/README.md). The [end-to-end test](../e2e/README.md) records them and runs the whole pipeline weekly. Findings from those runs:
  - Airflow's provider lowercases the host and dbt-ol keeps its case (see host case above).
  - Two ports to one server are two namespaces; `coverage` lists the table under `datasets_same_name_different_namespace`.
  - Airflow's OpenLineage provider reported **no output** for `"Sales"."Orders"` (quoted, uppercase) and `Raw.Orders_Unquoted` (unquoted, mixed case). The SQL parser finds both tables; the provider then looks them up in `information_schema` with the schema lowercased and the table name as written, finds no row, and drops the output while keeping the input. Import warns that such a run gives no edges; the lineage is missing at the source. Reported upstream as [apache/airflow#78025](https://github.com/apache/airflow/issues/78025).
  - Names with `.`, a space or non-ASCII letters are reported as written and not joined by name, with a warning saying why.

[`examples/warehouse-join`](../examples/warehouse-join/README.md) shows a signed training run on a Postgres table with two versions.

#### Dependencies without a digest

A `resolvedDependencies` entry with a file or object `uri` (`s3://`, `gs://`, `file://`, …) and no digest is the place at that uri, the same artifact as an OpenLineage dataset there, with a warning (`intoto_dependency_recorded_by_uri`). It never takes a digest: what the file held when the build read it is not known. Its edge is `by_name`, so what derives from it is needs review at most, and `coverage` lists it under `artifacts_without_digest` and `artifacts_joined_by_name`. Name such an input with its digest, for example with `origin-trace predicate slsa -dep-file`, to make it content. A uri that cannot be recorded (user information, a query), or `-join-by-uri=false`, skips the entry with a warning (`intoto_dependency_skipped`). *Changed in v0.22.0;* before, every such entry was skipped, and nothing showed that the build had that input.

#### Uncertain edges on a cycle

An edge is uncertain when every record on it names the input without a digest (`by_name`: a warehouse table, a file) or is of a run that did not complete (`outcome`). Influence evidence is not counted: a measurement does not record the step. Such an edge is not sure enough to make an import fail, and it is recorded lineage all the same.

After every import, each uncertain edge that lies on a cycle of the recorded edges (both its ends are in one strongly connected component) is written to `left_out_edges` instead of `edges`, with its evidence, and with a `cycle` warning when it was not there before. The next import puts these edges back first and splits again, so which edges are left out depends on the records, not on the order of the imports. An edge returns to `edges` when no cycle goes through it any more, or when a record makes it sure.

[`impact`](propagation.md#edges-left-out-for-a-cycle) follows the edges left out, and counts them needs review at most. A cycle whose edges are all sure is still an error, and nothing is written. An influence report can measure an edge that is left out; a report without a `relation` is refused when two edges, one of them left out, join the same ends.

An edge whose two ends are one artifact is written there too, sure or not, for as long as they are one ([identity](identity.md#a-join-can-be-wrong)): later records joined the two (*since v0.27.3*), or one record gives both the same digest, version or name (*since v0.27.4*): a file and its copy, a table that a run updates in place, a file that a build lists unchanged on both sides.

*Changed in v0.27.1.* Before, one uncertain edge of each cycle was dropped, and the graph kept no trace of it: which one could depend on the order of the imports. A graph written by v0.20.0 to v0.27.0 can lack such edges, and no command can find them in it.

#### Adding a warehouse connector

Each connector is its own function with its own test table (`pkg/lineage/warehouse.go`); there is no connector framework, and none is planned. Read [identity and joins](identity.md) first: every rule there, and the lessons from real runs, apply to a new connector. Before enabling one, check each point and write the answer in the function's comment:

- [ ] **Canonical naming rule.** Namespace and name exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) give them, read at a stated docs version. What is lowercased (scheme and host only, per RFC 3986), what keeps its case, and which parts are required (a port, a project, a region).
- [ ] **Identifier escaping.** How the warehouse quotes identifiers, and what a quoted name may contain (`.`, `/`, `"`, spaces, non-ASCII). A name whose parts would be ambiguous, or that each side may escape differently, is refused, not guessed.
- [ ] **Version semantics.** What a version of a table is in this warehouse (snapshot, load, time travel), whether its integrations send the version facet, and what `originTrace_datasetVersion` must hold to match it.
- [ ] **A fixture from real events.** Events recorded from the warehouse's OpenLineage integration, or test data from the OpenLineage repository, committed with source, commit, license and every change made; templates are labelled as templates. No connector is enabled on hand-written events alone.
- [ ] **Fuzzing, if the function normalizes anything.** At least: the canonical form is idempotent and agrees with `NormalizeURI`.
- [ ] **Identity.** The table is a place and its versions are versions of it ([identity](identity.md)): the place's ID must be the same whichever importer names it first, and a name that cannot be made canonical is skipped with a warning that says why, never guessed.

## Generating the predicate and the facet

Two commands write the records the joins above read, so that nobody has to write them by hand.

**`origin-trace predicate slsa`** writes an [SLSA Provenance v1](https://github.com/slsa-framework/slsa/blob/v1.2/docs/spec/v1.2/build-provenance.md) predicate (read 2026-12-03, v1.2): `buildDefinition` (`buildType`, `externalParameters`, `resolvedDependencies`) and `runDetails` (`builder.id`, and `metadata` when a time is given). **It is only the predicate: no subject and no signature.** Sign it with [`actions/attest`](https://github.com/actions/attest) (`predicate-type: https://slsa.dev/provenance/v1`, `predicate-path:` the file `-o` wrote; at most 16 MB) or another in-toto signer, then import the attestation. See [getting started, step 6](getting-started.md#6-github-actions-attest-what-the-build-used).

- `-build-type` and `-builder` are required, and must be URIs with a lowercase scheme and host (in-toto `TypeURI`). A URI with an empty segment, such as `https://github.com//.github/workflows/train.yml` from `${GITHUB_REPOSITORY}` left unset outside GitHub Actions, is refused (exit 1), and nothing is written.
- `-dep <uri>[=<alg>:<hex>]` adds a dependency. The text after the **last** `=` is a digest only when it starts with an accepted algorithm and `:`; otherwise the `=` is part of the URI, as in a query string. A digest is checked for hex and length; `md5`, `sha1` and `sha224` are refused. A dependency without a digest is warned about unless it is a warehouse table named as above, since `import intoto` skips it.
- `-dep-file <path>` hashes a file and adds `{"name": <path as typed>, "digest": {"sha256": …}}`. An absolute path is warned about: it is written as typed and, in a public attestation, may reveal host or user names. Use a path relative to the build directory.
- `-dataset-version <table uri>=<version>` adds `originTrace_datasetVersion` to a `-dep` table without a digest.
- `-param <name>=<value>` adds to `externalParameters`, which is always written (`{}` when empty), since SLSA requires it for Build L1.
- `-started-on` and `-finished-on` take RFC 3339 times and write them in UTC.
- Dependencies keep the order given; a URI or file given twice is an error.

**`origin-trace facet digest <file>...`** prints, for each file, the dataset facets to add to its OpenLineage dataset, as one JSON object keyed by the path as given (also for one file). `_producer` is the origin-trace repository at the release tag; for a development build, at the commit it was built from (`vcs.revision` in its build info), or the bare repository URL when the build has no VCS information. `_schemaURL` is the versioned schema. [`integrations/python/origin_trace_facet.py`](../integrations/python/origin_trace_facet.py) writes the same facet from Python, standard library only (its `_producer` is the bare repository URL, since the file cannot know its revision; pass `producer=` to name your own); a Go test checks that both use the same `_schemaURL`, and CI compares their output.

**How files are hashed** (both commands, and the Python helper):

- the file is opened once and hashed as a stream from that descriptor; the digest written is that of the bytes read, never of a second read;
- the file opened must be the one checked before opening; a path swapped in between is an error;
- symbolic links are refused, unless `-follow-symlinks`; directories are refused, with a suggestion to pack them first (for example with tar); devices, FIFOs and sockets are refused before they are opened;
- the size and modification time of the open file are compared before and after hashing, and must equal the bytes read; otherwise the error is `file changed while hashing`. **This is best effort**: a change that keeps the size and falls within the file system's mtime resolution is not detected. Hash files that nothing writes any more.

## Importing influence measurements

`import influence` adds measured influence, e.g. from retraining without a dataset (ablation) or from training-data attribution, as `influence` evidence on edges that **already exist**. The format is the origin-trace influence report ([schema](schemas/influence-report.json)):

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
- **`from` / `to` are full digests, artifact IDs or names.** A full digest (an accepted algorithm, with all its characters) means the artifact that has it, also when another artifact has that text as its ID or a name; when no artifact has it, it can only be the ID of an artifact without digests. Any other text is an ID, else a version (`series@version`) or an ID the artifact had before; of the other names, only those of files are accepted since v0.27.3 ([influence reports](graph-format.md#influence-reports)). If such a text names two artifacts, an artifact that has it as its ID is the one that is meant; otherwise it is an error, also when one of the two has it only as a name that a record gave. A digest of another length than its algorithm's is looked up last, and is an error when an ID or a name finds another artifact, also when it is that artifact's ID. `verify` looks artifacts up the same way. *Changed in v0.27.2;* before, a full digest that was also another artifact's ID or name was an error.
- **`score` must be in [0,1].** Its **meaning depends on `method`**: 0.2 by ablation and 0.2 by an attribution method are not the same quantity. Set `influence_methods` on influence-trigger policies, so a threshold only compares scores from the methods it was chosen for.
- **`stderr` is optional** (in [0,1]): the standard error of the score, if the method reports one. Together with the policy's `clear_margin`, it decides when a low score is far enough below the threshold to clear an edge (see [How propagation works](propagation.md#how-propagation-works)).
- **Every measurement is kept, and none replaces another.** Importing the same report again the same way changes nothing. A result with the same `method` and `ref` (default: the report file) as one in the graph and another value is added next to it, with the warning `influence_duplicate_measurement`. `impact` uses the highest score it counts, so one measurement above the threshold is enough to propagate, and an edge clears only when all its measurements agree ([when a measurement clears an edge](propagation.md#when-a-measurement-clears-an-edge)). A report whose signature is invalid gets an `INVALID SIGNATURE` warning, and keeps the edge from clearing.
- **To correct a measurement, build a new graph** from the reports that hold. A later report never lowers an earlier one, whatever its `measured_at` or signature. *Changed in v0.27.2;* before, a report with the same `method` and `ref` replaced the earlier result.
- **For a graph that does not depend on import order** ([#162](https://github.com/Vdtry-06/origin-trace/issues/162)), name both ends by full digest (an ID can change when a later import adds a digest; most names that a record gave are refused), and set `relation` when more than one edge can join the pair (without it, a result goes on the only edge there is at that time).
- **Signing.** A report can be signed as the predicate of an in-toto Statement v1 with `predicateType` `https://github.com/Vdtry-06/origin-trace/influence-report/v0`, in a DSSE envelope, so standard in-toto tools can sign it. With `-trust` it is verified as described in [Verifying signatures](verification.md#verifying-signatures). A bare report is `unsigned`.
- **Warnings on signed reports.** A signed report that names an artifact by ID gets a warning, because the signature then binds a name, not content. So does a `to` digest that is not in the Statement's subject.

`measured_at` becomes `claimed_at`: self-reported, not verified. The [example](../examples/influence) shows a policy decision changing from `needs_review` to `affected` and to `cleared` after an import. Its numbers come from a toy scikit-learn ablation and are an illustration only.

## Issue codes

An [import report](#import-reports) counts every warning and error of an import by one of these codes. The console prints a message instead, which names what it is about; a code holds no data from the input. Left out: the record, or the part of it, is not imported. An error means that nothing is written. Messages may change, and codes may be added.

<!-- issue-codes:begin (generated by pkg/lineage TestIssueCodeTable; edit issueCodeDocs, then run it with -update) -->
| Code | Import | Left out | Meaning |
|---|---|---|---|
| `openlineage_unknown_spec_version` | openlineage | no | An event's `schemaURL` names an OpenLineage spec major version other than 1 or 2. The event is read anyway. |
| `openlineage_dataset_event` | openlineage | yes | A DatasetEvent: static lineage, no run. |
| `openlineage_job_event` | openlineage | yes | A JobEvent: static lineage, no run. |
| `openlineage_run_names_two_jobs` | openlineage | no | The events of one run name different jobs. The first one is used. |
| `openlineage_run_streaming` | openlineage | yes | A run of a STREAMING or SERVICE job, left out because it has no inputs, no outputs, or a dataset in two versions. Otherwise its edges are recorded (`openlineage_run_not_complete`). |
| `openlineage_run_conflicting_terminal_events` | openlineage | yes | A run with more than one of COMPLETE, FAIL and ABORT, left out as `openlineage_run_streaming` is. |
| `openlineage_run_without_terminal_event` | openlineage | yes | A run with no COMPLETE, FAIL or ABORT event in this import, left out as `openlineage_run_streaming` is. Import all events of a run together. |
| `openlineage_run_failed` | openlineage | yes | A run that ended FAIL, left out as `openlineage_run_streaming` is. |
| `openlineage_run_aborted` | openlineage | yes | A run that ended ABORT, left out as `openlineage_run_streaming` is. |
| `openlineage_run_not_complete` | openlineage | no | A run that did not complete (the five codes above) whose edges are recorded with an `outcome`. `impact` counts them `needs_review` at most. |
| `openlineage_run_dataset_two_versions` | openlineage | no | A run names two or more versions of one dataset as output, or as input, in one import or with an earlier one. Each version keeps its edges, which `impact` counts `needs_review` at most; `coverage` counts the run (`runs_with_two_versions`). |
| `openlineage_run_without_inputs_or_outputs` | openlineage | yes | A completed run without inputs or without outputs. No edges. |
| `openlineage_empty_dataset_version` | openlineage | no | A version facet with an empty `datasetVersion`. The dataset is treated as having no version. |
| `openlineage_older_namespace_form` | openlineage | no | The graph has datasets under a namespace form written by an older release, so one table may be two artifacts. Import the events again into a new graph to merge them. |
| `openlineage_not_a_table_name` | openlineage | no | A dataset in a warehouse namespace that is not a table named as OpenLineage names it, for example with a host that is not lowercase. An in-toto dependency without a digest is not joined to it. |
| `intoto_not_provenance` | intoto | yes | A statement that is not SLSA Provenance v1. |
| `intoto_provenance_invalid` | intoto | yes | Error: a provenance predicate that cannot be read. |
| `intoto_no_resolved_dependencies` | intoto | no | Provenance without `resolvedDependencies`. No edges. |
| `intoto_dependency_skipped` | intoto | yes | A `resolvedDependencies` entry left out: one without a digest in an accepted algorithm whose uri cannot be recorded, or any without a digest under `-join-by-uri=false`. |
| `intoto_dependency_is_subject` | intoto | no | A `resolvedDependencies` entry that is also a subject: a copy, or a file the build kept as it was. The step is recorded (`self_edge_kept`). |
| `intoto_dataset_version_annotation_invalid` | intoto | no | An `originTrace_datasetVersion` annotation that is not a non-empty string. The table is treated as having no version. |
| `intoto_assumed_kind_changed` | intoto | no | An artifact's kind, assumed by an earlier import, is replaced by the kind declared with `-subject-kind` or `-dependency-kind`. |
| `intoto_declared_kind_kept` | intoto | no | An artifact already has another declared kind. It is kept. |
| `intoto_dependency_recorded_as_table` | intoto | no | A dependency without a digest that names a warehouse table is recorded as that table, by name only. What derives from it is `needs_review` at most. |
| `intoto_dependency_recorded_by_uri` | intoto | no | A dependency without a digest that names a file or object is recorded as the place at its uri, by uri only: what it held is not known. What derives from it is `needs_review` at most. |
| `influence_invalid_signature` | influence | no | A signed report whose signature does not verify. Its scores are recorded as `invalid_signature` and never counted. |
| `signer_out_of_scope` | intoto, influence | no | A record signed by a trusted key or identity whose `scope` in the trust root does not cover it. Its evidence is recorded as `out_of_scope` and counted as unverified. The message names the signer and the scope. |
| `influence_signed_report_names_artifact_by_id` | influence | no | A signed report names an artifact by ID. The signature binds that name, not the artifact's content. |
| `influence_not_in_statement_subject` | influence | no | A measurement's `to` digest is not in the signed statement's subject. |
| `influence_duplicate_measurement` | influence | no | The same measurement (edge, method and `ref`) is given twice in one import, or with another value than the graph has. Both are kept. An error before v0.27.2. |
| `influence_parse_warning` | influence | no | A value in a report file that is not a report, for example a DSSE payload of another predicate type. |
| `existing_graph_invalid` | all | no | Error: the graph to merge into is not valid. |
| `invalid_artifact` | all | yes | Error: a subject, dataset or measured artifact that cannot be recorded, for example with an invalid digest. |
| `invalid_edge` | influence | yes | Error: a measurement names no edge, or several, in the graph. Influence is evidence for an existing derivation and never creates one. |
| `self_edge_ignored` | openlineage | no | A dataset that is both an input and an output of one run: two datasets with one content, or one that the run updated in place. Since v0.27.4 the step is not ignored but recorded (`self_edge_kept`). |
| `self_edge_kept` | both | no | Records give the two ends of an edge one digest, version or name, so they are one artifact. The edge is kept in `left_out_edges`, and `impact` counts it `needs_review` at most. |
| `claimed_at_not_rfc3339` | intoto, openlineage | no | `finishedOn` or the COMPLETE `eventTime` is not RFC 3339. `claimed_at` is not recorded. |
| `uri_credentials_removed` | openlineage | no | A namespace with user information (possibly a credential). It is removed before IDs are built. |
| `uri_with_credentials_not_recorded` | openlineage | no | A dataset location with user information (possibly a credential). No `uri` is recorded and the dataset is not joined by URI. |
| `uri_normalized` | openlineage | no | A namespace was normalized (RFC 3986: scheme and host are case-insensitive). |
| `uri_not_recorded` | intoto | no | A `uri` that cannot be normalized. It is not recorded. |
| `uri_matches_several_artifacts` | intoto, openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: a `uri` that matched several artifacts, so nothing was joined by it. A uri now names one place. |
| `joined_by_uri` | intoto, openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: joined to an artifact by normalized URI only. A uri now names a place, and content written there is a version of it. |
| `joined_by_table_name` | intoto, openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: joined to a warehouse table by its name only. The table is now recorded by name (`intoto_dependency_recorded_as_table`). |
| `digest_without_accepted_algorithm` | openlineage | no | An `originTrace_digest` facet without an accepted algorithm. The dataset is matched by name. |
| `digest_not_recorded` | openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: a digest facet on a dataset whose artifact had no digest. The dataset is now that content, a version of its place. |
| `digest_matches_another_version` | openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: a dataset version whose digest matched a version of another dataset. That content is now a version of both. |
| `version_in_two_artifacts` | openlineage | no | Not emitted since v0.22.0 (graph format v1), kept for reports of earlier releases: one version of a dataset in two artifacts. A version is now one artifact; two contents for one version are an error. |
| `valid_evidence_kept` | intoto, influence | no | Not emitted since v0.27.2, kept for reports of earlier releases: evidence that verified was kept, and the same record, imported again, did not verify. Both are now kept. |
| `cycle` | intoto, openlineage | no | Warning: an edge that only records naming an input without a digest, or only runs that did not complete, lies on a cycle; it is kept in `left_out_edges`, not in `edges`, and impact counts it needs review at most. Error: a cycle of other edges. |
| `table_with_and_without_version` | intoto, openlineage | no | After the import, a table is in the graph both without a version and with versions. |
| `digest_algorithm_unmatched` | intoto, openlineage | no | After the import, an artifact is known by a digest in another algorithm than the graph's main one, or a digest facet has only another algorithm. Such digests are not compared. |
| `graph_validation` | all | no | Found when the merged graph is validated before it is written; an error is fatal. Also counts, in an import report, an issue without a known code. |
<!-- issue-codes:end -->
