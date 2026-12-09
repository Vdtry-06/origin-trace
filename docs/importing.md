# Importing lineage

origin-trace builds and extends a lineage graph from three kinds of record. See the [graph format](graph-format.md) for the fields they produce.

## File encoding

Every JSON or JSON Lines file origin-trace and origin-trace-keyless read must be UTF-8: graphs, trust roots, trusted roots, OpenLineage events, attestations, influence reports, import reports and the source records `verify` reads again.

- **A UTF-8 byte order mark** at the start of the file is ignored. Notepad and PowerShell's `Out-File -Encoding utf8` write one. In JSON Lines it can only be at the start of the first line. Digests are unaffected: an audit report records the sha256 of each input file as it is, mark included.
- **A UTF-16 file** is refused, with exit 1 and `<file> is UTF-16; save it as UTF-8`. Windows PowerShell 5.1 writes UTF-16 with `>`; use `| Out-File -Encoding utf8 <file>` there, or PowerShell 7. A source record that `verify` reads again is the exception: like any record it cannot read, it is reported as `record_not_found`, with the same message.

Files origin-trace writes are UTF-8 without a byte order mark.

## Repeating an import, and import order

These hold for every importer and are checked in CI (`cmd/origin-trace/determinism_test.go`):

- **Importing the same files again leaves `graph.json` unchanged, byte for byte.**
- **The order of files of one importer does not change the graph's content**: importing `a` then `b`, `b` then `a`, or both in one command gives the same artifacts, edges and evidence. `graph.json` keeps them in the order the records arrived, so the bytes can differ; compare graphs after sorting artifacts by `id` and edges by `from`, `relation`, `to`. Whether `graph.json` should be written in a canonical order is an open question for v1.0 ([plan](PLAN.md)).
- **The order of importers can change IDs when an OpenLineage dataset is joined to an in-toto artifact, by digest or by URI.** The joined artifact keeps the ID it had first: importing OpenLineage first keeps the dataset's `namespace/name`, importing in-toto first keeps `sha256:…` ([joining by digest](#importing-openlineage), [joining by URI](#joining-by-uri)). The lineage and the kinds are the same; the IDs differ. Use the same order every time, for example in-toto first, as the examples do.
- See [identity and joins](identity.md) for every rule that decides when two records name one artifact, and how the order of import affects event targets.
- **The order of importers does not change kinds.** OpenLineage has no notion of a model, so `import openlineage` gives its datasets the kind `dataset` *by assumption*, recorded as `"kind_assumed": true`. A kind declared with `-subject-kind` or `-dependency-kind` replaces an assumed one, whichever was imported first ([kinds](#importing-in-toto--slsa-provenance)). Before this, importing OpenLineage first left a signed model as a `dataset`, and the model metrics silently counted no model ([#56](https://github.com/Vdtry-06/origin-trace/issues/56)).
- All events of one OpenLineage run must be in the same import: a run is only imported once its events include a terminal event.
- **Concurrent imports into one graph wait for each other.** `import` locks the file it writes (`-o`, else `-into`) by creating `<graph>.lock`, holding its pid, host and start time, and removes it when done, also on error and on Ctrl-C / SIGTERM. A second import into the same graph waits up to 10 seconds, then fails with exit 1 and a message naming the lock file and its holder. Reading is not locked: the graph is replaced atomically, so a reader sees the old graph or the new one. A lock left by a process that was killed (`kill -9`, power loss) stays, and the next import fails with exit 1, naming the lock file and the pid, host and start time of the process that held it: check that no `origin-trace` with that pid runs on that host, then delete the lock file. A killed import never leaves a partial graph: `graph.json` is the old graph or the complete new one (tested by killing an import just before and just after it replaces the file). It may leave its temporary file, `.graph.json.tmp-*` next to the graph, which can be deleted. The lock is reliable on a local file system; on a network file system it is only as reliable as that file system's exclusive create.

## Import reports

Each `import` takes `-report <file>`: a JSON file of what the import read, added and left out, and why. It counts:

- records read: statements, events or reports;
- OpenLineage runs: complete, failed, skipped, and static events;
- artifacts and edges before and after the import, how many were created, and how many existing edges gained evidence;
- the verification status of each imported record;
- what was skipped and every warning and error, **by reason code**.

The reason codes are listed in [Issue codes](#issue-codes) below; for example `openlineage_run_failed`, `intoto_not_provenance`, `joined_by_uri`. In [the schema](schemas/import-report-v1.json), codes and verification statuses are an open list, any string of lowercase letters, digits and underscores, so that a report from a newer release, which may add codes, still validates: readers should count a code they do not know rather than refuse the report. The report holds no ID, name, URI, namespace, kind, file path or message, so it can be shared; the console output, which names what it warns about, cannot.

The report is written even when the import fails, with `"outcome": "error"` and an `error_kind`: `read`, `parse`, `trust`, `invalid_graph`, `write` or `lock`. The error message is not in it. Nothing changes in the graph then, and the exit code is the import's. `-report` may not name the graph or an input (exit 2).

`origin-trace stats -import-report <file>...` adds reports up. A code it does not know, from a report written by a newer release, is counted under `other` (since v0.21.0; earlier releases refuse the report). See [running a pilot](pilot.md#import-reports-and-stats), including why counts are not anonymization.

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

- **Matching is by digest only**, never by name. `sha256` is preferred. Other secure algorithms and git object IDs are also accepted. `md5`, plain `sha1` and unknown algorithms are ignored, as the [DigestSet spec](https://github.com/in-toto/attestation/blob/main/spec/v1/digest_set.md) requires.
- New artifacts get the ID `<alg>:<first 12 hex chars>`. The full digest goes in `digest`, and the subject's `name` (or `uri`) goes in `name`.
- **Kinds.** Artifacts get the kind `artifact` unless `-subject-kind` or `-dependency-kind` says otherwise; they apply to every statement of one import. Coverage evaluates only `model` and `dataset` artifacts, so set kinds where you know them. A bundle that mixes kinds must be split and its files imported separately. When an artifact is already in the graph:
  - a declared kind replaces the kind `artifact`, and a kind that an import assumed (`"kind_assumed": true`: the `dataset` of every OpenLineage dataset, and of a table `import intoto` creates without `-dependency-kind dataset`). Replacing an assumed kind with another prints a warning: `artifact … : kind "dataset", assumed on import, changed to declared kind "model"`;
  - a declared kind never replaces another declared kind: a warning is printed and the existing kind is kept;
  - an assumed kind never replaces a declared one, and the default `artifact` never replaces anything;
  - a graph written before `kind_assumed` existed does not record which kinds were assumed, so all its kinds count as declared. If a signed model kept the kind `dataset` there (the warning says so), rebuild the graph from its records.
- A dependency with no accepted digest is skipped with a warning, because nothing would bind it to the build.
- **Sigstore bundles are read directly**: the file that `gh attestation download` writes (one bundle per line), or a GitHub API response with `attestations[].bundle` ([bundle spec](https://github.com/sigstore/protobuf-specs/blob/v0.5.2/protos/sigstore_bundle.proto), media types `application/vnd.dev.sigstore.bundle.v0.3+json` and `…+json;version=0.1` to `0.3`). The DSSE envelope inside is imported like any other. A bundle signed with a public key is checked against the trust root, using the bundle's key hint as the key ID. A bundle signed **keyless**, with a short-lived Fulcio certificate as GitHub artifact attestations are, is recorded as `unverified`, and the import prints a note: `origin-trace` does not verify certificates. Check it with the separate `origin-trace-keyless verify -write`, which records the result in the graph ([keyless signatures](verification.md#keyless-signatures)). Importing the bundle again keeps a `valid` it recorded. A bundle with a message signature instead of an envelope holds no attestation and is ignored.
  Only `bundle` is read from an API response. **Before keeping a GitHub API response as a file** (a fixture, an archive, a ticket), remove `bundle_url`: it is a pre-signed Azure SAS URL whose `sig=` parameter is a credential, valid until it expires. `gh attestation download` writes only the bundles and is safe to keep.
- Each artifact records the normalized `uri` of its descriptor, if it has one (see [joining by URI](#joining-by-uri)).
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
| dataset `namespace` + `name` | artifact `namespace/name` (kind `dataset`, assumed: `"kind_assumed": true`), names kept exactly as sent, except user information in the namespace (see below). An artifact already in the graph keeps its kind, except `artifact`, which becomes an assumed `dataset` |
| `version` dataset facet ([DatasetVersionDatasetFacet](https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json)) | artifact `namespace/name@<datasetVersion>`, with `version` = `datasetVersion` and `series` = `namespace/name` |
| every input × output of a run | edge input → output, relation `job.namespace/job.name` |
| the run | `execution` evidence: `ref` = `runId`, `verification` = `unsigned`, and `claimed_at` = the `COMPLETE` event's `eventTime`, or for a run that did not complete, `outcome` instead |
| `originTrace_digest` dataset facet | match an artifact with the same digest, e.g. one imported from in-toto |

The import follows these rules:

- **Events are merged per run.** The [run cycle](https://openlineage.io/docs/spec/run-cycle) says events of one run are accumulative, so inputs and outputs are collected from every event with the same `runId` (`START`, `RUNNING`, `OTHER`, `COMPLETE`). Import all events of a run together.
- **Runs that did not complete create edges too, marked.** A run with inputs and outputs that did not reach `COMPLETE` read its inputs and may have written part of its outputs. Its edges are recorded, the execution evidence gets an `outcome`, and the import warns (`openlineage_run_not_complete`). `impact` counts such an edge needs review at most ([propagation](propagation.md#runs-that-did-not-complete)). *Changed in v0.20.0;* before, these runs were skipped. The outcomes:
  - `failed` and `aborted`: the run ended in `FAIL` or `ABORT`;
  - `no_end`: no terminal event; import all events of a run together;
  - `conflicting_end`: conflicting terminal events;
  - `streaming`: a `STREAMING` / `SERVICE` job, whose terminal events the spec says are not reliable.

  Such a run without an input or an output, or with a dataset in two versions, is still skipped, with its own code (`openlineage_run_failed`, `openlineage_run_no_end`, …). An edge of such a run that would close a cycle with lineage already in the graph is left out, with a warning (`cycle`), so an import that worked before still works. In the other order, when a completed run's edge closes a cycle with an edge that only runs that did not complete record (from this import or an earlier one), that edge is removed, with a `cycle` warning, and the completed run's edge is kept ([uncertain edges on a cycle](#uncertain-edges-on-a-cycle)). When an earlier import saw the run complete, a later import of part of its events keeps the completed record. The `runs:` line counts runs by how they ended: `failed` ended `FAIL` or `ABORT`, `skipped` has no usable end or is a streaming job, whether or not it gave edges.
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

- The artifact ID is `namespace/name@<datasetVersion>`. The artifact also records `version` (the `datasetVersion`) and `series` (`namespace/name`). The facet is read on inputs and outputs alike, and from any event of the run.
- **Versions of one table are grouped by `series`, not linked by an edge.** OpenLineage does not say whether a version was derived from the previous one (a table can be appended to, or overwritten). When a job reads `T@2` and writes `T@3`, that run is a real edge `T@2 → T@3` with its own evidence, so a table that updates itself no longer forms a cycle.
- **An event on the table name applies to every version.** `-e dataset_right_revoked:namespace/name` reaches every version of the table, and an unversioned artifact of that name if the graph has one; a usage right covers every snapshot. `-e …:namespace/name@3` reaches that version only, and a version that is not in the graph is an error (exit 1), not an empty result. When a version is two artifacts (warning `version_in_two_artifacts`, see [limits](limits.md)), it reaches only the one whose ID is `namespace/name@3`; name the other by its ID too, or use the table name. A policy whose `source` is the table name applies to every version.
- A `datasetVersion` that is empty is treated as absent, with a warning. One that is missing, `null` or not a string is an error, since the spec requires a string. Two different versions of one dataset within one run are an error.
- **One ID, one dataset.** `(ns, name "b@c", no version)` and `(ns, name "b", version "c")` would both get `ns/b@c`. Within one import, or against an artifact already in the graph with another `series` or `version`, that is an error that prints both.
- With an `originTrace_digest` facet that matches an artifact already in the graph (for example from in-toto), that artifact is used: **same content, same artifact**.
  - If it has no version yet, it receives `version` and `series`.
  - If it is another version of the **same table**, the new version is recorded in its `aliases`. For example, `t@2` with the digest of `t@1` adds `t@2` to `t@1`'s aliases, so `-e …@2` still works and the report notes "t@2 has the same content (digest) as t@1". A version that already exists as a separate artifact with other content is an error.
  - If it is a version of **another table**, the two are different tables with the same content: the existing artifact is kept, with a warning.
- `version` is self-reported. Only a digest binds content, so a version without a digest still appears under `artifacts_without_digest` in [coverage](coverage.md).

**Without the version facet**, every version of a rewritten table is the same artifact. Affected sets can then be larger than the truth. If the graph also holds versions of the same table, from events with the facet, the table and its versions are separate artifacts: when an event reaches one side, what derives from the other is needs review at least ([propagation](propagation.md#paths-that-reach-a-version-or-a-table)), the import warns, and `coverage` lists the table under `tables_with_and_without_version`. A run that writes a table an earlier run read can close a cycle; the import then fails, naming the runs and datasets involved and suggesting the version facet. A dataset already in the graph under its name with a different digest is also an error, for the same reason.

### Joining by URI

When no digest joins an OpenLineage dataset to an attested artifact, the two can be joined by the location they both name. This happens by default with `import openlineage` and `import intoto`; `-join-by-uri=false` turns it off.

- **Which datasets.** Only datasets in file or object stores have a URI. Per the [naming conventions](https://openlineage.io/docs/spec/naming), their `namespace` plus `name` is a path: `s3://{bucket}`, `gs://{bucket}`, `hdfs://{host}:{port}`, `wasbs://{container}@{account}…`, `file://{host}`, and `file` with an absolute path. Warehouses (`postgres://`, Snowflake, BigQuery, …) name tables, not paths, and are never joined this way; Postgres tables are joined by name as described in [Joining warehouse tables](#joining-warehouse-tables).
- **Which artifacts.** In-toto artifacts record the `uri` of their `subject` or `resolvedDependencies` descriptor.
- **Normalization.** Both sides are normalized before they are compared, following [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) §6.2.2–6.2.3:
  - scheme and host in lowercase (in-toto already requires this of `ResourceURI`);
  - canonical percent-encoding, applied to the path as written: only escapes of unreserved characters (`A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_`, `~`) are decoded, other escapes get uppercase hex, and reserved characters stay as written. So `a%2fb` and `a%2Fb` are the same path, but `a%2Fb` (one key containing a `/`) is not `a/b`, and `a%281%29` is not `a(1)`. Characters not allowed in a URI (a space, non-ASCII) are percent-encoded;
  - `.` and `..` segments removed, **except** for object stores (`s3`, `gs`, `wasb`, `wasbs`, `abfs`, `abfss`), where they are ordinary characters of a key: `s3://b/a/../c` and `s3://b/c` are different objects;
  - default ports removed.

  One rule goes beyond RFC 3986: one trailing `/` is removed, because object stores and OpenLineage name `bucket/prefix` and `bucket/prefix/` alike. A path ending in `//` is kept as is (`prefix//` has an empty last segment; it is not `prefix`). A URI with a query or a fragment is never joined.

  When in doubt, two locations are kept apart: a missed join shows in `coverage`, a wrong one would not.

  *Changed after v0.13.0 ([#32](https://github.com/Vdtry-06/origin-trace/issues/32)).* Earlier versions decoded every escape, so `a%2Fb` joined `a/b`; removed more than one trailing `/` over repeated imports (`a//` became `a`); removed dot segments for object stores; and treated an escaped reserved character as its literal form (`%28` as `(`). Each of these now joins less, never more. A graph imported by an earlier version keeps the `uri` it stored; a later import that normalizes a location differently creates a separate artifact rather than joining it. To apply the new rule to such locations, import the records again into a new graph.
- **Credentials.** User information in a URI can be a token (`https://<token>@github.com/…`). It is kept only for Azure's `wasbs`, `wasb`, `abfs` and `abfss`, where it is the container name, and never with a password. For any other scheme, a URI with user information gets no `uri` field and is not joined. The warning names the location with the user information removed. When a descriptor has no `name`, its URI becomes the artifact's `name` only in that redacted form (no user information, query or fragment). The import never writes the credential to `graph.json` or prints it, and so it never reaches an audit report.
- **The join.** The dataset and the artifact become **one artifact**, which keeps the ID it had first. The join is recorded in the artifact's `name_joins` ([graph format](graph-format.md#artifact)). Importing again finds the recorded join, so the result does not change.
- **When it does not join:**
  - the dataset is versioned (a version is not compared with a location);
  - the dataset has a digest facet that matched nothing (its content is declared to differ);
  - the URI matches several artifacts (for example one path written several times with different digests). This one prints a warning.
- **A join by name is weaker than a join by digest.** Two records naming one location do not prove they describe the same content. [Coverage](coverage.md) lists such artifacts under `artifacts_joined_by_name`, and the [audit report](audit.md) marks each one *Joined by URI (name), not digest*. Emit `originTrace_digest` to join by content instead.

[`examples/uri-join`](../examples/uri-join/README.md) joins the OpenLineage example to the signed SLSA build this way.

### Joining warehouse tables

A table in a warehouse has no file to hash, so a build that reads one often names it only by URI, with no digest. Before v0.14.0, `import intoto` skipped such a dependency (`no digest with an accepted algorithm`), and an event on the table never reached the model. Now, when `-join-by-uri` is on (the default), a `resolvedDependencies` entry with no digest whose `uri` names a **Postgres** table is joined to that table by name.

Name-based provenance can establish a dependency claim, but cannot establish content identity. The join says that the signed build names this table (and version); it does not show which rows the build read, nor that a version's content is what OpenLineage recorded under that version.

- **Which tables.** The URI must name the table exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) do (read 2026-12-03, docs version 1.55.0): namespace `postgres://{host}:{port}` plus `/` plus name `{database}.{schema}.{table}`. So:
  - the port is required and kept, even 5432: the conventions write `{port}`, and OpenLineage's integrations emit it;
  - the name has exactly three non-empty parts of letters, digits, `_`, `$` and `-`. A quoted Postgres identifier can hold a `.` or any other character; such tables are not joined, since the three parts would be ambiguous and an escaped character may be written differently on each side;
  - no user information, query or fragment;
  - only the scheme and host are lowercased, as RFC 3986 and in-toto's `ResourceURI` require. The database, schema and table keep their case: a quoted Postgres identifier is case-sensitive, and the conventions say nothing about case.

  Any other URI without a digest, a file or object for example, is skipped as before, with the reason in the warning ([below](#dependencies-without-a-digest)). An OpenLineage dataset whose `postgres://` namespace and name do not follow the convention gets a warning when imported, since a dependency cannot be joined to it.
- **Host case in OpenLineage namespaces.** Integrations do not spell the host alike: Airflow's provider lowercases it, while dbt-ol copies it from the profile as written. So one table can arrive as `postgres://DB.Example.com:5432` and `postgres://db.example.com:5432`. `import openlineage` lowercases the scheme and host of every `postgres://` dataset namespace before building IDs, since RFC 3986 makes both case-insensitive. The port, database, schema and table are kept as written. Each rewritten namespace gets one warning: `namespace postgres://DB.Example.com:5432 normalized to postgres://db.example.com:5432`. Without this, the two spellings were two artifacts, and an event on the table did not reach what was derived under the other spelling, with nothing in the report to say so ([#54](https://github.com/Vdtry-06/origin-trace/issues/54)).
  - `impact` and `audit` apply the same rule to an event target that names nothing as typed, with a note: `-e dataset_right_revoked:postgres://DB.Example.com:5432/shop.public.orders` finds the lowercase table.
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
- **The join.** If the graph already has the artifact (from OpenLineage, either order of import), the dependency becomes its edge. Otherwise the artifact is created with that ID, kind `dataset` and the table as its `uri`, and an OpenLineage import later finds it by the same ID. Either way, when an OpenLineage dataset and a dependency meet, the artifact's `name_joins` records it, as for [URI joins](#joining-by-uri). The import order gives the same artifacts and results; only their order in `graph.json` differs.
  - The integrity evidence of such an edge binds only the model's digest (`to_digest`); the dependency has none. `verify` checks that the signed record names the table, and the version when there is one.
  - The edge's execution and integrity evidence is marked `by_name`, and `impact` counts such an edge as **needs review at most**, never affected and never cleared, with the version or without: the build names the table, not its content ([propagation](propagation.md#inputs-named-without-a-digest)). *Changed in v0.20.0;* before, the edge could make the model affected. A graph imported by an earlier release has no `by_name`: import the attestations again.
- **When it does not join:**
  - the artifact with that ID has a digest, or is another kind of record: a dependency without a digest is never joined to content, and the entry is skipped;
  - the version is an alias of another version (same content);
  - several artifacts are candidates;
  - `-join-by-uri=false`: the entry is skipped, as before v0.14.0.
- **Other warehouses.** MySQL, Snowflake, BigQuery and Redshift have naming conventions, but no test events to check them against yet. They are not joined. Iceberg and Delta are not either.
- **Test data.** Postgres support is tested on events recorded from real Airflow and dbt runs (Airflow 3.4.0 with apache-airflow-providers-openlineage 2.21.0, dbt-core 1.12.8 with openlineage-dbt 1.55.0, Postgres 18.7), kept byte for byte: [`pkg/ingest/openlineage/testdata/real`](../pkg/ingest/openlineage/testdata/real/README.md). The [end-to-end test](../e2e/README.md) records them and runs the whole pipeline weekly. Findings from those runs:
  - Airflow's provider lowercases the host and dbt-ol keeps its case (see host case above).
  - Two ports to one server are two namespaces; `coverage` lists the table under `datasets_same_name_different_namespace`.
  - Airflow's OpenLineage provider reported **no output** for `"Sales"."Orders"` (quoted, uppercase) and `Raw.Orders_Unquoted` (unquoted, mixed case). The SQL parser finds both tables; the provider then looks them up in `information_schema` with the schema lowercased and the table name as written, finds no row, and drops the output while keeping the input. Import warns that such a run gives no edges; the lineage is missing at the source. Reported upstream as [apache/airflow#78025](https://github.com/apache/airflow/issues/78025).
  - Names with `.`, a space or non-ASCII letters are reported as written and not joined by name, with a warning saying why.

[`examples/warehouse-join`](../examples/warehouse-join/README.md) shows a signed training run on a Postgres table with two versions.

#### Dependencies without a digest

A `resolvedDependencies` entry with a file or object `uri` (`s3://`, `gs://`, `file://`, …) and no digest is skipped, with a warning (`intoto_dependency_skipped`): what the file held is not known, and nothing in the graph, `coverage` or the audit shows that the build had this input ([limits](limits.md)). Name such an input with its digest, for example with `origin-trace predicate slsa -dep-file`. Only a warehouse table is recorded without a digest ([joining warehouse tables](#joining-warehouse-tables)).

#### Uncertain edges on a cycle

An edge is uncertain when every record on it names the input without a digest (`by_name`, a warehouse table) or is of a run that did not complete (`outcome`). Such an edge is not sure enough to make an import fail. When, after an import of either kind, the graph has a cycle with an uncertain edge on it, the uncertain edge of that cycle with the smallest key (`from -[relation]-> to`) is removed, with a `cycle` warning, and the search goes on until no such cycle is left. The lineage that edge recorded is then missing from the graph ([limits](limits.md)). A cycle whose edges are all bound by digest, or by completed runs, is still an error, and nothing is written.

#### Adding a warehouse connector

Each connector is its own function with its own test table (`pkg/lineage/warehouse.go`); there is no connector framework, and none is planned. Read [identity and joins](identity.md) first: every rule there, and the lessons from real runs, apply to a new connector. Before enabling one, check each point and write the answer in the function's comment:

- [ ] **Canonical naming rule.** Namespace and name exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) give them, read at a stated docs version. What is lowercased (scheme and host only, per RFC 3986), what keeps its case, and which parts are required (a port, a project, a region).
- [ ] **Identifier escaping.** How the warehouse quotes identifiers, and what a quoted name may contain (`.`, `/`, `"`, spaces, non-ASCII). A name whose parts would be ambiguous, or that each side may escape differently, is refused, not guessed.
- [ ] **Version semantics.** What a version of a table is in this warehouse (snapshot, load, time travel), whether its integrations send the version facet, and what `originTrace_datasetVersion` must hold to match it.
- [ ] **A fixture from real events.** Events recorded from the warehouse's OpenLineage integration, or test data from the OpenLineage repository, committed with source, commit, license and every change made; templates are labelled as templates. No connector is enabled on hand-written events alone.
- [ ] **Fuzzing, if the function normalizes anything.** At least: the canonical form is idempotent and agrees with `NormalizeURI`.
- [ ] **Ambiguity.** What happens when several artifacts match, when a version is an alias, when an ID is taken by content: the entry is skipped with a warning that says why, never joined to the first candidate.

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
- **`from` / `to` are artifact IDs or full digests.** A value that is one artifact's ID and another artifact's digest is an error.
- **`score` must be in [0,1].** Its **meaning depends on `method`**: 0.2 by ablation and 0.2 by an attribution method are not the same quantity. Set `influence_methods` on influence-trigger policies, so a threshold only compares scores from the methods it was chosen for.
- **`stderr` is optional** (in [0,1]): the standard error of the score, if the method reports one. Together with the policy's `clear_margin`, it decides when a low score is far enough below the threshold to clear an edge (see [How propagation works](propagation.md#how-propagation-works)).
- **Several measurements on one edge are kept.** Each is identified by method and `ref` (default: the report file). Importing the same report again replaces its evidence, so the import is idempotent, except that a `valid` measurement is never replaced by one that is not `valid`. A report whose signature is invalid gets an `INVALID SIGNATURE` warning. `impact` uses the highest accepted score, so one measurement above the threshold is enough.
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
| `openlineage_run_dataset_two_versions` | openlineage | yes | Error: a dataset has two versions in one completed run. |
| `openlineage_run_without_inputs_or_outputs` | openlineage | yes | A completed run without inputs or without outputs. No edges. |
| `openlineage_empty_dataset_version` | openlineage | no | A version facet with an empty `datasetVersion`. The dataset is treated as having no version. |
| `openlineage_older_namespace_form` | openlineage | no | The graph has datasets under a namespace form written by an older release, so one table may be two artifacts. Import the events again into a new graph to merge them. |
| `openlineage_not_a_table_name` | openlineage | no | A dataset in a warehouse namespace that is not a table named as OpenLineage names it, for example with a host that is not lowercase. An in-toto dependency without a digest is not joined to it. |
| `intoto_not_provenance` | intoto | yes | A statement that is not SLSA Provenance v1. |
| `intoto_provenance_invalid` | intoto | yes | Error: a provenance predicate that cannot be read. |
| `intoto_no_resolved_dependencies` | intoto | no | Provenance without `resolvedDependencies`. No edges. |
| `intoto_dependency_skipped` | intoto | yes | A `resolvedDependencies` entry left out: one without a digest in an accepted algorithm whose uri cannot be recorded, or any without a digest under `-join-by-uri=false`. |
| `intoto_dependency_is_subject` | intoto | yes | A `resolvedDependencies` entry that is also a subject. |
| `intoto_dataset_version_annotation_invalid` | intoto | no | An `originTrace_datasetVersion` annotation that is not a non-empty string. The table is treated as having no version. |
| `intoto_assumed_kind_changed` | intoto | no | An artifact's kind, assumed by an earlier import, is replaced by the kind declared with `-subject-kind` or `-dependency-kind`. |
| `intoto_declared_kind_kept` | intoto | no | An artifact already has another declared kind. It is kept. |
| `intoto_dependency_recorded_as_table` | intoto | no | A dependency without a digest that names a warehouse table is recorded as that table, by name only. What derives from it is `needs_review` at most. |
| `intoto_dependency_recorded_by_uri` | intoto | no | A dependency without a digest that names a file or object is recorded as the place at its uri, by uri only: what it held is not known. What derives from it is `needs_review` at most. |
| `influence_invalid_signature` | influence | no | A signed report whose signature does not verify. Its scores are recorded as `invalid_signature` and never counted. |
| `influence_signed_report_names_artifact_by_id` | influence | no | A signed report names an artifact by ID. The signature binds that name, not the artifact's content. |
| `influence_not_in_statement_subject` | influence | no | A measurement's `to` digest is not in the signed statement's subject. |
| `influence_duplicate_measurement` | influence | yes | Error: the same measurement (edge, method and `ref`) is given twice. |
| `influence_parse_warning` | influence | no | A value in a report file that is not a report, for example a DSSE payload of another predicate type. |
| `existing_graph_invalid` | all | no | Error: the graph to merge into is not valid. |
| `invalid_artifact` | all | yes | Error: a subject, dataset or measured artifact that cannot be recorded, for example with an invalid digest. |
| `invalid_edge` | influence | yes | Error: a measurement names no edge, or several, in the graph. Influence is evidence for an existing derivation and never creates one. |
| `self_edge_ignored` | openlineage | yes | A dataset that is both an input and an output of one run. That edge is left out. |
| `claimed_at_not_rfc3339` | intoto, openlineage | no | `finishedOn` or the COMPLETE `eventTime` is not RFC 3339. `claimed_at` is not recorded. |
| `uri_credentials_removed` | openlineage | no | A namespace with user information (possibly a credential). It is removed before IDs are built. |
| `uri_with_credentials_not_recorded` | openlineage | no | A dataset location with user information (possibly a credential). No `uri` is recorded and the dataset is not joined by URI. |
| `uri_normalized` | openlineage | no | A namespace was normalized (RFC 3986: scheme and host are case-insensitive). |
| `uri_not_recorded` | intoto | no | A `uri` that cannot be normalized. It is not recorded. |
| `uri_matches_several_artifacts` | intoto, openlineage | no | A `uri` that matches several artifacts. Nothing is joined by it. |
| `joined_by_uri` | intoto, openlineage | no | Joined to an artifact by normalized URI only: a name, not a digest. |
| `joined_by_table_name` | intoto, openlineage | no | Joined to a warehouse table by its name only: a name, not a digest. |
| `digest_without_accepted_algorithm` | openlineage | no | An `originTrace_digest` facet without an accepted algorithm. The dataset is matched by name. |
| `digest_not_recorded` | openlineage | no | A digest facet on a dataset whose artifact has no digest. The digest is not recorded. |
| `digest_matches_another_version` | openlineage | no | A dataset version whose digest matches an artifact that is already a version of another dataset. The dataset is that artifact, which keeps its own series and version. |
| `version_in_two_artifacts` | openlineage | no | Two artifacts are the same version of one dataset, one joined by digest and one by name. Lineage through one does not reach the other. |
| `valid_evidence_kept` | intoto, influence | no | Evidence that verified is kept. The same record imported now does not verify and does not replace it. |
| `cycle` | intoto, openlineage | no | Warning: an edge that only records naming an input without a digest, or only runs that did not complete, would close a cycle; it is left out and its lineage is missing. Error: a cycle of other edges. |
| `table_with_and_without_version` | intoto, openlineage | no | After the import, a table is in the graph both without a version and with versions. |
| `digest_algorithm_unmatched` | intoto, openlineage | no | After the import, an artifact is known by a digest in another algorithm than the graph's main one, or a digest facet has only another algorithm. Such digests are not compared. |
| `graph_validation` | all | no | Found when the merged graph is validated before it is written; an error is fatal. Also counts, in an import report, an issue without a known code. |
<!-- issue-codes:end -->
