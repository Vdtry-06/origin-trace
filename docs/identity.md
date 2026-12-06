# Identity and joins

origin-trace builds one graph from records that name things in different ways: an attestation names files by digest, an OpenLineage event names datasets by `namespace/name`, a signed build may name a warehouse table by URI. This page gathers the rules that decide when two records name the same artifact, what is normalized and what is kept as written, what is never merged, and what the real tools taught. The details live in [importing](importing.md); this page links to them.

The rules follow one principle: **when in doubt, keep two things apart.** A join that was missed shows in [`coverage`](coverage.md) and in the [audit report](audit.md). A wrong join would not: it would silently send an event to the wrong place, or hide one.

## Three ways to be the same artifact

| Join | Strength | Rule | Recorded as |
|---|---|---|---|
| **By digest** | content | Two records with the same accepted digest are one artifact, whatever they are called. | one artifact with `digest` |
| **By URI** | name | A file or object-store location both records name, after normalization; only when neither side has a digest that differs. | `name_joins` on the artifact |
| **By table name** | name | A Postgres table a signed build names without a digest, joined to the OpenLineage dataset of that table (and version). | `name_joins` on the artifact |

Anything else is not joined. A join by name says that two records name one location or table. It does not show that they describe the same content. `coverage` lists such artifacts under `artifacts_joined_by_name`, and the audit marks each one. Emit a digest to join by content instead: `-dep-file` in the predicate, the `originTrace_digest` facet in OpenLineage ([generating them](importing.md#generating-the-predicate-and-the-facet)).

### By digest

- **Algorithms.** `sha256` is preferred. Other secure algorithms and git object IDs are accepted. `md5`, plain `sha1` and unknown algorithms are ignored, as the in-toto DigestSet spec requires ([details](importing.md#importing-in-toto--slsa-provenance)).
- **OpenLineage has no standard digest facet.** origin-trace reads its own, `originTrace_digest` ([schema](facets/originTrace_digest/1-0-0.json)).
- **Same content, same artifact.** When two versions of one table have the same digest, the later version becomes an **alias** of the first, so it stays addressable. When a version of another table has the same digest, the existing artifact is kept, with a warning ([dataset versions](importing.md#dataset-versions)).
- **One digest per artifact.** A record may give several digests of one content (`sha256` and `sha512`). The artifact keeps the first accepted one, in the order `sha256`, `sha512`, … (the list under *Algorithms*), and is found later by any digest a record gives that matches it. A later record that names the same content **only** by another algorithm (`sha512` alone, when the artifact kept `sha256`) is not matched: it gets another artifact, and lineage stops between the two. The import warns (`digest_algorithm_unmatched`), `coverage` lists the artifacts known by another content algorithm than the graph's main one (git object IDs left out) under `digest_algorithm_unmatched`, and the audit states the limitation. Nothing is joined: two digests in two algorithms cannot be compared. Use one algorithm in every record, `sha256` if you can.
- **One ID never names two contents.** An artifact already in the graph under a name, with another digest, is an error. The error suggests the version facet.

### By URI

Only datasets in file and object stores have a URI: S3, GCS, HDFS, Azure Blob, files. Both sides are normalized per RFC 3986 before they are compared ([joining by URI](importing.md#joining-by-uri)):

- **Normalized:**
  - scheme and host are lowercased;
  - percent-encoding is made canonical on the path as written;
  - dot segments are removed, except in object-store keys;
  - default ports are removed;
  - one trailing `/` is removed.
- **Never joined:** a URI with a query or a fragment, a versioned dataset, a dataset whose digest facet matched nothing, a URI that matches several artifacts.
- **Credentials.** User information is removed before anything is built, so a credential never reaches `graph.json`. The exception is Azure's container names (`wasbs`, `wasb`, `abfs`, `abfss`).

### By table name

Only Postgres, and only for names exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) give them (read at docs version 1.55.0): namespace `postgres://{host}:{port}`, name `{database}.{schema}.{table}` ([joining warehouse tables](importing.md#joining-warehouse-tables)).

| Part | Rule |
|---|---|
| scheme, host | lowercased (RFC 3986), on both sides, and in `-e` targets that name nothing as typed |
| port | required and kept, even 5432 |
| database, schema, table | kept as written: quoted Postgres identifiers are case-sensitive |
| name | exactly three non-empty parts of letters, digits, `_`, `$`, `-` |
| user information, query, fragment | not allowed |
| version | the `originTrace_datasetVersion` annotation picks one version. Without it the dependency joins the table itself, and an event on one version makes what derives from it `needs_review` |

Each warehouse is its own function with its own tests. The [connector checklist](importing.md#adding-a-warehouse-connector) lists what must be settled before another warehouse is joined. Every rule on this page applies to it.

## What a name cannot show

A digest binds content; a name (a table, a uri) binds a place. Two caps in `impact` follow from what each record leaves unknown, and they differ on purpose:

| Record | What is unknown | Cap | Can an influence measurement clear it? |
|---|---|---|---|
| a build names its input without a digest (`by_name` evidence) | which content the build read: the place may have held other content before or after | needs review at most | **no**: nothing says which content was measured, nor that it is the content the event concerns |
| an OpenLineage run did not complete (`outcome`) | whether the output holds none, part or all of what the run wrote | needs review at most | **yes**: the input's content is known as on any edge, and a measurement of the output still measures that input's influence on what the output holds |

So a by-name input is never `affected` and never `cleared`; an edge from a run that did not complete is never `affected`, and may be `cleared` by a measurement. Both caps read the evidence, never the edge's relation ([propagation](propagation.md#inputs-named-without-a-digest)).

Both caps apply **per edge**. An edge between the same two artifacts with another relation, for example an OpenLineage run that reads the same table and writes the same model, has its own evidence and is not capped by the by-name records of the first. OpenLineage also knows a dataset without a version by its name only, but its execution evidence is not marked `by_name`, so such an edge can be `affected`.

## What is never merged

- **Two namespaces that may name one server.** Another port (`:5432` and `:5433`), another host name for the same server, an IP address and a name: origin-trace cannot know that they reach one database. `coverage` lists Postgres tables that have the same `{database}.{schema}.{table}` under more than one namespace as `datasets_same_name_different_namespace`, and the audit includes it among the gaps on the event's paths.
- **Names whose parts would be ambiguous.** For example, a quoted identifier with `.` (`"orders.v2"` makes four parts), a space, or non-ASCII letters. Each side may escape them differently. Import warns which rule the name breaks.
- **Another scheme.** `postgresql://` is not the scheme OpenLineage uses for Postgres, so it is not a warehouse origin-trace knows, and nothing joins it by table name. It gets no warning yet ([#58](https://github.com/Vdtry-06/origin-trace/issues/58)).
- **Several candidates.** When one URI or table matches more than one artifact, nothing is joined, and the warning names every candidate. The entry is never joined to the first one.
- **Content and name.** A dependency without a digest is never joined to an artifact that has one.
- **Digests in two algorithms.** See *One digest per artifact* above: reported, never joined. An OpenLineage digest facet only in another algorithm than the digest of the artifact its ID names is not compared with it: a `digest_algorithm_unmatched` warning, not an error. The same algorithm with another value is an error: the same ID names different content.

## Kinds

What an artifact *is* (`model`, `dataset`, …) is separate from which artifact it is. OpenLineage has no notion of a model, so `import openlineage` gives its datasets the kind `dataset` *by assumption* (`"kind_assumed": true`). A kind declared with `-subject-kind` or `-dependency-kind` replaces an assumed kind, with a warning. A declared kind is never replaced by another declared kind ([kinds](importing.md#importing-in-toto--slsa-provenance), [#56](https://github.com/Vdtry-06/origin-trace/issues/56)).

## Import order

Importing the same files again changes nothing, and the order of files within one importer does not change the graph's content ([import order](importing.md#repeating-an-import-and-import-order)). Between importers:

- **Kinds, lineage, coverage and impact do not depend on the order.** The end-to-end test builds its graph in both orders and compares them.
- **IDs do.** When an OpenLineage dataset is joined to an in-toto artifact, by digest or by URI, the joined artifact keeps the ID it had first:

  | Imported first | ID of the joined artifact |
  |---|---|
  | OpenLineage | the dataset's `namespace/name` |
  | in-toto | `sha256:<first 12 hex>` |

  The two graphs describe the same lineage under different IDs.
- **This matters for event targets.** `-e` names an artifact by its ID, its series (a table across versions) or an alias. A Postgres target is also tried with its scheme and host lowercased. A joined dataset's OpenLineage name is not accepted while the ID is `sha256:…`: the command fails with `unknown artifact`, and does not miss anything silently ([#60](https://github.com/Vdtry-06/origin-trace/issues/60)).
- **Advice.** Use one order every time, for example in-toto first, as the examples do. Take event targets from the graph (`graph.json`, or `origin-trace dot`), not from the pipeline's names.

Whether IDs should stop depending on the order of import is an open question for v1.0 ([plan](PLAN.md)).

## What the real tools taught

The [end-to-end test](../e2e/README.md) runs Airflow, dbt and Postgres on GitHub Actions and checks what origin-trace makes of their own OpenLineage events. These cases came from it.

- **The host's case depends on the integration** ([#54](https://github.com/Vdtry-06/origin-trace/issues/54), fixed in v0.15.1).
  - With the host configured as `DB.E2E.Internal`, Airflow's provider wrote `postgres://db.e2e.internal:5432`, and dbt-ol wrote `postgres://DB.E2E.Internal:5432`.
  - One table became two artifacts, and the audit missed the model without saying so.
  - Lesson: normalize what the standard makes case-insensitive (scheme and host), on every side, including event targets. Keep everything else as written.
- **Another port is another namespace.**
  - Through ports 5432 and 5433, one server gave `raw.orders` twice. The chain split there, and the model was not reached.
  - origin-trace does not merge them. It reports them (`datasets_same_name_different_namespace`), and the audit explains the limitation.
  - Lesson: anything that might name another server stays apart, and coverage must say so.
- **The integration can drop a table** ([apache/airflow#78025](https://github.com/apache/airflow/issues/78025)).
  - For `"Sales"."Orders"` and `Raw.Orders_Unquoted`, Airflow's OpenLineage provider reported the input and no output, without a warning. Its `information_schema` lookup lowercases the schema but not the table name.
  - origin-trace cannot recover lineage that the event lacks. It warns that the run gives no edges.
  - Lesson: test each connector on real events. A hand-written fixture would have had the output.
- **Names are reported as written.**
  - `order-items` and `price$` join. `orders.v2`, `with space` and `Ünïcode` do not, and each gets a warning that says why.
  - Lesson: refuse ambiguous names rather than guess how the other side escaped them.
- **The order of import decided the kind** ([#56](https://github.com/Vdtry-06/origin-trace/issues/56)).
  - The train step's event named the model by digest. Imported first, it made the model a `dataset`, and the model metrics counted 0/0.
  - Lesson: a default an importer assumes must be recorded as such, so that a declared fact can replace it in either order.

These were observed with Airflow 3.4.0 and apache-airflow-providers-openlineage 2.21.0, dbt-core 1.12.8 with openlineage-dbt 1.55.0, and Postgres 18.7. Other versions may differ. The events are kept as fixtures in [`pkg/ingest/openlineage/testdata/real`](../pkg/ingest/openlineage/testdata/real/README.md).
