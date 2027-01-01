# Identity and joins

origin-trace builds one graph from records that name things in different ways: an attestation names files by digest, an OpenLineage event names datasets by `namespace/name`, a signed build may name a warehouse table by URI. This page gathers the rules that decide when two records name the same artifact, what is normalized and what is kept as written, what is never merged, and what the real tools taught. The details live in [importing](importing.md); this page links to them.

The rules follow one principle: **when in doubt, keep two things apart.** A join that was missed shows in [`coverage`](coverage.md) and in the [audit report](audit.md). A wrong join would not: it would silently send an event to the wrong place, or hide one.

## Content, places and versions

Since graph format v1, a record's name for something says what kind of thing it is ([graph format](graph-format.md#artifact)):

| Thing | Named by | ID | Joins |
|---|---|---|---|
| **Content** | a digest (an in-toto descriptor, an OpenLineage `originTrace_digest` facet) | `<alg>:<first 12 hex>` | every record that gives one of its digests, whatever it calls it |
| **A place** | a location or a table without a digest (an OpenLineage dataset without the facet, a build's input named by `uri` only) | its normalized uri, its table, else OpenLineage `<namespace>/<name>` | every record that names the same place |
| **A version** | a place and a version (the OpenLineage version facet, `originTrace_datasetVersion`) | the content's, once a record gives its digest; until then `<place>@<version>` | every record that names that version, or its content |

Content written at a place is a version of it: in-toto content with a `uri` is a version, without a label, of the place at that uri; an OpenLineage dataset with the digest facet is a version of its place, labelled with its `datasetVersion` if it has one. A place never takes a digest, because it holds other content over time; and content never takes a place's name as its ID.

So records are joined by three keys, and by nothing else: a digest, a version, a place. A join by name (a place or a version named without a digest) says that two records name one location or table. It does not show that they describe the same content. `coverage` lists the artifacts that a record names by uri alone under `artifacts_joined_by_name`, and the audit marks each one. Emit a digest to join by content instead: `-dep-file` in the predicate, the `originTrace_digest` facet in OpenLineage ([generating them](importing.md#generating-the-predicate-and-the-facet)).

### By digest

- **Algorithms.** `sha256` is preferred. Other secure algorithms and git object IDs are accepted. `md5`, plain `sha1` and unknown algorithms are ignored, as the in-toto DigestSet spec requires ([details](importing.md#importing-in-toto--slsa-provenance)).
- **OpenLineage has no standard digest facet.** origin-trace reads its own, `originTrace_digest` ([schema](facets/originTrace_digest/1-0-0.json)).
- **Every digest is kept.** A record may give several digests of one content (`sha256` and `sha512`). The artifact keeps all of them, and a later record that names it by any one of them, `sha512` alone for example, is the same artifact. Two records that share no digest are two artifacts; `coverage` reports content known only in another algorithm than the rest (`digest_algorithm_unmatched`).
- **Same content, same artifact.** When two versions of one table have the same digest, they are one artifact, and both versions stay addressable (`series`). When versions of two tables have the same digest, the artifact is a version of both.
- **One version, one content.** A version (`place@version`) that two records give different digests is an error, whichever is imported first; nothing is written. The error suggests checking the version facet.

### Places and uris

Only datasets in file and object stores have a uri: S3, GCS, HDFS, Azure Blob, files. A uri is normalized per RFC 3986 before it is used as an ID ([places and uris](importing.md#places-and-uris)):

- **Normalized:**
  - scheme and host are lowercased;
  - percent-encoding is made canonical on the path as written;
  - dot segments are removed, except in object-store keys;
  - default ports are removed;
  - one trailing `/` is removed.
- **One place, every importer.** An OpenLineage dataset whose `namespace` plus `name` is a path (`s3://bucket` + `key`, `file` + `/path`) is the place at its normalized uri, the same artifact as the place an attestation names at that uri. Its `namespace/name`, when it differs (`file//work/a.csv` for `file:///work/a.csv`), stays a name of it: an event may use either.
- **Credentials.** User information is removed before anything is built, so a credential never reaches `graph.json`. The exception is Azure's container names (`wasbs`, `wasb`, `abfs`, `abfss`).

### By table name

Only Postgres, and only for names exactly as the OpenLineage [naming conventions](https://openlineage.io/docs/spec/naming) give them (read at docs version 1.55.0): namespace `postgres://{host}:{port}`, name `{database}.{schema}.{table}` ([joining warehouse tables](importing.md#joining-warehouse-tables)).

| Part | Rule |
|---|---|
| scheme, host | lowercased (RFC 3986), on both sides, and in `-e` targets |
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

## A join can be wrong

Records are joined by what they say, and any record can say that two digests, or a version and a digest, are one content: one that is not signed, one whose signature fails, or one that is signed and mistaken. Import does not decide which record to believe, so the join is made in every case, whatever the order of import. `impact` then relies on a join only to be more careful, never less. An artifact's *keys* are its digests (one per algorithm), its labelled versions, and the IDs it had before a join (`names` with source `id`). With more than one key:

- **no edge into or out of it clears.** A measurement does not say which of the keys it was of ([propagation](propagation.md#artifacts-with-several-keys));
- **a step between its parts stays.** An edge whose two ends are one artifact is kept in `left_out_edges`, whether one record or several made them one. Two things can have one content, such as a file and its copy;
- **as a source of an event, it is also a finding,** `needs_review`, when a recorded step would reach it. The same holds for an artifact that the event's target names only by a name, a uri, or a dataset it is no labelled version of: any record can give an artifact such a name;
- **a policy that is on another of its keys** than the one the event names clears nothing. Nor does a policy that is on a name, a uri or a dataset that says no version of the artifact, unless the event names the same.

With one key only, an artifact that has a digest and a recorded step to itself is a finding too when the event is on it: the step can lead to a copy, which may need the same action. Without a digest, the two ends of such a step are one by name or version. Most often that is a table updated in place, and the step adds no finding on the artifact when the event names it by its key. It can also be two objects whose names import writes as one ([limits](limits.md)). *Since v0.27.4* this holds also when one record gives both ends.

A wrong record can still lower `affected` to `needs_review`, add findings, or make an import fail. *Changed in v0.27.3.*

## What is never merged

- **Two namespaces that may name one server.** Another port (`:5432` and `:5433`), another host name for the same server, an IP address and a name: origin-trace cannot know that they reach one database. `coverage` lists Postgres tables that have the same `{database}.{schema}.{table}` under more than one namespace as `datasets_same_name_different_namespace`, and the audit includes it among the gaps on the event's paths.
- **Names whose parts would be ambiguous.** For example, a quoted identifier with `.` (`"orders.v2"` makes four parts), a space, or non-ASCII letters. Each side may escape them differently. Import warns which rule the name breaks.
- **Another scheme.** `postgresql://` is not the scheme OpenLineage uses for Postgres, so it is not a warehouse origin-trace knows, and nothing joins it by table name. It gets no warning yet ([#58](https://github.com/Vdtry-06/origin-trace/issues/58)).
- **Content and a place.** A place never becomes content: a record that names a location or table without a digest is that place, never the content another record wrote there. The content is a version of the place, so an event on the place still reaches it, as **needs review** when the event does not say which version ([propagation](propagation.md#paths-that-reach-a-version-or-a-table)).
- **Digests in two algorithms.** Two records that share no digest: reported (`digest_algorithm_unmatched`), never joined.

## Kinds

What an artifact *is* (`model`, `dataset`, …) is separate from which artifact it is. OpenLineage has no notion of a model, so `import openlineage` gives its datasets the kind `dataset` *by assumption* (`"kind_assumed": true`). When records give one artifact several kinds:

- a declared kind (`-subject-kind`, `-dependency-kind`) goes before an assumed one, and an assumed one before the default `artifact`; the import that declares a kind over an assumed one warns;
- two declared kinds that differ: `model`, then `dataset`, then byte order, with a warning (`intoto_declared_kind_kept`).

The rule does not look at which record came first ([kinds](importing.md#importing-in-toto--slsa-provenance)).

## Import order

**The graph does not depend on the order of the imports**, nor on the order of files within one import: the same records give the same `graph.json`, byte for byte. IDs come from a digest, a version or a place, never from whichever record came first; a name, a uri or a kind that records disagree on is picked by a rule (the smallest name, the kind order above). Two randomized tests check this on every change: one imports generated sequences of builds and runs in every order and compares the bytes, the other imports into graphs that format v0's importers made.

An event target may be an artifact's ID, a digest, a place (with its versions), `place@version`, or a name a record knows it by, such as an OpenLineage `namespace/name`. The event applies to every artifact the target names in any of these ways, not only the first match: for example, a graph from format v0 can hold one version in two artifacts, and the event on that version reaches what derives from both. A Postgres target typed with an uppercase scheme or host means the lowercase table, and also what a record gave the text as typed as a name.

*Changed in v0.22.0 (graph format v1).* Before, a joined artifact kept the ID it had first (an OpenLineage `namespace/name` or `sha256:…`), and an artifact kept the name, uri and declared kind of the first record that gave one. A graph written by an earlier release is read as it is and keeps the IDs and joins it has ([format v0](graph-format.md#format-v0)).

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
  - Lesson: a default an importer assumes must be recorded as such, so that a declared fact goes before it in either order. Format v1 extends this to IDs, names and uris.

These were observed with Airflow 3.4.0 and apache-airflow-providers-openlineage 2.21.0, dbt-core 1.12.8 with openlineage-dbt 1.55.0, and Postgres 18.7. Other versions may differ. The events are kept as fixtures in [`pkg/ingest/openlineage/testdata/real`](../pkg/ingest/openlineage/testdata/real/README.md).
