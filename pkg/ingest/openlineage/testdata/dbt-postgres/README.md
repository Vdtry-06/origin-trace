# OpenLineage dbt + Postgres test events

These events test the Postgres connector (warehouse joins, docs/importing.md). They are **test templates from the OpenLineage repository, not events recorded from a real run**. The OpenLineage dbt integration's own test compares its output against them.

## Source

| | |
|---|---|
| Repository | https://github.com/OpenLineage/OpenLineage |
| Path | `integration/common/tests/dbt/structured_logs/postgres/run/results/successful_run_ol_events.json` |
| Commit | `4e633c8c4c954a2122b7edc7c109f44dc90c0596` (2026-07-17, the last commit touching `integration/common/tests/dbt/structured_logs/postgres`) |
| Git blob | `413ffc0d6aea813b388e7d7ca6469f2f448d1af5`, 113,560 bytes |
| sha256 | `ce85d30625784d7913a2dd16857173c6350b596852c581c076c03c7eacbe60dc` |
| License | Apache License 2.0, the license of the OpenLineage repository and of origin-trace ([LICENSE](../../../../../LICENSE)). Copyright 2018-2024 contributors to the OpenLineage project. OpenLineage has no NOTICE file. |
| Retrieved | 2026-12-03 |

## Files

- `successful_run_ol_events.json`: the upstream file, byte for byte. `TestDBTFixtureResolved` checks its sha256.
- `resolved.json`: the same events, with the run IDs replaced. `TestDBTFixtureResolved` derives it from the upstream file and fails if it differs. To rebuild it, run `go test ./pkg/ingest/openlineage -run TestDBTFixtureResolved -update`.

## What was replaced

The template's run IDs are the json-unit matcher `{{ any(result) }}`, which matches any value. Read as is, all 72 events would form one run. So:

- each `run.runId` (72) becomes a fixed UUID-shaped string: the first 16 bytes of sha256(`job.namespace + "/" + job.name`), so the START and COMPLETE events of one job share a run;
- each `run.facets.parent.run.runId` (70; the two events of the `dbt-run-jaffle_shop` job have no parent) becomes the ID of the parent job, derived the same way.

Nothing else changes. `processing_engine.openlineageAdapterVersion` is also `{{ any(result) }}`. origin-trace does not read it, so it is kept as written. `resolved.json` is re-encoded with two-space indentation.

## What they show

The events come from a dbt project (jaffle_shop) on Postgres. Datasets are named `postgres://postgres:5432` + `postgres.public.<table>`, as the [naming conventions](https://openlineage.io/docs/spec/naming) say (`postgres://{host}:{port}`, `{database}.{schema}.{table}`). They carry no version facet.

Phase 16 replaces this fixture with events recorded from a real run (docs/PLAN.md; it was Phase 18 before the plan was reordered on 2026-12-03).
