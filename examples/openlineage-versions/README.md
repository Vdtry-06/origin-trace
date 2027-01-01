# Example: dataset versions from OpenLineage

An Iceberg table, `iceberg://lake.example.com/sales.orders`, is updated every night by a job that reads yesterday's snapshot and today's raw export and writes a new snapshot. Its OpenLineage events carry the standard version facet ([DatasetVersionDatasetFacet 1-0-1](https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json)), so each snapshot is its own artifact:

```
s3://raw-orders/…/28 ─▶ sales.orders@101 ─▶ sales.orders@102 ─▶ sales.orders@103
                         s3://raw-orders/…/29 ┘    │   s3://raw-orders/…/30 ┘
                                                   └─▶ s3://models/churn/v7          (ml.train_churn)
sales.orders (no version facet) ─▶ s3://reports/weekly/2026-w48.parquet              (bi.weekly_report)
```

`events.jsonl` holds six events from five runs:

- Three nightly runs of `orders.daily_merge`. Snapshot 101 is read by the run that writes 102, and so on, so the table updates itself **without a cycle**: without versions, the table would be one artifact that is both input and output, and import would keep its updates apart, in `left_out_edges`, as one step from the table to itself.
- On day 2, `START` lists the table without the facet and `COMPLETE` carries it; events of one run are merged, so the input is snapshot 101.
- `ml.train_churn` trains a model on snapshot 102.
- An older job, `bi.weekly_report`, sends no version facet. Its input is the unversioned artifact `sales.orders`.

The versions are grouped by their `series` (`iceberg://lake.example.com/sales.orders`); no edge links one version to the next unless a run does.

## Rebuild `graph.json`

From this directory:

```sh
rm graph.json
origin-trace import openlineage events.jsonl -into graph.json
```

CI runs this command and fails if the result differs from the committed `graph.json`.

## Events on the table, and on one version

```console
$ origin-trace impact -g graph.json -e "dataset_right_revoked:iceberg://lake.example.com/sales.orders"
note:  iceberg://lake.example.com/sales.orders names a dataset; the event applies to its 4 artifacts: …sales.orders, …@101, …@102, …@103
policy builtin:default-use (trigger=use)  affected=2 needs_review=0 cleared=0
  AFFECTED  s3://models/churn/v7                  …
  AFFECTED  s3://reports/weekly/2026-w48.parquet  …

$ origin-trace impact -g graph.json -e "dataset_right_revoked:iceberg://lake.example.com/sales.orders@103"
note:  iceberg://lake.example.com/sales.orders is in the graph without a version; what was derived from it is marked needs_review at least, since which version it used is not known
policy builtin:default-use (trigger=use)  affected=0 needs_review=1 cleared=0      # exit 3
  NEEDS_REVIEW  s3://reports/weekly/2026-w48.parquet  iceberg://lake.example.com/sales.orders has no version: which version was used is not known (the event is on …@103)

$ origin-trace impact -g graph.json -e "dataset_right_revoked:iceberg://lake.example.com/sales.orders@999"
error: dataset "iceberg://lake.example.com/sales.orders" has no version "999" in the graph; its versions: …@101, …@102, …@103
                                                                                    # exit 1, not an empty result
```

A right withdrawn on the **table** applies to every snapshot, and to the unversioned artifact that the old reporting job read. An event on **one snapshot** applies to that snapshot and what was derived from it. Revoking `@101`, for example, reaches 102, 103 and the churn model through the nightly runs.

The weekly report is different: its job did not say which version it read, so it may have read any snapshot, the revoked one included. An event on any snapshot marks it **needs review**, never affected and never cleared. Nothing read snapshot 103, yet the event on `@103` exits 3 because of the report.

*Changed in v0.14.0.* Before, an event on one snapshot did not reach the weekly report at all, and the event on `@103` exited 0. See [Joining warehouse tables](../../docs/importing.md#joining-warehouse-tables).

## Audit report

[`audit.md`](audit.md) and [`audit.html`](audit.html) are the audit report for the table:

```sh
SOURCE_DATE_EPOCH=1796083200 origin-trace audit -g graph.json \
  -e "dataset_right_revoked:iceberg://lake.example.com/sales.orders" -format md -o audit.md      # exit 3
```

Its **Applies to** row lists the four artifacts the event covers. The findings table has a **Version** column. Coverage shows what the events do not establish: no edge is signed (OpenLineage has no signatures), no artifact has a digest, and the unversioned `sales.orders` and the raw exports have no version either. There is no trust root, so the report says that signatures were not re-checked.
