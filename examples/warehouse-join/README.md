# Example: a signed build that names a warehouse table

A nightly Airflow job loads raw exports into the Postgres table `shop.public.orders`. Its OpenLineage events carry the standard version facet, so each load is its own version of the table. A training run then builds `churn-gbm.onnx` from that table and signs SLSA provenance for it. The provenance names the table only by URI: no digest (a table has no file to hash) and no version.

```
s3://raw-orders/…/28 ─▶ shop.public.orders@2026-11-28 ┐
s3://raw-orders/…/29 ─▶ shop.public.orders@2026-11-29 ┤ (series shop.public.orders)
                        shop.public.orders  ──[in-toto, signed]──▶ churn-gbm.onnx
```

| File | What it is |
|---|---|
| `events.jsonl` | two `shop.load_orders` runs (START and COMPLETE), with the `version` facet |
| `train.intoto.jsonl` | the signed training attestation |
| `trust.json` | the public key that verifies it |
| `sign.go` | regenerates the attestation and `trust.json` (`go run examples/warehouse-join/sign.go`; a new key every run) |
| `graph.json` | the result of the two imports below |
| `audit.md`, `audit.html` | the audit report for an event on one version |

## How the two records meet

The attestation's dependency is `{"uri": "postgres://db.example.com:5432/shop.public.orders"}`. OpenLineage names the same table with namespace `postgres://db.example.com:5432` and name `shop.public.orders`. The [naming conventions](https://openlineage.io/docs/spec/naming) give `postgres://{host}:{port}` and `{database}.{schema}.{table}`, so namespace + `/` + name is exactly the URI. `import intoto` joins the dependency to the table **by name**; see [Joining warehouse tables](../../docs/importing.md#joining-warehouse-tables).

The dependency has no `originTrace_datasetVersion` annotation, so it is joined to the table itself: the artifact `postgres://db.example.com:5432/shop.public.orders`, which stands for every version. Nothing records which version the training run read.

## Rebuild `graph.json`

From this directory:

```sh
rm graph.json
origin-trace import openlineage events.jsonl -into graph.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model
# warning: train.intoto.jsonl: resolvedDependencies[0] "postgres://db.example.com:5432/shop.public.orders" has no digest;
#   recorded as table postgres://db.example.com:5432/shop.public.orders, by name only; no originTrace_datasetVersion
#   annotation, so which version of the table was used is not known
```

Importing in the other order gives the same artifacts and the same results. CI runs these commands and fails if the result differs from the committed `graph.json`.

## Events on the table, and on one version

```console
$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders"
note:  …shop.public.orders names a dataset; the event applies to its 3 artifacts: …orders, …orders@2026-11-28, …orders@2026-11-29
policy builtin:default-use (trigger=use)  affected=0 needs_review=1 cleared=0      # exit 3
  NEEDS_REVIEW  sha256:e72a7bee38a9  use trigger; backed by [execution,integrity]; input named without a digest (by table name or uri), so needs_review at most and never cleared

$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders@2026-11-28"
note:  …shop.public.orders is in the graph without a version; what was derived from it is marked needs_review at least, since which version it used is not known
policy builtin:default-use (trigger=use)  affected=0 needs_review=1 cleared=0      # exit 3
  NEEDS_REVIEW  sha256:e72a7bee38a9  …shop.public.orders has no version: which version was used is not known (the event is on …orders@2026-11-28)

$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders@2026-12-01"
error: dataset "…shop.public.orders" has no version "2026-12-01" in the graph; its versions: …@2026-11-28, …@2026-11-29   # exit 1
```

A right withdrawn on the table reaches the model, which is **needs review**: the build names the table, not its content, so the records cannot say that the content it read is the content withdrawn. A right withdrawn on one version may or may not concern it: needs review too. Neither is ever affected or cleared. *Changed in v0.20.0;* before, the event on the table made the model affected.

The producer of the attestation can add the version it read:

```json
{"uri": "postgres://db.example.com:5432/shop.public.orders",
 "annotations": {"originTrace_datasetVersion": "2026-11-29"}}
```

The dependency then joins `…orders@2026-11-29`. An event on `@2026-11-29` makes the model needs review, still by name, and an event on `@2026-11-28` does not reach it. Only a digest binds content: a table has none, so a join by table name never makes a model affected.

## Coverage and audit

`coverage` lists the table under `name_joins_without_version`, and, since OpenLineage records it both without a version and with versions, under `tables_with_and_without_version`. Both metrics are printed only when they are not zero; `coverage -o json` always has them.

[`audit.md`](audit.md) and [`audit.html`](audit.html) are the report for the event on `@2026-11-28`:

```sh
SOURCE_DATE_EPOCH=1796083200 origin-trace audit -g graph.json \
  -e "dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders@2026-11-28" \
  -trust trust.json -reverify -format md -o audit.md      # exit 3
```

The finding gives the reason. The coverage gaps on the event's paths include `name_joins_without_version`, and a limitation explains it. *Gaps to fill first* ranks no gap here, and says why: the version has no digest, and an attestation names what it read by digest only, so no single import records which version the training build read. It takes two records: the event that wrote the version again, with the `originTrace_digest` facet, and the attestation again, listing that digest ([gaps to fill first](../../docs/audit.md#gaps-to-fill-first)). `verify` re-reads the signed record and confirms the edge from the table: the record names the table and no version.
