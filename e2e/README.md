# End-to-end test on real Airflow, dbt and Postgres

This test runs a small pipeline on real tools and checks what origin-trace makes of their records. The events come from Airflow's and dbt's own OpenLineage integrations, not from hand-written fixtures. It runs on GitHub Actions ([`.github/workflows/e2e.yml`](../.github/workflows/e2e.yml)):

- by hand (`workflow_dispatch`);
- weekly;
- on pull requests that change `e2e/` or the workflow.

It is not part of the main CI and not a required check. A run takes about two minutes.

## The pipeline

```
landing.orders -[Airflow]-> raw.orders -[dbt]-> analytics.stg_orders -[dbt]-> analytics.features
  -[export]-> features.csv -[train, signed]-> model.bin
```

1. `e2e/sql/setup.sql` creates the source table `landing.orders`. No producer writes it, so it is a source.
2. **Airflow** (`airflow dags test load_orders`, `SQLExecuteQueryOperator`) copies it to `raw.orders`. The OpenLineage provider reports the SQL's tables through the file transport.
3. **dbt** (`dbt-ol run`) builds `stg_orders` and `features`. dbt-ol reports one job per model.
4. **Export** (psql `\copy`) writes `analytics.features` to `features.csv`. `e2e/events.py` is a producer written for the test: it reports this step, with the digest facet on the CSV.
5. **Train** (`e2e/train.py`) writes `model.bin` from the CSV.
   - `origin-trace predicate slsa` writes the predicate: the CSV by digest (`-dep-file`) and `analytics.features` by name (`-dep`).
   - `e2e/sign.go` signs it with an Ed25519 test key generated in memory, never written anywhere. A key origin-trace can check is what makes `verify` and the tampered case meaningful; `actions/attest` signs keyless, which origin-trace records as unverified.
   - `e2e/events.py` also reports the train step. It reads `stg_orders` for a sanity check that the predicate does not list.
6. `e2e/analyse.sh` imports everything into one graph, OpenLineage first, then runs `verify`, `coverage`, `impact` and `audit` for `dataset_right_revoked` on `landing.orders`. It builds a second graph with the attestation imported first (`intoto-first/`). `e2e/check.py` checks the results.

**Import order.** Both orders are checked. The train step's OpenLineage event names `model.bin` by digest, so `import openlineage` records it as a dataset, by assumption; `import intoto -subject-kind model` then makes it a model, with a warning. With the attestation first, the model stays a model. The checks require the same kinds, coverage counts, impact results and exit codes either way. Since graph format v1 the IDs are the same too. Before v0.16.0, importing OpenLineage first left the model a dataset, and the model metrics counted no model ([#56](https://github.com/Vdtry-06/origin-trace/issues/56)).

## What is checked

The chain runs three times. Each run has its own output directory and graph.

| Chain | Configuration | Expected |
|---|---|---|
| `main` | Airflow and dbt on `db.e2e.internal:5432` | the model is affected through `features.csv`, which the build names by digest (the `analytics.features` table it also names, by table name only, would give needs review alone); `verify` 0, `impact` and `audit` 3 |
| `upper-host` | both configured as `DB.E2E.Internal:5432` | the same. Airflow's provider lowercases the host, dbt-ol copies it as written. origin-trace lowercases scheme and host ([#54](https://github.com/Vdtry-06/origin-trace/issues/54)) |
| `two-ports` | Airflow on 5432, dbt on 5433, one server | the chain splits at `raw.orders`: origin-trace cannot know that two ports reach one server, and never merges them. The model is not reached; `datasets_same_name_different_namespace` lists `raw.orders` and is among the audit's gaps on the event's path, with its limitation |

Every chain also checks two more things:

- The train step's unlisted input (`stg_orders -> model`) must be a **provenance conflict** in coverage. This is the case where a signed record omits an input that OpenLineage saw.
- The graph built with the attestation imported first gives the same kinds, coverage counts, impact results and exit codes. The `version` case checks this too.

`e2e/cases.sh` adds the naming and negative cases:

- **`names`.** Airflow loads tables with special names (`special_names` DAG), plus the hand-written events in [`events/off-convention.jsonl`](events/off-convention.jsonl): a namespace without a port, the `postgresql` scheme, and a name with two parts. Two checks:
  - Every `postgres://` dataset is either a table origin-trace can join by name, or has an import warning saying why not.
  - Runs where the integration reported no output have the warning that they give no edges.
- **`tampered`.** One byte of the signed attestation's payload changes after the graph was built; `verify` exits 4.
- **`version`.** The predicate names version `v1` of `analytics.features` (`-dataset-version`); OpenLineage records the table without a version. For an event on `@v1`:
  - the model, which names `v1` by table name, needs review (affected before v0.20.0);
  - `features.csv`, exported from the table without a version, needs review with the reason.
- **`duplicate`.** *Constructed, not natural*: two signed builds name one file URI with two digests, and an OpenLineage run reads that URI without a digest. The dataset is the place at that URI, and both contents are versions of it; nothing is joined by name.

## What the real tools showed

- **dbt-ol copies the host from the profile, case included.** Airflow's provider lowercases it. Before v0.15.1 this split one table into two artifacts, and the audit missed the model silently ([#54](https://github.com/Vdtry-06/origin-trace/issues/54)).
- **Two ports to one server are two namespaces.** origin-trace reports it and does not merge them.
- **Airflow's OpenLineage provider reports no output table for two of the special names:** `"Sales"."Orders"` (quoted, uppercase) and `Raw.Orders_Unquoted` (unquoted, mixed case). The SQL parser finds both; the provider's `information_schema` lookup lowercases the schema but not the table name, finds no row, and drops the output. The run has an input and no output, and import warns that it gives no edges. Lineage through such a table is missing at the source; origin-trace can only report the empty run. Reported upstream as [apache/airflow#78025](https://github.com/apache/airflow/issues/78025), with a reproduction that needs only Airflow and Postgres.
- **The other special names are reported as written:** `order-items`, `price$`, `orders.v2`, `with space`, `Ünïcode`. origin-trace joins the first two by name and warns about the rest.
- **The `postgresql://` scheme is not a warehouse origin-trace knows**, so it gets no table warning. Nothing joins it by name.

Observed with Airflow 3.4.0, apache-airflow-providers-openlineage 2.21.0 and openlineage-dbt 1.55.0; other versions may differ.

The Airflow and dbt events of `main`, `upper-host` and the special names are committed as test fixtures in [`pkg/ingest/openlineage/testdata/real`](../pkg/ingest/openlineage/testdata/real/README.md).

## Provider names

[`provider-names/`](provider-names/run.sh) is a separate comparison, with its own workflow (`e2e-provider-names`, by hand). It records what the Airflow OpenLineage provider reports for five INSERT targets whose names differ in case or quoting, with the released provider 2.21.2 and with a proposed change to it, pinned by commit. It installs the locked packages below, then replaces only that provider. The end-to-end test does not use it.

## Pinned dependencies

- **Postgres** `postgres:18.7`, pinned by the digest of its multi-architecture index, `sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328`. It runs as a service container, with port 5432 also published as 5433.
- **Python packages.** Each venv is installed with `pip install --require-hashes --only-binary :all:` from a lock that pins every package, dependencies included, by version and sha256:
  - [`requirements-airflow.txt`](requirements-airflow.txt): Airflow 3.4.1 with the postgres and openlineage providers, at the versions of Airflow's `constraints-3.4.0/constraints-3.12.txt`, except those raised for security advisories: `apache-airflow` and `apache-airflow-core` 3.4.1 (before: 3.4.0; GHSA-wh26-m7f7-f77g), with the `apache-airflow-task-sdk` 1.4.1 (before: 1.4.0) and `pyyaml` 6.0.4 (constraints: 6.0.3) that core 3.4.1 requires, `dnspython` 2.9.2 (constraints: 2.9.1; GHSA-vvf4-9x63-8xvv) and `apache-airflow-providers-smtp` 3.2.2 (constraints: 3.2.0; PYSEC-2026-4396). The other packages stay at the 3.4.0 constraints so that the OpenLineage provider does not change;
  - [`requirements-dbt.txt`](requirements-dbt.txt): dbt-core 1.12.8, dbt-postgres 1.11.0, openlineage-dbt 1.55.0.
- **Python itself** is the runner's (Ubuntu 24.04, Python 3.12.3). The locks pin wheels for that platform (x86_64).

### `dbt-core-experimental-parser`

dbt-core 1.12.8 requires `dbt-core-experimental-parser` (2.0.11 here), a binary built from Rust. On PyPI it is published only as a "download-at-install" sdist. Its build backend, `_dbt_sa_build`, downloads a prebuilt wheel from dbt Labs' GitHub release and checks it against a sha256 listed in the sdist's `_dbt_sa_build/assets.json`. Building that sdist would also install the backend's build requirement, `packaging`, without hash checking. So the lock names the wheel directly, by URL, with the sha256 from `assets.json`:

```
dbt-core-experimental-parser @ https://github.com/dbt-labs/dbt/releases/download/v2.0.11/dbt_core_experimental_parser-2.0.11-py3-none-manylinux_2_28_x86_64.whl \
    --hash=sha256:49472e49985e747ff08769cc39e5efb9ad796e6a95e78430c96f6ad0ce0aad67
```

To cross-check that hash, read it from the sdist that PyPI serves, then hash the wheel yourself:

1. Download the sdist from PyPI and check its sha256 against PyPI's metadata:
   - file `dbt_core_experimental_parser-2.0.11.tar.gz`;
   - expected sha256 `3ad5c7a65bae2f5dfab4dfe1f3a6a224a12ede18dbd5274cf56d1b4ad69c5cb8`;
   - PyPI lists it at `https://pypi.org/pypi/dbt-core-experimental-parser/2.0.11/json`.
2. Read `dbt_core_experimental_parser-2.0.11/_dbt_sa_build/assets.json` from the sdist, without building it. Its `manylinux_2_28_x86_64` entry gives the file name and sha256 above, and `base_url` gives the release.
3. Download the wheel from that release and run `sha256sum` on it: it must match.

The mapping lives in `DIRECT_WHEELS` in [`lock_from_report.py`](lock_from_report.py). A new parser version needs a new entry, and the lock script refuses any other sdist.

### Updating the locks

1. In the workflow, replace the locked install of one venv with a plain `pip install --report <file>` of the top-level packages. For Airflow, add the constraints file, with the lines of the packages raised above changed to their new versions.
2. Run the workflow on a pull request and download the `e2e-out` artifact. It is untrusted data: give it a new directory, and read it with `python -I`.
3. Run `python3 -I e2e/lock_from_report.py <report> "<header>" > e2e/requirements-<name>.txt`.
4. Restore the locked install, and list the new versions in the pull request for review.

## Running it yourself

`make e2e` runs every stage (`e2e/all.sh`). It needs:

- Go;
- `psql`;
- Python 3.12 with `venv`;
- a Postgres server that answers as `db.e2e.internal` on ports 5432 and 5433, with user `e2e`, password `e2e` and database `shop`.

For example, add `127.0.0.1 db.e2e.internal` to `/etc/hosts`, then run `docker run -d -e POSTGRES_USER=e2e -e POSTGRES_PASSWORD=e2e -e POSTGRES_DB=shop -p 5432:5432 -p 5433:5432 postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328`.

`e2e/all.sh <stage>` runs one stage. Output goes to `e2e-out/`, and venvs and the Airflow home go to `.e2e/`; `make clean` removes both.

The locks pin Linux x86_64 wheels, so this runs on Linux, or in WSL on Windows. Docker Desktop on Windows shares WSL's memory limit (`memory` in `.wslconfig`); its use on a laptop has not been measured yet. Do not run it while measuring performance.
