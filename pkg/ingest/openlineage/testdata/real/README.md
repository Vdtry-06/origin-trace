# OpenLineage events recorded from real Airflow and dbt runs

These events were written by Airflow and dbt themselves, through the OpenLineage file transport, in the end-to-end test ([`e2e/`](../../../../../e2e/README.md)). They are kept byte for byte as the tools wrote them: nothing was edited, removed or reformatted. The test checks each file's sha256 (`real_test.go`).

Recorded in GitHub Actions run [47085774742](https://github.com/Vdtry-06/origin-trace/actions/runs/47085774742), at commit `4e22380` of branch `test/e2e`, on Ubuntu 24.04 (x86_64), Python 3.12.3, with:

- Postgres 18.7 (`postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328`);
- Airflow 3.4.0, apache-airflow-providers-openlineage 2.21.0, apache-airflow-providers-postgres 7.1.1, apache-airflow-providers-common-sql 2.4.0, openlineage-python 1.55.0;
- dbt-core 1.12.8, dbt-postgres 1.11.0, openlineage-dbt 1.55.0.

The exact packages, pinned by sha256, are in `e2e/requirements-airflow.txt` and `e2e/requirements-dbt.txt` as they were then ([Airflow](https://github.com/Vdtry-06/origin-trace/blob/f4f2e11/e2e/requirements-airflow.txt), [dbt](https://github.com/Vdtry-06/origin-trace/blob/f4f2e11/e2e/requirements-dbt.txt)). The locks in [`e2e/`](../../../../../e2e/README.md#pinned-dependencies) may have newer versions since.

| File | What ran | sha256 |
|---|---|---|
| `airflow-load-orders.jsonl` | DAG `load_orders`: `INSERT INTO raw.orders SELECT * FROM landing.orders`, connection host `db.e2e.internal`, port 5432 | `9ac54a233dadcb2fbe51fd3a1f54dac86cea796ee257e9a165eadcc3c7c3312e` |
| `dbt-run.jsonl` | `dbt-ol run`: models `stg_orders` (from `raw.orders`) and `features` (from `stg_orders`), profile host `db.e2e.internal` | `a0695a44f089d6a526c6c4d27d661a3089f96165c8ca67207a2ae89ffe724a42` |
| `airflow-load-orders-upper-host.jsonl` | the same DAG with connection host `DB.E2E.Internal` | `128719b1760240aaa54fe2f3d9c0e792e4b3f363886a6fb0832d342d48411666` |
| `dbt-run-upper-host.jsonl` | the same dbt run with profile host `DB.E2E.Internal` | `0bcae9441a70e60d6250e1aeab0aaa683b82cebe3a79d7f0cf7d2bb06d8ace93` |
| `airflow-special-names.jsonl` | DAG `special_names`: one task per table with a special name (see below) | `46019f220799432d267f94c801b1ca0810e42315eec63643aec6e378494b58d1` |

What they show:

- **Host case.** With the same host configured as `DB.E2E.Internal`, Airflow's provider writes `postgres://db.e2e.internal:5432` (it lowercases the host) and dbt-ol writes `postgres://DB.E2E.Internal:5432` (it copies the profile). Since v0.15.1, `import openlineage` lowercases the scheme and host of Postgres namespaces, so both name one table ([#54](https://github.com/Vdtry-06/origin-trace/issues/54)).
- **Names.** Every dataset is named as the OpenLineage naming conventions say: namespace `postgres://{host}:{port}`, name `{database}.{schema}.{table}`; no event carries a version facet.
- **Special names** (`special_names`, through Airflow's OpenLineage provider): `special."order-items"` and `special."price$"` are named as written; `special."orders.v2"`, `special."with space"` and `special."Ünïcode"` are named as written too, and origin-trace does not join them by name (a `.` makes four parts; a space and non-ASCII letters are outside the characters it accepts). For `"Sales"."Orders"` (quoted, uppercase) and `Raw.Orders_Unquoted` (unquoted, mixed case), the provider reported **no output at all**: the SQL parser finds the table, but the provider's `information_schema` lookup does not (it lowercases the schema, not the table name), and it drops the output ([apache/airflow#78025](https://github.com/apache/airflow/issues/78025)). The run has an input and no output, and import warns that it gives no edges.
- The events include the runner's paths to the DAG files (`/home/runner/work/…`). No user name or password is in them: Airflow's provider removes them from the connection before naming datasets.
