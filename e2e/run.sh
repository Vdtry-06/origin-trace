#!/usr/bin/env bash
# Run the whole e2e chain once:
#
#   landing.orders -[Airflow]-> raw.orders -[dbt]-> analytics.stg_orders
#     -[dbt]-> analytics.features -[export]-> features.csv -[train, signed]-> model.bin
#
# then import every record into one graph and run verify, coverage, impact
# and audit on landing.orders. Everything goes to $OUT/<name>/.
#
# Airflow and dbt each get a host and port, as an operator would configure
# them; the export step uses dbt's. The train step also emits an OpenLineage
# event: it reads analytics.stg_orders for a sanity check, which its signed
# predicate does not list (a provenance conflict, by design).
#
# Usage: e2e/run.sh <name> <airflow host> <airflow port> <dbt host> <dbt port>
# Needs: OUT, AIRFLOW_VENV, DBT_VENV, OT (origin-trace binary), SIGN (built
# from e2e/sign.go), and the Airflow settings of .github/workflows/e2e.yml.
set -euo pipefail

name=$1 af_host=$2 af_port=$3 dbt_host=$4 dbt_port=$5
dir="$OUT/$name"
mkdir -p "$dir"
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
# What a producer writes (it copies the host as configured), and the
# canonical form an attestation must use (in-toto: lowercase scheme and host).
dbt_ns="postgres://$dbt_host:$dbt_port"
lc_af_ns="postgres://$(lower "$af_host"):$af_port"
lc_dbt_ns="postgres://$(lower "$dbt_host"):$dbt_port"
echo "== $name: Airflow $af_host:$af_port, dbt $dbt_host:$dbt_port"

# 1. Airflow: landing.orders -> raw.orders.
AIRFLOW_CONN_PG_MAIN="postgres://e2e:e2e@$af_host:$af_port/shop" \
AIRFLOW__OPENLINEAGE__TRANSPORT="{\"type\": \"file\", \"log_file_path\": \"$dir/events-airflow.jsonl\", \"append\": true}" \
  "$AIRFLOW_VENV/bin/airflow" dags test load_orders > "$dir/airflow.log" 2>&1

# 2. dbt: raw.orders -> stg_orders -> features. dbt-ol runs `dbt` from PATH.
PATH="$DBT_VENV/bin:$PATH" \
E2E_PG_HOST="$dbt_host" E2E_PG_PORT="$dbt_port" \
OPENLINEAGE_NAMESPACE=e2e_dbt \
OPENLINEAGE__TRANSPORT__TYPE=file \
OPENLINEAGE__TRANSPORT__LOG_FILE_PATH="$dir/events-dbt.jsonl" \
OPENLINEAGE__TRANSPORT__APPEND=true \
  "$DBT_VENV/bin/dbt-ol" run --project-dir e2e/dbt --profiles-dir e2e/dbt \
  --target-path "$dir/dbt-target" > "$dir/dbt.log" 2>&1

# 3. Export analytics.features to features.csv, and its events.
PGPASSWORD=e2e psql -h "$dbt_host" -p "$dbt_port" -U e2e -d shop -v ON_ERROR_STOP=1 -q \
  -c "\\copy (SELECT * FROM analytics.features ORDER BY customer_id) TO '$dir/features.csv' CSV HEADER"
python3 -I e2e/events.py export "$dbt_ns" "$dir/features.csv" "$dir/events-export.jsonl"

# 4. Train, generate the predicate, sign, and the train step's own events.
python3 -I e2e/train.py "$dir/features.csv" "$dir/model.bin"
python3 -I e2e/events.py train "$dbt_ns" "$dir/features.csv" "$dir/model.bin" "$dir/events-train.jsonl"
(
  cd "$dir"
  "$OT" predicate slsa \
    -build-type https://github.com/Vdtry-06/origin-trace/blob/main/e2e/README.md \
    -builder https://github.com/Vdtry-06/origin-trace/.github/workflows/e2e.yml \
    -dep-file features.csv \
    -dep "$lc_dbt_ns/shop.analytics.features" \
    -o predicate.json 2> predicate.err
  "$SIGN" -predicate predicate.json -subject model.bin -o train.intoto.jsonl -trust trust.json
)

# 5. Import and analyse. Exit codes are data here, recorded for check.py.
bash e2e/analyse.sh "$dir" "dataset_right_revoked:$lc_af_ns/shop.landing.orders" \
  events-airflow.jsonl events-dbt.jsonl events-export.jsonl events-train.jsonl
