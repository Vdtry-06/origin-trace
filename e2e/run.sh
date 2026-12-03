#!/usr/bin/env bash
# Run the whole e2e chain once, against one spelling of the Postgres host:
#
#   landing.orders -[Airflow]-> raw.orders -[dbt]-> analytics.stg_orders
#     -[dbt]-> analytics.features -[export]-> features.csv -[train, signed]-> model.bin
#
# then import every record into one graph and run verify, coverage, impact
# and audit on landing.orders. Everything goes to $OUT/<name>/.
#
# Usage: e2e/run.sh <name> <host> <port>
# Needs: OUT, AIRFLOW_VENV, DBT_VENV, OT (origin-trace binary), SIGN (built
# from e2e/sign.go), and the Airflow settings of .github/workflows/e2e.yml.
set -euo pipefail

name=$1 host=$2 port=$3
root=$(pwd)
dir="$OUT/$name"
mkdir -p "$dir"
# What producers write (they copy the host as configured) and the canonical
# form an attestation must use (in-toto: lowercase scheme and host).
ns="postgres://$host:$port"
lc_ns="postgres://$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]'):$port"
echo "== $name: host $host, port $port"

# 1. Airflow: landing.orders -> raw.orders.
AIRFLOW_CONN_PG_MAIN="postgres://e2e:e2e@$host:$port/shop" \
AIRFLOW__OPENLINEAGE__TRANSPORT="{\"type\": \"file\", \"log_file_path\": \"$dir/events-airflow.jsonl\", \"append\": true}" \
  "$AIRFLOW_VENV/bin/airflow" dags test load_orders > "$dir/airflow.log" 2>&1

# 2. dbt: raw.orders -> stg_orders -> features.
# dbt-ol runs `dbt` from PATH.
PATH="$DBT_VENV/bin:$PATH" E2E_PG_HOST="$host" E2E_PG_PORT="$port" \
OPENLINEAGE_NAMESPACE=e2e_dbt \
OPENLINEAGE__TRANSPORT__TYPE=file \
OPENLINEAGE__TRANSPORT__LOG_FILE_PATH="$dir/events-dbt.jsonl" \
OPENLINEAGE__TRANSPORT__APPEND=true \
  "$DBT_VENV/bin/dbt-ol" run --project-dir e2e/dbt --profiles-dir e2e/dbt \
  --target-path "$dir/dbt-target" > "$dir/dbt.log" 2>&1

# 3. Export analytics.features to features.csv, and its events.
PGPASSWORD=e2e psql -h "$host" -p "$port" -U e2e -d shop -v ON_ERROR_STOP=1 -q \
  -c "\\copy (SELECT * FROM analytics.features ORDER BY customer_id) TO '$dir/features.csv' CSV HEADER"
python3 -I e2e/export_features.py "$ns" shop.analytics.features "$dir/features.csv" "$dir/events-export.jsonl"

# 4. Train, generate the predicate, sign.
python3 -I e2e/train.py "$dir/features.csv" "$dir/model.bin"
cd "$dir"
"$OT" predicate slsa \
  -build-type https://github.com/Vdtry-06/origin-trace/blob/main/e2e/README.md \
  -builder https://github.com/Vdtry-06/origin-trace/.github/workflows/e2e.yml \
  -dep-file features.csv \
  -dep "$lc_ns/shop.analytics.features" \
  -o predicate.json 2> predicate.err
"$SIGN" -predicate predicate.json -subject model.bin -o train.intoto.jsonl -trust trust.json

# 5. Import and analyse. Exit codes are data here, recorded for check.py.
set +e
"$OT" import openlineage events-airflow.jsonl events-dbt.jsonl events-export.jsonl -into graph.json 2> import-openlineage.err
echo $? > import-openlineage.exit
"$OT" import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model 2> import-intoto.err
echo $? > import-intoto.exit
"$OT" verify -g graph.json -trust trust.json -o verify.json > verify.txt 2>&1
echo $? > verify.exit
"$OT" coverage -g graph.json -trust trust.json -reverify -o json > coverage.json 2> coverage.err
echo $? > coverage.exit
event="dataset_right_revoked:$lc_ns/shop.landing.orders"
echo "$event" > event.txt
"$OT" impact -g graph.json -e "$event" -trust trust.json -reverify -o json > impact.json 2> impact.err
echo $? > impact.exit
"$OT" audit -g graph.json -e "$event" -trust trust.json -reverify -o md -out audit.md 2> audit.err
echo $? > audit.exit
set -e
cd "$root"
