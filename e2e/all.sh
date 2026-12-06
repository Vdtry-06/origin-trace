#!/usr/bin/env bash
# The end-to-end test, stage by stage. .github/workflows/e2e.yml runs each
# stage as a step; `make e2e` runs them all. See e2e/README.md.
#
# Usage: e2e/all.sh [stage]...   (default: every stage, in order)
#   build     build origin-trace and e2e/sign.go into bin/
#   setup     load e2e/sql/setup.sql into the database
#   airflow   create the Airflow venv from e2e/requirements-airflow.txt
#   dbt       create the dbt venv from e2e/requirements-dbt.txt
#   main      the chain with the canonical host, checked
#   upper     the chain with the host configured as DB.E2E.Internal, checked
#   ports     the chain with Airflow on 5432 and dbt on 5433, checked
#   cases     the naming and negative cases, checked
#
# Postgres must answer as db.e2e.internal on ports 5432 and 5433 (one
# server), user e2e, password e2e, database shop; the name must resolve,
# and DB.E2E.Internal with it. Paths default to e2e-out/ and .e2e/ in the
# repository; set OUT, AIRFLOW_VENV, DBT_VENV or AIRFLOW_HOME to change them.
set -euo pipefail

root=$(pwd)
export OUT=${OUT:-$root/e2e-out}
export AIRFLOW_VENV=${AIRFLOW_VENV:-$root/.e2e/airflow-venv}
export DBT_VENV=${DBT_VENV:-$root/.e2e/dbt-venv}
export AIRFLOW_HOME=${AIRFLOW_HOME:-$root/.e2e/airflow-home}
export OT=$root/bin/origin-trace SIGN=$root/bin/e2e-sign
export AIRFLOW__CORE__DAGS_FOLDER=$root/e2e/airflow/dags
export AIRFLOW__CORE__LOAD_EXAMPLES=False
export AIRFLOW__OPENLINEAGE__NAMESPACE=e2e_airflow
PY=${PYTHON:-python3}

stage() {
  case $1 in
  build)
    go build -o "$OT" ./cmd/origin-trace
    go build -o "$SIGN" e2e/sign.go
    "$OT" version
    ;;
  setup)
    mkdir -p "$OUT"
    PGPASSWORD=e2e psql -h db.e2e.internal -U e2e -d shop -v ON_ERROR_STOP=1 -q -f e2e/sql/setup.sql
    ;;
  airflow)
    mkdir -p "$OUT"
    "$PY" --version
    "$PY" -m venv "$AIRFLOW_VENV"
    "$AIRFLOW_VENV/bin/pip" install --quiet --require-hashes --only-binary :all: -r e2e/requirements-airflow.txt
    "$AIRFLOW_VENV/bin/pip" freeze > "$OUT/pip-freeze-airflow.txt"
    "$AIRFLOW_VENV/bin/airflow" version
    "$AIRFLOW_VENV/bin/airflow" db migrate > "$OUT/airflow-db-migrate.log" 2>&1
    ;;
  dbt)
    mkdir -p "$OUT"
    "$PY" -m venv "$DBT_VENV"
    "$DBT_VENV/bin/pip" install --quiet --require-hashes --only-binary :all: -r e2e/requirements-dbt.txt
    "$DBT_VENV/bin/pip" freeze > "$OUT/pip-freeze-dbt.txt"
    "$DBT_VENV/bin/dbt" --version
    ;;
  main)
    bash e2e/run.sh main db.e2e.internal 5432 db.e2e.internal 5432
    "$PY" -I e2e/check.py chain "$OUT/main" --model needs_review
    ;;
  upper)
    # Airflow's provider lowercases the host, dbt-ol copies it (#54).
    bash e2e/run.sh upper-host DB.E2E.Internal 5432 DB.E2E.Internal 5432
    "$PY" -I e2e/check.py chain "$OUT/upper-host" --model needs_review
    ;;
  ports)
    # One server through two ports: origin-trace cannot know they are one,
    # so the chain splits, and coverage and audit must say so.
    bash e2e/run.sh two-ports db.e2e.internal 5432 db.e2e.internal 5433
    "$PY" -I e2e/check.py chain "$OUT/two-ports" --model not-reached --same-name
    ;;
  cases)
    bash e2e/cases.sh
    local rc=0 c
    for c in names tampered version duplicate; do
      echo "== $c"
      "$PY" -I e2e/check.py "$c" "$OUT/$c" || rc=1
    done
    return $rc
    ;;
  *)
    echo "unknown stage $1" >&2
    return 2
    ;;
  esac
}

[ $# -gt 0 ] || set -- build setup airflow dbt main upper ports cases
for s in "$@"; do
  echo "#### $s"
  stage "$s"
done
