#!/usr/bin/env bash
# What the Airflow OpenLineage provider reports for INSERTs into Postgres
# tables whose names are not all lowercase: the released provider 2.21.2
# against a proposed change to it. Not part of the e2e test, and it changes
# none of its pins: Airflow and every other package come from
# e2e/requirements-airflow.txt.
#
# Usage: e2e/provider-names/run.sh release|proposed
# Needs: OUT, AIRFLOW_VENV, AIRFLOW_HOME, PGHOST, PGUSER, PGPASSWORD, and a
# new Postgres server.
set -euo pipefail

# The proposed change, a commit reachable from apache/airflow. The provider
# at its parent has the same source files as 2.21.2.
COMMIT=d131b1934e9623dabe2aa5ba50fee4cf1cd9ce8b

variant=$1
here=e2e/provider-names
pip="$AIRFLOW_VENV/bin/pip"
mkdir -p "$OUT"

python3 -m venv "$AIRFLOW_VENV"
"$pip" install --quiet --require-hashes --only-binary :all: -r e2e/requirements-airflow.txt
case $variant in
release)
  "$pip" install --quiet --no-deps --require-hashes --only-binary :all: -r $here/requirements-2.21.2.txt
  ;;
proposed)
  "$pip" install --quiet --require-hashes --only-binary :all: -r $here/requirements.txt
  src=$(mktemp -d)
  git -C "$src" init -q
  git -C "$src" remote add origin https://github.com/apache/airflow
  git -C "$src" sparse-checkout set providers/openlineage
  git -C "$src" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"
  git -C "$src" checkout -q --detach "$COMMIT"
  test "$(git -C "$src" rev-parse HEAD)" = "$COMMIT"
  "$pip" install --quiet --no-deps --no-build-isolation "$src/providers/openlineage"
  ;;
*)
  echo "unknown variant $variant" >&2
  exit 2
  ;;
esac
"$pip" check
"$pip" freeze > "$OUT/pip-freeze.txt"
grep -i "providers-openlineage" "$OUT/pip-freeze.txt"
sha256sum "$("$AIRFLOW_VENV/bin/python" -c 'import importlib.util as u; print(u.find_spec("airflow.providers.openlineage.sqlparser").origin)')"

psql -d postgres -q -f $here/setup.sql

export AIRFLOW__CORE__DAGS_FOLDER=$PWD/$here/dags AIRFLOW__CORE__LOAD_EXAMPLES=False
export AIRFLOW__OPENLINEAGE__NAMESPACE=provider_names
"$AIRFLOW_VENV/bin/airflow" db migrate > "$OUT/airflow-db-migrate.log" 2>&1
for c in lowercase quoted_schema unquoted_mixed quoted_table twins; do
  mkdir -p "$OUT/$c"
  export "AIRFLOW_CONN_PG_${c^^}=postgres://$PGUSER:$PGPASSWORD@$PGHOST:5432/$c"
  AIRFLOW__OPENLINEAGE__TRANSPORT="{\"type\": \"file\", \"log_file_path\": \"$OUT/$c/events.jsonl\", \"append\": true}" \
    "$AIRFLOW_VENV/bin/airflow" dags test "names_$c" > "$OUT/$c/airflow.log" 2>&1
  # Where the rows went: every table of the case but the source.
  psql -d "$c" -At -c "SELECT format('SELECT %L, count(*) FROM %I.%I;', format('%I.%I', schemaname, tablename), schemaname, tablename) FROM pg_tables WHERE schemaname IN ('raw', 'Sales') ORDER BY 1" |
    psql -d "$c" -At > "$OUT/$c/rows.txt"
done
cp -r "$AIRFLOW_HOME/logs" "$OUT/airflow-logs" 2>/dev/null || true
python3 -I $here/report.py "$variant" "$OUT" | tee "$OUT/report.md"
