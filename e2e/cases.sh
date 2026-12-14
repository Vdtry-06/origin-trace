#!/usr/bin/env bash
# The naming cases and the negative cases of the e2e test. Run after the
# main chain (e2e/run.sh main ...), whose output some cases copy.
#
#   names        Airflow loads tables with special names (special_names DAG);
#                with the hand-written off-convention events, imported into
#                one graph: which names join, and why the others do not.
#   tampered     the main chain's attestation changed after signing: verify
#                must exit 4.
#   version      a predicate names version v1 of analytics.features, which
#                OpenLineage records without a version: an event on @v1.
#   duplicate    constructed: two signed builds name one file URI with two
#                digests, and an OpenLineage run reads that URI without a
#                digest: the URI is a place, both contents versions of it,
#                nothing joined by name.
#
# Usage: e2e/cases.sh
# Needs: OUT, AIRFLOW_VENV, OT, SIGN, and the Airflow settings of
# .github/workflows/e2e.yml.
set -euo pipefail

root=$(pwd)
main="$OUT/main"
pred() { # pred <out> <arg>...: a predicate for the e2e build
  local out=$1
  shift
  "$OT" predicate slsa \
    -build-type https://github.com/Vdtry-06/origin-trace/blob/main/e2e/README.md \
    -builder https://github.com/Vdtry-06/origin-trace/.github/workflows/e2e.yml \
    "$@" -o "$out"
}

# names
d="$OUT/names"
mkdir -p "$d"
AIRFLOW_CONN_PG_MAIN="postgres://e2e:e2e@db.e2e.internal:5432/shop" \
AIRFLOW__OPENLINEAGE__TRANSPORT="{\"type\": \"file\", \"log_file_path\": \"$d/events-airflow.jsonl\", \"append\": true}" \
  "$AIRFLOW_VENV/bin/airflow" dags test special_names > "$d/airflow.log" 2>&1
cp e2e/events/off-convention.jsonl "$d/"
set +e
"$OT" import openlineage "$d/events-airflow.jsonl" "$d/off-convention.jsonl" -into "$d/graph.json" 2> "$d/import-openlineage.err"
echo $? > "$d/import-openlineage.exit"
set -e

# tampered: the graph is built from the signed attestation, then one byte of
# its payload changes.
d="$OUT/tampered"
rm -rf "$d"
cp -r "$main" "$d"
python3 -I e2e/tamper.py "$d/train.intoto.jsonl"
set +e
(cd "$d" && "$OT" verify -g graph.json -trust trust.json -o verify.json > verify.txt 2>&1; echo $? > verify.exit)
set -e

# version
d="$OUT/version"
rm -rf "$d"
mkdir -p "$d"
cp "$main"/events-*.jsonl "$main/features.csv" "$main/model.bin" "$d/"
table=postgres://db.e2e.internal:5432/shop.analytics.features
(
  cd "$d"
  pred predicate.json -dep-file features.csv -dep "$table" -dataset-version "$table=v1" 2> predicate.err
  "$SIGN" -predicate predicate.json -subject model.bin -o train.intoto.jsonl -trust trust.json
)
bash e2e/analyse.sh "$d" "dataset_right_revoked:$table@v1" \
  events-airflow.jsonl events-dbt.jsonl events-export.jsonl events-train.jsonl

# duplicate
d="$OUT/duplicate"
rm -rf "$d"
mkdir -p "$d"
cp e2e/events/shared-file.jsonl "$d/"
(
  cd "$d"
  for x in a b; do
    echo "model $x" > "model-$x.bin"
    digest=$(printf '%s' "$x" | sha256sum | cut -c1-64)
    pred "predicate-$x.json" -dep "file:///data/shared.csv=sha256:$digest"
    "$SIGN" -predicate "predicate-$x.json" -subject "model-$x.bin" -o "train-$x.intoto.jsonl" -trust "trust-$x.json"
  done
  set +e
  "$OT" import intoto train-a.intoto.jsonl train-b.intoto.jsonl -into graph.json -subject-kind model 2> import-intoto.err
  echo $? > import-intoto.exit
  "$OT" import openlineage shared-file.jsonl -into graph.json 2> import-openlineage.err
  echo $? > import-openlineage.exit
)
cd "$root"
