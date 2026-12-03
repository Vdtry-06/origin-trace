#!/usr/bin/env bash
# Import OpenLineage events and train.intoto.jsonl (with trust.json) from
# <dir> into <dir>/graph.json, then run verify, coverage, impact and audit
# for <event>. Each command's output, warnings and exit code are written to
# <dir>/<step>.{json,txt,err,exit} for the checks; a failing command does not
# stop the script.
#
# The graph is built twice, so the checks can compare the two orders of
# import (#56): <dir>/graph.json imports OpenLineage first, then the
# attestation; <dir>/intoto-first/graph.json the attestation first, from
# copies of train.intoto.jsonl and trust.json (verify opens no file outside
# the graph's directory). The second gets the same steps, except the reports.
#
# Usage: e2e/analyse.sh <dir> <event> <events.jsonl>...
# Event files are relative to <dir>.
# Needs: OT (origin-trace binary).
set -uo pipefail

dir=$1 event=$2
shift 2
cd "$dir" || exit 1
echo "$event" > event.txt

# analyse <prefix> <order> <events>...: in the current directory, with the
# event files at <prefix><name>, and train.intoto.jsonl and trust.json here.
analyse() {
  local p=$1 order=$2 f events=()
  for f in "${@:3}"; do events+=("$p$f"); done
  rm -f graph.json
  ol() {
    "$OT" import openlineage "${events[@]}" -into graph.json 2> import-openlineage.err
    echo $? > import-openlineage.exit
  }
  it() {
    if [ -f train.intoto.jsonl ]; then
      "$OT" import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model 2> import-intoto.err
      echo $? > import-intoto.exit
    fi
  }
  if [ "$order" = openlineage-first ]; then ol; it; else it; ol; fi
  "$OT" verify -g graph.json -trust trust.json -o verify.json > verify.txt 2>&1
  echo $? > verify.exit
  "$OT" coverage -g graph.json -trust trust.json -reverify -o json > coverage.json 2> coverage.err
  echo $? > coverage.exit
  "$OT" impact -g graph.json -e "$event" -trust trust.json -reverify -o json > impact.json 2> impact.err
  echo $? > impact.exit
}

analyse "" openlineage-first "$@"
"$OT" coverage -g graph.json -trust trust.json -reverify > coverage.txt 2>&1
"$OT" audit -g graph.json -e "$event" -trust trust.json -reverify -o md -out audit.md 2> audit.err
echo $? > audit.exit
"$OT" audit -g graph.json -e "$event" -trust trust.json -reverify -o json -out audit.json 2> /dev/null

rm -rf intoto-first
mkdir intoto-first
for f in train.intoto.jsonl trust.json; do
  if [ -f "$f" ]; then cp "$f" intoto-first/; fi
done
(cd intoto-first && analyse ../ intoto-first "$@")
exit 0
