#!/usr/bin/env bash
# Import OpenLineage events and train.intoto.jsonl (with trust.json) from
# <dir> into <dir>/graph.json, then run verify, coverage, impact and audit
# for <event>. Each command's output, warnings and exit code are written to
# <dir>/<step>.{json,txt,err,exit} for the checks; a failing command does not
# stop the script.
#
# Usage: e2e/analyse.sh <dir> <event> <events.jsonl>...
# Needs: OT (origin-trace binary).
set -uo pipefail

dir=$1 event=$2
shift 2
cd "$dir" || exit 1
rm -f graph.json
# The attestation first: its subject becomes a model. The train step's
# OpenLineage event names the same file by digest; imported first, it would
# make the file a dataset, which import intoto does not change.
if [ -f train.intoto.jsonl ]; then
  "$OT" import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model 2> import-intoto.err
  echo $? > import-intoto.exit
fi
"$OT" import openlineage "$@" -into graph.json 2> import-openlineage.err
echo $? > import-openlineage.exit
"$OT" verify -g graph.json -trust trust.json -o verify.json > verify.txt 2>&1
echo $? > verify.exit
"$OT" coverage -g graph.json -trust trust.json -reverify -o json > coverage.json 2> coverage.err
echo $? > coverage.exit
"$OT" coverage -g graph.json -trust trust.json -reverify > coverage.txt 2>&1
echo "$event" > event.txt
"$OT" impact -g graph.json -e "$event" -trust trust.json -reverify -o json > impact.json 2> impact.err
echo $? > impact.exit
"$OT" audit -g graph.json -e "$event" -trust trust.json -reverify -o md -out audit.md 2> audit.err
echo $? > audit.exit
"$OT" audit -g graph.json -e "$event" -trust trust.json -reverify -o json -out audit.json 2> /dev/null
exit 0
