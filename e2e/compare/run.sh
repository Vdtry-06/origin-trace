#!/usr/bin/env bash
# Put the same example through Marquez, GUAC and origin-trace, and record
# what each answers to the five questions of docs/comparison.md.
# See e2e/compare/README.md.
#
# Usage: e2e/compare/run.sh [results dir]   (default: e2e/compare/results)
# Needs: docker with compose, go, curl, python3, openssl; ports 15000 and
# 18080 on localhost.
set -euo pipefail

root=$(pwd)
here=$root/e2e/compare
RES=${1:-$here/results}
work=$(mktemp -d)
export INPUTS=$work/inputs OT_VERSION=v0.25.0
chmod 755 "$work"
rm -rf "$RES"
mkdir -p "$RES"/{marquez,guac,origin-trace}
RES=$(cd "$RES" && pwd)

compose() { docker compose -f "$here/compose.yaml" "$@"; }
trap 'compose --profile tools down -v >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# The commands as the results show them.
marquez() { curl -sS -G "http://127.0.0.1:15000/api/v1/$1" "${@:2}" | python3 -I -m json.tool; }
gql() {
  python3 -I -c 'import json, sys; print(json.dumps({"query": sys.argv[1]}))' "$1" |
    curl -sS http://127.0.0.1:18080/query -H 'content-type: application/json' -d @- | python3 -I -m json.tool
}
# guacone logs one JSON object per line: keep level and message, without the
# counters of each assembled type.
guacone() {
  docker compose -f "$here/compose.yaml" run --rm -T guacone "$@" 2>&1 </dev/null | python3 -I -c '
import json, sys
for line in sys.stdin:
    try:
        d = json.loads(line)
        if not d["msg"].startswith("assembling"):
            print(d["level"] + ": " + d["msg"])
    except (ValueError, KeyError, TypeError):
        if not line.lstrip().startswith(("Container ", "Network ")):
            print(line, end="")'
}
export here
export -f marquez gql guacone

# rec <file> <command>: run the command and append it, its output and its
# exit code to the file.
rec() {
  local rc=0 out
  out=$(bash -o pipefail -c "$2" 2>&1) || rc=$?
  printf '$ %s\n%s\n[exit %d]\n\n' "$2" "$out" "$rc" >> "$RES/$1"
}

python3 -I "$here/prepare.py" examples "$INPUTS"
chmod -R a+rX "$INPUTS"
GOBIN=$work/bin go install "github.com/Vdtry-06/origin-trace/cmd/origin-trace@$OT_VERSION" &
compose up -d --quiet-pull marquez guac 2>/dev/null
wait $!
export PATH=$work/bin:$PATH
for _ in $(seq 90); do
  curl -sf http://127.0.0.1:15000/api/v1/namespaces >/dev/null && curl -sf http://127.0.0.1:18080 >/dev/null && break
  sleep 1
done

{
  date -u "+Run on %Y-%m-%d"
  go version -m "$work/bin/origin-trace" | awk '$1 == "mod" {print $2, $3, $4}'
  compose --profile tools config --images | sort -u
} > "$RES/versions.txt"

SRC=postgres://db.example.com:5432/app.public.photo_uploads
RAW=840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4
CLEAN=2329964a2db786cff53a3dc9a2775c525b70835b0a3c3ce8070152b942af509d
MODEL=a3bc7702f6926ee71d4d71cfda353f73b9f361cc6f2cd5bb25199f2db80b6d66

# Marquez: the OpenLineage events of the example.
cp examples/openlineage/events.jsonl "$work/"
cd "$work"
rec marquez/load.txt 'while read -r e; do curl -sS -w "%{http_code}\n" -H "content-type: application/json" -d "$e" http://127.0.0.1:15000/api/v1/lineage; done < events.jsonl'
rec marquez/load.txt 'curl -sS -w "%{http_code}\n" -H "content-type: application/json" -d @inputs/train.named.json http://127.0.0.1:15000/api/v1/lineage'
rec marquez/a.txt "marquez lineage --data-urlencode 'nodeId=dataset:postgres://db.example.com:5432:app.public.photo_uploads' --data depth=20"
rec marquez/b.txt "marquez namespaces/s3%3A%2F%2Fexample-raw/datasets/photos-2026-10%2F"
rec marquez/c.txt "marquez namespaces/airflow%3A%2F%2Fscheduler.example.com/jobs/photos.export_uploads/runs"
rec marquez/d.txt "marquez events/lineage --data limit=10"
rec marquez/e.txt "curl -fsS https://raw.githubusercontent.com/MarquezProject/marquez/0.50.0/spec/openapi.yml | grep -E '^  /|^      summary:'"

# GUAC: the in-toto attestations of the example.
rec guac/load.txt 'guacone collect files --verifier-key-path /in/preprocess.pem --verifier-key-id ci-runner-2026 /in/preprocess.named.json'
rec guac/load.txt 'guacone collect files --verifier-key-path /in/preprocess.pem --verifier-key-id "$(cat inputs/preprocess.keyid)" /in/preprocess.json'
rec guac/load.txt 'guacone collect files --verifier-key-path /in/train.pem --verifier-key-id "$(cat inputs/train.keyid)" /in/train.json'
rec guac/load.txt 'guacone collect files --verifier-key-path /in/adapted.pem --verifier-key-id "$(cat inputs/adapted.keyid)" /in/adapted.json'
rec guac/a.txt "gql '{artifacts(artifactSpec: {digest: \"$RAW\"}) {id}}'"
rec guac/a.txt "gql '{artifacts(artifactSpec: {digest: \"$MODEL\"}) {id}}'"
id() { gql "{artifacts(artifactSpec: {digest: \"$1\"}) {id}}" | sed -n 's/.*"id": "\(.*\)".*/\1/p'; }
rec guac/a.txt "gql '{path(subject: \"$(id $RAW)\", target: \"$(id $MODEL)\", maxPathLength: 10, usingOnly: []) {__typename ... on Artifact {algorithm digest} ... on HasSLSA {slsa {origin}}}}'"
rec guac/a.txt "gql '{HasSLSA(hasSLSASpec: {builtFrom: [{digest: \"$RAW\"}]}) {subject {digest}}}'"
rec guac/a.txt "gql '{HasSLSA(hasSLSASpec: {builtFrom: [{digest: \"$CLEAN\"}]}) {subject {digest}}}'"
rec guac/b.txt 'guacone collect files --verifier-key-path /in/preprocess.pem --verifier-key-id "$(cat inputs/preprocess.keyid)" /in/preprocess.tampered.json'
rec guac/b.txt 'guacone collect files /in/adapted.json'
rec guac/b.txt 'guacone collect files /in/adapted.statement.json'
rec guac/b.txt "gql '{HasSLSA(hasSLSASpec: {subject: {digest: \"$CLEAN\"}}) {slsa {origin collector documentRef buildType builtBy {uri} slsaVersion}}}'"
rec guac/b.txt "gql '{__type(name: \"SLSA\") {fields {name}}}'"
rec guac/c.txt "guacone certify artifact 'right to use withdrawn' sha256:$RAW"
rec guac/c.txt "guacone query known artifact sha256:$MODEL"
rec guac/c.txt "gql '{CertifyBad(certifyBadSpec: {}) {subject {__typename ... on Artifact {digest}} justification origin}}'"
rec guac/d.txt "gql '{HasSLSA(hasSLSASpec: {}) {subject {digest} slsa {origin documentRef}}}'"
rec guac/d.txt 'sha256sum inputs/train.json inputs/adapted.json'
rec guac/d.txt 'guacone --help'
rec guac/e.txt "guacone query known artifact sha256:$RAW"
rec guac/e.txt "guacone query known artifact sha256:$MODEL"
rec guac/e.txt 'guacone query --help'

# origin-trace: both, joined in the example's graph.json.
cp -r "$root/examples/openlineage" "$root/examples/slsa-build" "$work/"
cp "$INPUTS/graph-policy.json" "$work/openlineage/"
cd "$work/openlineage"
rm graph.json audit.*
rec origin-trace/load.txt 'origin-trace import intoto ../slsa-build/preprocess.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind dataset'
rec origin-trace/load.txt 'origin-trace import intoto ../slsa-build/train.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind model'
rec origin-trace/load.txt 'origin-trace import openlineage events.jsonl -into graph.json'
cmp graph.json "$root/examples/openlineage/graph.json"
rec origin-trace/a.txt "origin-trace impact -g graph.json -e dataset_right_revoked:$SRC"
rec origin-trace/b.txt 'origin-trace coverage -g graph.json'
rec origin-trace/c.txt "origin-trace impact -g graph-policy.json -e dataset_right_revoked:$SRC"
rec origin-trace/d.txt 'origin-trace verify -g graph.json -trust ../slsa-build/trust.json -base ..'
rec origin-trace/e.txt "origin-trace audit -g graph-policy.json -e dataset_right_revoked:$SRC -trust ../slsa-build/trust.json -reverify -base .. | sed -n '/^## Gaps to fill first/,/^How to read/p'"

cd "$root"
python3 -I "$here/check.py" "$RES"
