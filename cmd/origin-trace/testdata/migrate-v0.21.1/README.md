# Graphs v0.21.1 wrote, for the migrate acceptance test

`TestMigrateEquivalentToImportAgain` (`../../migrate_equiv_test.go`) checks the criterion set for graph format v1: migrating a graph in format v0 and importing more records reaches the same things as importing every record into a new graph, for an event on any name or ID.

Each directory is one scenario:

| Directory | What it holds |
|---|---|
| `file` | an OpenLineage dataset in the `file` namespace (`/data/train.csv`) |
| `trailing-slash` | a namespace with a trailing slash (`s3://c/` + `y.csv`) |
| `leading-slash` | a name with a leading slash (`s3://c` + `/y.csv`) |
| `upper-host` | a host in upper case (`s3://B`) |
| `version-in-two` | one version of a dataset in two artifacts (`ns/T@5`, by digest facet and by name) |
| `content-uri` | content with a uri (`s3://d/z.csv` with a digest facet) |

`first/` and `second/` hold the records; `graph.json` is what v0.21.1 wrote from `first/`.

How they were made, once:

```sh
python3 gen.py .     # writes first/ and second/ of every scenario
git worktree add --detach /tmp/v0.21.1 v0.21.1
(cd /tmp/v0.21.1 && go build -o /tmp/ot-v0.21.1 ./cmd/origin-trace)
for d in */; do
  (cd "$d" && for f in first/*.intoto.jsonl; do [ -e "$f" ] && /tmp/ot-v0.21.1 import intoto "$f" -into graph.json -subject-kind artifact; done
   /tmp/ot-v0.21.1 import openlineage first/events.jsonl -into graph.json)
done
```

Do not regenerate `graph.json` with a later release: the test needs what v0.21.1 wrote.
