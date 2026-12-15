# Commands

Every command of `origin-trace` and `origin-trace-keyless`, with its flags. `origin-trace` with no arguments prints the same list, with a description of each command.

| Command | Purpose |
|---|---|
| `origin-trace import intoto <attestation>... -into <graph.json> [-trust trust.json] [-subject-kind K] [-dependency-kind K] [-join-by-uri=false] [-o <out.json>] [-report <r.json>]` | Build or extend a graph from in-toto / SLSA provenance |
| `origin-trace import openlineage <events>... -into <graph.json> [-join-by-uri=false] [-o <out.json>] [-report <r.json>]` | Build or extend a graph from OpenLineage run events |
| `origin-trace import influence <report>... -into <graph.json> [-trust trust.json] [-o <out.json>] [-report <r.json>]` | Add influence measurements to existing edges |
| `origin-trace migrate <graph.json> -o <new.json> [-report <r.json>]` | Write a graph in format `origin-trace/v0` as `origin-trace/v1`, to a new file; say how many artifacts keep joins format v0 made ([format v0](graph-format.md#format-v0)). `-report` writes a report of format `migrate` with the digests of both files, so the [chain of reports](audit.md#import-reports-and-the-graph) goes on |
| `origin-trace validate <graph.json>` | Schema, references, acyclicity, digest consistency |
| `origin-trace verify -g <graph> -trust <trust.json> [-base dir] [-o report.json]` | Re-verify recorded evidence against its source files |
| `origin-trace-keyless verify -g <graph> -trust <trust.json> (-trusted-root <file> \| -tuf) [-base dir] [-o report.json] [-write [-report r.json]]` | Check keyless Sigstore bundles (separate binary); `-write` records the results in the graph, and `-report` writes a report of format `keyless_write` with the graph's digests before and after, so the [chain of reports](audit.md#import-reports-and-the-graph) goes on |
| `origin-trace coverage -g <graph> [-trust trust.json] [-reverify [-base dir]] [-format text\|json] [-o file]` | List what the graph does not back with evidence |
| `origin-trace impact -g <graph> -e <type>:<target> [-mode evidence\|ancestry] [-policy ID] [-trust trust.json [-reverify [-base dir]]] [-format text\|json] [-o file]` | Revocation impact analysis |
| `origin-trace audit -g <graph> -e <type>:<target> [-trust trust.json [-reverify] [-base dir]] [-mode evidence\|ancestry] [-policy ID] [-import-report <r.json>]... [-gaps-k N] [-gaps-exact N] [-format md\|html\|json] [-o file]` | One report for an auditor; with import reports, what the imports left out; with needs-review findings, the [gaps to fill first](audit.md#gaps-to-fill-first) |
| `origin-trace stats -g <graph> [-trust trust.json] [-import-report <r.json>]...` | Counts only, as JSON, to share during a pilot |
| `origin-trace predicate slsa -build-type <uri> -builder <uri> [-dep <uri>[=<alg>:<hex>]]... [-dep-file <path>]... [-dataset-version <table>=<v>]... [-param k=v]... [-started-on t] [-finished-on t] [-follow-symlinks] [-o predicate.json]` | Write the SLSA Provenance v1 predicate for a build (no subject, no signature: sign it with `actions/attest`) |
| `origin-trace facet digest <file>... [-follow-symlinks] [-o facets.json]` | Print the `originTrace_digest` facet of each file, keyed by path |
| `origin-trace dot <graph.json>` | Graphviz export (`\| dot -Tsvg > lineage.svg`) |
| `origin-trace version` | Print the release |

In `impact`, `coverage` and `audit`, `-format` names the output format and `-o` the output file. Before v0.21.0, `-o` named the format and `audit -out` the file; v0.21.0 still accepts them, with a warning.

## Graphs from earlier releases

Releases before v0.22.0 wrote graphs in format `origin-trace/v0`. Every command still reads them, but `import` and `origin-trace-keyless verify -write` refuse to write into one (exit 1). Convert it once to a new file, then import into that file:

```sh
origin-trace migrate graph.json -o graph-v1.json
origin-trace import openlineage events.jsonl -into graph-v1.json
```

`migrate` leaves the old file as it is and prints how many artifacts keep joins format v0 made. Those joins can give other impact statuses than importing the original records again, so when the records are at hand, importing them into a new graph is the safer choice ([format v0](graph-format.md#format-v0)).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 2 | Wrong usage |
| 3 | Something is `affected` or `needs_review` |
| 4 | `verify` found a discrepancy between the graph and its records |

## Input files

Input files are UTF-8 JSON or JSON Lines. A UTF-8 byte order mark at the start is ignored; a UTF-16 file is refused with exit 1 ([file encoding](importing.md#file-encoding)).
