# Coverage

`cleared` only holds within the graph: it means "no influence along any path the graph records". Coverage shows what the graph does not back.

## Coverage: what the graph does not back

`coverage` lists the gaps that limit what an analysis can conclude:

```console
$ origin-trace coverage -g examples/model-lineage/graph.json
coverage: 8 artifacts (7 models, 1 datasets), 7 edges
valid means: stored, not re-verified

declared_only_edges                  2/7  28.6%   edges with only declared evidence, or none
edges_without_valid_signed_evidence  7/7  100.0%  edges with no evidence whose verification is valid
artifacts_without_digest             0/8  0.0%    artifacts with no digest
datasets_without_version             0/1  0.0%    datasets with neither a digest nor a recorded version
models_without_inputs                2/7  28.6%   models with no incoming edge: their inputs are not recorded
models_without_signed_provenance     5/7  71.4%   models with inputs, none backed by signed provenance (execution evidence that is valid)

models_without_inputs:
  M0
  M3
…
```

| Metric | What it means |
|---|---|
| `declared_only_edges` | edges backed only by someone's statement, or by nothing |
| `edges_without_valid_signed_evidence` | edges with no evidence whose `verification` is `valid` (`invalid_signature` never counts) |
| `artifacts_without_digest` | artifacts whose content is not pinned |
| `datasets_without_version` | datasets with neither a digest nor a `version` (for example an OpenLineage table without the version facet): nothing identifies which version was used. A `version` alone is self-reported; such a dataset still appears under `artifacts_without_digest` |
| `models_without_inputs` | models with no incoming edge. This is the clearest sign of missing lineage: nothing revoked upstream can ever reach them in the analysis |
| `models_without_signed_provenance` | models that have inputs, none of them backed by a valid `execution` record |
| `artifacts_joined_by_name` | artifacts joined to an OpenLineage dataset by URI alone (`name_joins`), not by digest: the records name one location, which does not prove they describe the same content ([joining by URI](importing.md#joining-by-uri)) |

The model and dataset metrics look at `kind` = `model` / `dataset` exactly; other kinds are counted separately. "Valid" means the status stored in the graph by default, downgraded for revoked keys with `-trust`, or re-verified from the source records with `-trust -reverify`. `-o json` gives the same report as JSON. `coverage` only reports, and exits `0`.

`impact` points at the same gaps:

- A report on a graph with models that have no recorded inputs starts with a note: `N models have no recorded inputs and cannot be evaluated: …`.
- A `cleared` artifact gets a caveat when **any** path from the revoked source to it crosses a declared-only edge or an artifact without a digest: `note: cleared within an incompletely evidenced graph: …` (`caveat` in JSON). In that case the clearance rests on unbacked parts of the graph.

Neither note changes a status or the exit code.
