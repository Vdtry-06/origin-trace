# Case study 2: design

Written and reviewed before the pipeline is run and before anything is measured. The expected results are in [PREDICTIONS.md](PREDICTIONS.md). Nothing here has been built yet.

## Question

[Case study 1](../docs/case-study.md) tests influence measurements. It does not test what the tool does with places and versions, a version nobody recorded, or the ranking of gaps. This study asks, on a small pipeline run by real tools:

1. When a source is withdrawn, is every truly affected output reported as `affected` or `needs_review`? It must never be `cleared`, and never be left out.
2. When the record a gap names is added, does the next run settle exactly the findings the gap listed?

## Pipeline

It reuses the stack of the [end-to-end test](../e2e/README.md): Airflow and dbt on Postgres, with their own OpenLineage integrations and the same locked versions.

```
inbox/flights.csv --[load]--> landing.flights --[Airflow]--> raw.flights --[dbt]--> stg_flights
inbox/exclusions.csv -> landing.exclusions -> raw.exclusions --------------[dbt]--^
inbox/planes.csv  -> landing.planes  -> raw.planes  --[dbt, with stg_flights]--> plane_features
inbox/weather.csv -> landing.weather -> raw.weather --[dbt, with stg_flights]--> weather_features

plane_features   --[export]--> plane_features.csv   --[train, signed]--> plane.model   --+
weather_features --[export]--> weather_features.csv --[train, signed]--> weather.model --+--[score]--> scores.csv
```

The pipeline runs twice, as two days would:

- **Day 1** receives the January flights, the planes, the weather and the exclusion list, then runs every step.
- **Day 2** receives the February flights **at the same path**, `inbox/flights.csv`. It appends them to `landing.flights`, and runs every later step again. Exports, models and scores go to the same paths as on day 1.

`raw.*` tables and dbt models are rebuilt on each day. The run keeps a copy of every file of each day outside the recorded paths.

**Training** is a linear regression of the arrival delay, one on plane features (age, seats) and one on weather features (wind, visibility, precipitation). `score` writes the two predictions side by side for a fixed list of inputs. All of it is standard-library Python on sorted rows, so that two runs on one machine give the same bytes. The accuracy of the models does not matter here and is not reported as a result.

**Postgres, not DuckDB.** The end-to-end stack runs on Postgres, so nothing new has to be locked. Postgres tables are also the only warehouse tables origin-trace joins by name.

## Data

`nycflights13` 0.0.3 from PyPI, licence CC0 as its metadata states. The archive is used as data and is never installed.

- File: `nycflights13-0.0.3.tar.gz`, 8,717,407 bytes.
- sha256, as published by PyPI: `d9ef2f5cf1bebca7e30b4daf69dcd7a8fd71f25b7196f5dc489879ad7e3e8a37`. The download stops if it differs.
- Used: the flights of January (27,004 rows) and February (24,951 rows) 2013, all planes (3,322) and all weather rows (26,115).

The exclusion list is **constructed**: 20 tail numbers that occur nowhere in the data. It stands for a list that is read and changes nothing. It is committed as `case-study-2/exclusions.csv`.

## Records

| Step | Recorded by | Digest facet on its files |
|---|---|---|
| receive (archive or committed file to `inbox/`) | a producer written for the study | on everything |
| load, January flights, planes, exclusions | the same producer | yes |
| load, **February flights** and **weather** | the same producer | **no, on purpose** |
| landing to raw | Airflow's OpenLineage provider | tables only |
| dbt models | `dbt-ol` | tables only |
| export of `plane_features.csv` | the producer | yes |
| export of **`weather_features.csv`** | the producer | **no, on purpose** |
| train | a signed SLSA predicate (Ed25519 test key, generated in memory) | input and output by digest, the input with its `file:` uri |
| score | the producer | yes |

The three missing facets are the gaps the study needs. They were placed by the author, and a real pipeline may have others.

**The uri in the signed predicate matters.** It is written with `predicate slsa -dep file:///...=sha256:...`. `-dep-file` records a file name and a digest, but no uri. Nothing would then link the signed input to the export step that recorded only a path. The study runs the analysis a second time with `-dep-file` predicates. This is the **no-uri arm**: its result is reported next to the main one, and it is expected to miss outputs.

## Ground truth

The ground truth does not use origin-trace, its graph, or any max-min or gap code. `groundtruth.py` runs in a job that has no origin-trace binary, and a test fails if it imports from outside the standard library or opens a graph or event file.

**Units.** There are 21: the 11 tables (4 landing, 4 raw, 3 dbt) and 10 files (5 per day: two exports, two models, one score file). A table is judged at the end of both days. A file is judged for its own day.

**Withdrawals.** Each one runs both days again with that delivery empty (header only):

| Name | Withdrawn delivery |
|---|---|
| F1 | January flights |
| F2 | February flights |
| P | planes |
| W | weather |
| X | exclusions |

A unit is **truly affected** by a withdrawal when at least one of these holds:

- **its content changes**: the sha256 of the file, or of the table's rows in sorted order, differs from the original run, or the unit is no longer produced;
- **its manifest names the source**: at least one row of the withdrawn delivery went into it.

The pipeline writes the manifest at each step: the sha256 of the output, the sha256 of each input file, and for each delivery the number of rows used and one hash over their sorted row hashes. A row used only to drop others counts as used if it dropped at least one. The two criteria are also reported separately, with every unit on which they differ.

**Control.** The pipeline also runs again with nothing withdrawn. Every unit must have the same hash as in the original run. If not, the study is invalid until the cause is fixed, and the fix is listed under deviations.

## Analysis

All records go into one graph, with the trust file of the test key. For each withdrawal, `impact` and `audit` run on `dataset_right_revoked:sha256:<digest of the delivery>`, with the default policy.

**Matching units to findings.** The digests come from the manifests, never from the tool's output. A table matches the artifact of its name. A file matches the artifact with its digest or the place it was written to, and takes the stronger status of the two, because a reader of the report would look for either. A file that matches nothing counts as missed. The count with digests alone is reported as well.

**Filling gaps.** For each gap the audit ranks, the record its action asks for is made from the manifest: the original event again, same run, with the digest facet added. It is imported into a copy of the graph, and `impact` runs again. This is done for each gap alone, and for the set the audit suggests.

## Metrics and failure

Fixed here, before measuring:

| Metric | Meaning | Failure |
|---|---|---|
| missed affected | truly affected, and not `affected` or `needs_review` | **any** |
| wrong cleared | truly affected and `cleared` (also counted as missed) | **any** |
| gap prediction hits | after the fill, the findings that became `affected` are exactly those the gap listed, and no other finding changed | **any miss** |
| `verify` | exit code on the graph, before and after each fill | **not 0** |
| needs_review count | units the tool leaves to a person | none, reported |
| over-marked | not truly affected, but `affected` or `needs_review` | none, reported with its cause |

One failure is enough for the study to report that the answer to its question is no. A failure caused by a bug is reported as a failure first. The bug is then fixed in a pull request of its own, and both results stay in the report. A bug that could be used against untrusted input goes through a private advisory instead, before anything is published.

Precision is a count over 105 pairs (21 units, 5 withdrawals) that depend on each other. It gets no confidence interval and no claim beyond this pipeline.

## Order of work

1. This page and the predictions are reviewed and merged.
2. The pipeline, the ground truth and the analysis are written and tested on the **March and April** flights. Until the code is frozen, `impact` and `audit` are not run on any graph of this pipeline; the analysis code is tested on the graphs in `examples/`.
3. The code is frozen in a commit. The measurement runs once on that commit, on a GitHub Actions runner, in a workflow started by hand.
4. `evaluate.py` writes `docs/case-study-2.md` from the committed results. With `--check`, CI rebuilds the graph from the committed records, runs every analysis and fill again, and fails on any difference. CI does not repeat the ground truth, as in case study 1.

After step 1, this page and the predictions change only by adding to a **Deviations** section, with the date and the reason.

All Python stays in `case-study-2/`. The Go module gets no new dependency. The data rows are not committed; the events, attestations, manifests and hashes are.

## Limits

- One small pipeline on example-scale data, on one machine. It is not a pilot, and no real user took part.
- The same author wrote the pipeline, the producer for five of the seven kinds of step, and the tool. Only the Airflow and dbt records come from integrations the author did not write.
- The gaps and the exclusion list were placed on purpose. The study does not say how often they occur in practice.
- The ground truth says what changes in this pipeline. It is not a legal judgement on what a withdrawal requires.
- Lineage that no step recorded is outside the question, except for the no-uri arm, which shows one such case.
