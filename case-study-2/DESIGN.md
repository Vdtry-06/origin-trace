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

**Steps with nothing to work on.** Exports, models and scores of the day before are removed before a day starts, so no step can read an old file. An export of an empty table writes the header only. Training on no rows writes no model, and `score` writes no file unless it has both models. Every other step still runs, and so does the next day.

**Training** is a linear regression of the arrival delay, one on plane features (age, seats) and one on weather features (wind, visibility, precipitation). `score` writes the two predictions side by side for a fixed list of inputs. All of it is standard-library Python on sorted rows, so that two runs on one machine give the same bytes. The accuracy of the models does not matter here and is not reported as a result.

**Postgres, not DuckDB.** The end-to-end stack runs on Postgres, so nothing new has to be locked.

## Data

`nycflights13` 0.0.3 from PyPI, licence CC0 as its metadata states. The archive is used as data and is never installed.

- File: `nycflights13-0.0.3.tar.gz`, 8,717,407 bytes.
- sha256, as published by PyPI: `d9ef2f5cf1bebca7e30b4daf69dcd7a8fd71f25b7196f5dc489879ad7e3e8a37`. The download stops if it differs.
- Used: the flights of January (27,004 rows) and February (24,951 rows) 2013, all planes (3,322) and all weather rows (26,115).

The exclusion list is **constructed**: 20 tail numbers that occur nowhere in the data. It stands for a list that is read and changes nothing. It is committed as `case-study-2/exclusions.csv`.

## Records

| Step | Recorded by | Digest facet on its files |
|---|---|---|
| receive (archive to `inbox/`); not recorded for the exclusion list | a producer written for the study | on everything |
| load, January flights, planes, exclusions | the same producer | yes |
| load, **February flights** and **weather** | the same producer | **no, on purpose** |
| landing to raw | Airflow's OpenLineage provider | tables only |
| dbt models | `dbt-ol` | tables only |
| export of `plane_features.csv` | the producer | yes |
| export of **`weather_features.csv`** | the producer | **no, on purpose** |
| train | a signed SLSA predicate (Ed25519 test key, generated in memory) | input and output by digest, the input with its `file:` uri |
| score | the producer | yes |

Each table or file is written by a run of its own, because import links every input of a run to every output of that run.

**No step may have one artifact at both ends.** Such a step is kept in `left_out_edges`, and the audit then ranks no gap of the graph. This is why the exclusion list, which is copied unchanged from a committed file, has no receive record, and why the February load does not list `landing.flights` as an input. Whether Airflow's provider reports such a step for the rebuild of `raw.*` is checked in step 2 by reading its events. If it does, the rebuild is written in another way.

**Signing comes after the run.** The predicates are made and signed in a second job, from the files of the original run, for both arms in one process with one test key. The pipeline job therefore needs no origin-trace binary.

The three missing facets are the gaps the study needs. They were placed by the author, and a real pipeline may have others.

**The uri in the signed predicate matters.** It is written with `predicate slsa -dep file:///...=sha256:...`. `-dep-file` records a file name and a digest, but no uri. Nothing would then link the signed input to the export step that recorded only a path. The study runs `impact` a second time with `-dep-file` predicates. This is the **no-uri arm**: its result is reported next to the main one, and it is expected to miss outputs. It does not decide the answer to question 1. The audit and the fills run on the main arm only.

## Ground truth

The ground truth does not use origin-trace, its graph, or any max-min or gap code. `groundtruth.py` runs in the pipeline job, which has no origin-trace binary, and a test fails if it imports from outside the standard library or opens a graph or event file.

**Units.** There are 21: the 11 tables (4 landing, 4 raw, 3 dbt) and 10 files (5 per day: two exports, two models, one score file). A table is judged at the end of both days. A file is judged for its own day.

**Withdrawals.** Each one runs both days again with that delivery empty (header only), on the same machine as the original run and the control, and without writing records:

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

The pipeline writes the manifest at each step: the sha256 of the output, the sha256 of each input file, and for each delivery the number of rows used and one hash over their sorted row hashes. A row used only to drop others counts as used if it dropped at least one. For tables, which Airflow and dbt write, the study computes this after each step, with a query of its own that joins the output to the delivered rows. An export has the deliveries of its table, and a model or score file has those of its input files. The two criteria are also reported separately, with every unit on which they differ.

**Failed steps.** A run (the original, the control or a withdrawal) counts only if every step of both days ends successfully. Training on no rows and `score` without both models end successfully and write no file. If a step fails, a file it did not write would look affected, and a table it did not rebuild would look unchanged. Such a run is invalid until the cause is fixed, and the fix is listed under deviations.

**Control.** The pipeline also runs again with nothing withdrawn. Every unit must have the same hash as in the original run. If not, the study is invalid until the cause is fixed, and the fix is listed under deviations.

## Analysis

All records go into one graph, with the trust file of the test key. For each withdrawal, `impact` and `audit` run on `dataset_right_revoked:sha256:<digest of the delivery>`, with the default policy and the default `-gaps-k 3`. The tool is built from the frozen commit.

**Matching units to findings.** The digests come from the manifests, never from the tool's output. A table matches the artifact of its name. A file matches the artifact with its digest, or the artifact whose ID is the place it was written to, and never another version of that place. It takes the stronger status of the two, because a reader of the report would look for either. The report names every unit found only by its place. We expect these to be the two `weather_features.csv`, which share one place, so the tool cannot tell their days apart. A file that matches nothing counts as missed. The count with digests alone is reported as well.

**Filling gaps.** For each gap the audit ranks, the record its action asks for is made from the manifest: the original event again, same run, with the digest facet added. It is imported into a copy of the graph, and `impact` runs again. This is done for each gap alone, and for the set the audit suggests, if it suggests one.

- A gap is about one version of a place, and its action can name several runs. Only the event of the run that wrote or read **that version**, according to the manifests, is imported again. If no run did, the gap is not filled, and the report lists it with this reason.
- The audit counts the gaps that settle nothing on their own (`no_leverage`) without naming them, unless the suggestion includes them. The ones to fill are therefore fixed here: under F2 and under W, the version of `weather_features.csv` that the suggestion leaves out. If there is no suggestion, or it names neither version or both, that is a wrong prediction, and each version the audit does not name is filled. The prediction is that no earlier finding changes. Under F1 we expect the one counted gap to be the February load, which has no record to fill it. If the audit counts another number than [PREDICTIONS.md](PREDICTIONS.md) says, that is a wrong prediction, and no gap other than those fixed here is filled for it.
- A gap under `not_ranked` carries no prediction. It is listed with the audit's reason and not scored.
- Last, every missing facet is added at once. The audit gives no number for this, so it is reported but not scored.

## Metrics and failure

Fixed here, before measuring:

| Metric | Question | Meaning | Failure |
|---|---|---|---|
| missed affected | 1 | truly affected, and not `affected` or `needs_review` | **any** |
| wrong cleared | 1 | truly affected and `cleared` (also counted as missed) | **any** |
| gap prediction hits | 2 | see below | **any miss** |
| `verify` | 1 before any fill, 2 after one | exit code on the graph | **not 0** |
| needs_review count | - | units the tool leaves to a person | none, reported |
| over-marked | - | not truly affected, but `affected` or `needs_review` | none, reported with its cause |

**A hit** is judged on the findings of the report, not on units, and only on findings that were there before the fill:

- **One gap:** the findings that went from `needs_review` to `affected` are exactly the ones the gap lists, and no other finding changed status. A gap counted under `no_leverage` lists nothing, so any change of status is a miss.
- **The suggestion:** it gives a number and no list of findings. The number of findings that went from `needs_review` to `affected` equals its `settles`, and no finding changed status in any other way.

The failure column applies to the **main arm**, with files matched by digest or place. Misses of the no-uri arm, and of the count with digests alone, are stated in the summary of the report but do not decide the answer.

- **New findings after a fill.** The version that a fill records can itself become a finding. It was not one before, so it is counted and reported separately.
- **Question 2 not answered.** If `left_out_edges` is not empty, or the audit ranks no gap for at least one of F1, F2, W and X, the report says that question 2 was not answered. It does not say that the predictions held. A failure comes first: if any fill is a miss, or `verify` is not 0 after one, the answer to question 2 is no, whatever else is missing.
- **Wrong predictions.** A count that differs from [PREDICTIONS.md](PREDICTIONS.md) is listed as a wrong prediction. It is a failure of the tool only if the table above says so.

One failure is enough for the study to report that the answer to the question in that row is no. A failure caused by a bug is reported as a failure first. The bug is then fixed in a pull request of its own, and both results stay in the report. A bug that could be used against untrusted input goes through a private advisory instead, before anything is published.

Precision is a count over 105 pairs (21 units, 5 withdrawals) that depend on each other. It gets no confidence interval and no claim beyond this pipeline.

## Order of work

1. This page and the predictions are reviewed and merged.
2. The pipeline, the ground truth and the analysis are written and tested on the **March and April** flights. Until the code is frozen, `impact` and `audit` are not run on any graph of this pipeline; the analysis code is tested on the graphs in `examples/`.
3. The code is frozen in a commit. The measurement runs once on that commit, on a GitHub Actions runner, in a workflow started by hand.
4. `evaluate.py` writes `docs/case-study-2.md` from the committed results. With `--check`, CI rebuilds the graph from the committed records, runs every analysis and fill again, and fails on any difference. CI does not repeat the ground truth, as in case study 1. The report names the version that was measured. If a later version gives other results, they are added in a section of their own, and the measured ones stay.

After step 1, the predictions are not edited. This page changes only by adding to a **Deviations** section, with the date and the reason.

All Python stays in `case-study-2/`. The Go module gets no new dependency. The data rows are not committed; the events, attestations, manifests and hashes are.

## Limits

- One small pipeline on example-scale data, on one machine. It is not a pilot, and no real user took part.
- The same author wrote the pipeline, the producer for four of the seven kinds of step, the signed attestation of a fifth, and the tool. Only the Airflow and dbt records come from integrations the author did not write.
- The gaps and the exclusion list were placed on purpose. The study does not say how often they occur in practice.
- Nothing can be `cleared` in this study: no influence is measured, and the default policy has a `use` trigger. The "wrong cleared" metric cannot fail here and is not evidence. A miss can only be an output that the tool does not list.
- The ground truth shares no code with the tool, but it has the same author and one assumption in common: a model uses everything that its input file was built from.
- The ground truth says what changes in this pipeline. It is not a legal judgement on what a withdrawal requires.
- Lineage that no step recorded is outside the question, except for the no-uri arm, which shows one such case.

## Deviations

- **2027-01-02, before any measurement.** Rules for cases the text above leaves open:
  - Question 2 is also "not answered" when the audit ranks gaps for one of F1, F2, W and X but none of them can be filled, because then no prediction was tested there. A ranked gap that cannot be filled is listed with the reason.
  - A version of `weather_features.csv` that the audit lists under `not_ranked` is not filled: such a gap carries no prediction.
  - Each attestation is a file of its own, and the public key is kept as `public-key.pem`. The analysis writes the trust file from it.
  - An error of the tool does not stop the measurement. It is kept with its message and counts as a failure: of question 1 if, in the main arm, the import or `impact` fails, or the graph lacks the edge of a training step, its valid signature, the link from the weather file a model was trained on to its place, or a delivery; of question 2 if the audit, or the import, `impact` or `verify` of a fill, fails. An `audit` that exits 4 has not failed: its report is complete, and the code repeats what `verify` found, which is scored by itself. After a failed `impact`, every truly affected unit counts as missed. The audit is not run then, so question 2 fails as well. Errors of the no-uri arm are reported and decide nothing. If the audit fails, the versions of `weather_features.csv` it does not name are not filled, because it named nothing. A crash of the study's own code, or a command line the tool refuses as wrong usage (exit 2), gives no result; it is listed here with its fix.
  - `left_out_edges` must be empty after every fill as well. If it is not, question 2 is "not answered", unless there is a failure.
  - If some ranked gaps can be filled and others cannot, a "yes" to question 2 says how many predictions were not tested.
  - The report gives a cause only for the over-marked units the predictions foresaw. Any other is listed as having no cause foreseen.
  - The first paragraph of this page was true when it was written. The pipeline has been built since (#217); nothing has been measured.
