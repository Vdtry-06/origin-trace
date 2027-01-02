# Predictions (written before the pipeline exists)

Committed with the [design](DESIGN.md), before any code of the study was written or run. They come from reading the documentation of origin-trace (v0.27.4) and from the row counts of the data. They will not be edited after the review; the report compares them with the results.

Counts are over the 21 units of the design: 11 tables and 10 files. "Affected" and "needs review" are the tool's statuses, with a file matched by its digest or its place.

## Main arm

| Withdrawn | Truly affected | Tool: affected | Tool: needs review | Over-marked | Missed |
|---|---:|---:|---:|---:|---:|
| F1 January flights | 15 | 13 | 2 | 0 | 0 |
| F2 February flights | 10 | 0 | 15 | 5 | 0 |
| P planes | 9 | 9 | 0 | 0 | 0 |
| W weather | 9 | 0 | 9 | 0 | 0 |
| X exclusions | 2 | 13 | 2 | 13 | 0 |
| **Total** (of 105) | **45** | **35** | **28** | **18** | **0** |

Why:

- **F1.** January reaches everything built from flights: 5 tables, and all 10 files, since day 2 appends to January. Its load has a digest, so the path is certain up to `weather_features.csv`. That export names only a path, so the two weather models are needs review. `scores.csv` is affected through the plane model.
- **F2.** Only day 2 can contain February, so the 5 files of day 1 are not truly affected. Its load names `inbox/flights.csv` without saying which content it read, so nothing after it is certain. The tables have no versions, so the tool cannot separate the days and marks the 5 day 1 files too.
- **P.** Every record on the path has a digest: 3 tables and 6 files, all certain.
- **W.** The load has no digest, so the 3 tables and 6 files are all needs review.
- **X.** The list matches no row, so only its own 2 tables change when it is withdrawn. The tool sees that it was read, not that it had no effect. So it also marks the 3 dbt tables and all 10 files. Only an influence measurement could remove this over-caution.

## Gaps

| Withdrawn | Gap filled | Units that become affected |
|---|---|---:|
| F1, X | content of `weather_features.csv` | 2 |
| F2 | content of `inbox/flights.csv` read by the February load | 13 |
| F2 | content of `weather_features.csv`, alone | 0 |
| F2 | both | 15 |
| W | content of `inbox/weather.csv` | 5 |
| W | content of `weather_features.csv`, alone | 0 |
| W | both | 9 |
| P | no gap | - |

Every prediction the audit makes should hold exactly. Filling a gap does not reduce over-marking: an import only adds records, so the 5 day 1 files under F2 move from needs review to **affected**, although they are not. This is the least comfortable result we expect, and the report must say it plainly.

`verify` exits 0 on every graph, and `impact` exits 3 for all five withdrawals.

## No-uri arm

With `-dep-file` predicates, nothing links `weather_features.csv` as exported to the content the weather model was trained on. We expect **10 missed**: the two weather models under F1, F2, W and X (8), and the two score files under W (2), which are reached only through the weather model. Nothing else should change.

## Least certain

- **Files matched by digest alone.** The documentation says that what *derives from* a version of a reached place needs review. It does not say that the version itself is listed. If it is not, `weather_features.csv` is found only by its place, and the count with digests alone has up to 8 misses (2 days, under F1, F2, W and X).
- **One gap or two for `weather_features.csv`.** Both days wrote that path. The audit may ask for both records in one gap, or rank one gap per run. The totals above are for both records.
- **Repeated events.** A fill imports an event of a run again, now with a digest. We expect the version to be added next to the place, without a warning about two versions.
- **Identical bytes.** The control assumes that Postgres, dbt and the regression give the same rows and bytes twice. Sums of floating-point numbers in SQL depend on the order of rows, so the models must aggregate integers, or values rounded to a fixed number of decimals.
