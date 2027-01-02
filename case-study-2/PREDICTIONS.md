# Predictions (written before the pipeline exists)

Committed with the [design](DESIGN.md), before any code of the study was written or run. They come from reading the documentation of origin-trace (v0.27.4) and from the row counts of the data. They will not be edited once merged; the report compares them with the results, and any change of plan goes into the Deviations section of the design.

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
- **X.** The list matches no row, so only its own 2 tables change when it is withdrawn. The tool sees that it was read, not that it had no effect. So it also marks the 3 dbt tables and all 10 files. Only an influence measurement, under a policy with an influence trigger, could remove this over-caution.

## Gaps

A gap is about one version of a place. `weather_features.csv` has two versions, one per day, so it gives two gaps. Both would complete the same two export records, so the audit treats them as alternatives and suggests at most one of them.

The audit counts findings, not units. The two days of `weather_features.csv` are two units but one finding, because the graph has one artifact for their place.

| Withdrawn | Filled | Units that go from needs review to affected | Findings the audit counts |
|---|---|---:|---:|
| F1, X | `weather_features.csv` of day 1, alone | 1 | 1 |
| F1, X | `weather_features.csv` of day 2, alone | 1 | 1 |
| F1, X | the audit's suggestion | none made | - |
| F2 | content of `inbox/flights.csv` read by the February load | 13 | 12 |
| F2 | `weather_features.csv` of either day, alone | 0 | 0 |
| F2 | the audit's suggestion: the February load and one `weather_features.csv` | 14 | 13 |
| W | content of `inbox/weather.csv` | 5 | 4 |
| W | `weather_features.csv` of either day, alone | 0 | 0 |
| W | the audit's suggestion: the weather load and one `weather_features.csv` | 7 | 6 |
| P | no gap | - | - |

Gaps that settle nothing on their own and are not in the suggestion are counted by the audit, without a name (`no_leverage`). We expect 1 under F1 (the February load), 1 under F2 and 1 under W (the version of `weather_features.csv` that the suggestion leaves out), and none under X and P.

With every missing facet added at once, 2 units become affected under F1 and under X, 15 under F2 and 9 under W. The audit predicts none of these totals, so they do not test it.

Every prediction the audit makes should hold exactly. Each fill of `weather_features.csv` may also add the version it records as a new finding, which is counted separately. Filling a gap does not reduce over-marking: an import only adds records, so day 1 files under F2 move from needs review to **affected**, although they are not: 4 with the February load alone, and the fifth, the weather model, once day 1 of `weather_features.csv` is filled too. This is the least comfortable result we expect, and the report must say it plainly.

`verify` exits 0 on every graph, and `impact` exits 3 for all five withdrawals.

## No-uri arm

With `-dep-file` predicates, nothing links `weather_features.csv` as exported to the content the weather model was trained on. We expect **7 missed**: the weather models under F1 (2), F2 (1, day 2 only) and W (2), and the two score files under W (2), which are reached only through the weather model. Three over-marked weather models are no longer listed either (day 1 under F2, both days under X), so over-marking goes from 18 to 15. No other unit should change status, so needs review goes from 28 to 18. The gaps of this arm would differ as well, but the audit does not run on it.

## Least certain

- **Files matched by digest alone.** What *derives from* a version of a reached place needs review, but the version itself is not listed. So `weather_features.csv` is found only by its place, and the count with digests alone has 5 misses: 2 under F1, 1 under F2 (day 2) and 2 under W. Three more units are not listed but are not truly affected either.
- **The suggestions.** The totals 14 and 7 (13 and 6 findings) come from reading how the audit picks alternatives, not from a documented example of this shape.
- **A gap that no record can fill.** Under F1, we expect the audit to count the February load, which read `inbox/flights.csv` without saying which content, as a gap that settles nothing. By the manifests it did not read the January file, so no record can fill that gap.
- **Identical bytes.** The control assumes that Postgres, dbt and the regression give the same rows and bytes twice. Sums of floating-point numbers in SQL depend on the order of rows, so the models must aggregate integers, or values rounded to a fixed number of decimals.
