# all-gaps-alternatives

Seed 97 of the harness of a review of v0.26.0 (OpenLineage events and one signed attestation, generated, then imported with `origin-trace import`). Used by `TestAllGapsTakesTheBetterAlternative`.

- `graph.json`: the graph after import, with policy `p` (trigger `use`, execution and integrity evidence) on `s3://raw/d.csv` (`sha256:137907098219`).
- `b-a1.intoto.jsonl`: the signed attestation of run 2, which `audit` reads again; `trust.json` trusts its key `ci`.
- `suggestion.jsonl`: the events that fill the three gaps of the suggestion as their actions say: run 01 wrote `app.public.t1` at `sha256:708ce64b3b77`, run 03 read `o2.parquet` at `sha256:b2f330030d1f`, and run 06 completed.

Run 01 wrote one version of `t1`, so its two `version_unknown` gaps are alternatives. In v0.26.0, `all_gaps` kept the other version and settled 2; with this version, the three gaps settle 3.
