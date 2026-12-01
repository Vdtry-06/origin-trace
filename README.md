# origin-trace

[![CI](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml/badge.svg)](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vdtry-06/origin-trace)](https://github.com/Vdtry-06/origin-trace/releases/latest)
[![License](https://img.shields.io/github/license/Vdtry-06/origin-trace)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Vdtry-06/origin-trace)](go.mod)

**Evidence-typed lineage and revocation impact analysis for AI artifacts.**

## The problem

When a dataset's usage right is withdrawn, someone has to decide which models must be retrained, unlearned or re-reviewed, and on what evidence. Lineage tools usually answer by walking ancestry, so every descendant is flagged. That flags models that only *read* the data, and it does not say *why* a model is flagged. origin-trace attaches typed evidence to every derivation edge (`declared`, `integrity`, `execution`, `influence`) and tells you, per policy, what is `affected`, what `needs_review` and what is `cleared`, with the path and evidence behind each result.

```mermaid
flowchart LR
    D["D · dataset (revoked)"]
    M0["M0 · base model"]
    M1["M1"]
    M2["M2"]
    M3["M3"]
    M4["M4"]
    M6["M6"]
    M7["M7 · partner model"]
    D -->|trained_on| M1
    M0 -->|fine_tuned_from| M1
    M1 -->|merged_from| M2
    M3 -. merged_from .-> M2
    M2 -->|distilled_from| M4
    D -->|read_during_preprocessing| M6
    D -. trained_on .-> M7
    classDef source fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a
    classDef affected fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    classDef review fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef cleared fill:#dcfce7,stroke:#15803d,color:#14532d
    classDef unknown fill:#f3f4f6,stroke:#6b7280,color:#374151
    class D source
    class M1 affected
    class M2,M4,M7 review
    class M6 cleared
    class M0,M3 unknown
```

*[`examples/model-lineage`](examples/model-lineage/graph.json) under the consent policy `consent-D`. Colours: red = `affected`, amber = `needs_review`, green = `cleared`, blue = the revoked dataset, grey = no recorded inputs. Dashed edges carry only `declared` evidence.*

## Install

Download a binary for Linux, macOS or Windows (amd64, arm64) from the [latest release](https://github.com/Vdtry-06/origin-trace/releases/latest). Each binary has a SHA-256 checksum and signed SLSA build provenance; see [verifying a release binary](docs/verification.md#verifying-a-release-binary). Or build from source (Go 1.24.7+, standard library only):

```sh
go install github.com/Vdtry-06/origin-trace/cmd/origin-trace@latest
```

## Quickstart

```console
$ origin-trace validate examples/model-lineage/graph.json
ok: 8 artifacts, 7 edges, 2 policies

$ origin-trace impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D -policy consent-D
note:  2 models have no recorded inputs and cannot be evaluated: M0, M3
policy consent-D (trigger=influence, threshold=0.05)  affected=1 needs_review=3 cleared=1
  AFFECTED      M1  influence 0.31 >= threshold 0.05
  NEEDS_REVIEW  M7  evidence [declared] not accepted by policy
  CLEARED       M6  influence 0 + margin 0.02 < threshold 0.05 (unverified)
  …

$ origin-trace coverage -g examples/model-lineage/graph.json
declared_only_edges                  2/7  28.6%   edges with only declared evidence, or none
models_without_inputs                2/7  28.6%   models with no incoming edge: their inputs are not recorded
…
```

Exit code `3` means the event affects something; `4` means `verify` found a discrepancy. Both work as CI gates. The [worked example](docs/propagation.md#worked-example) explains every line.

## Features

| Feature | What it does | Docs |
|---|---|---|
| Impact analysis | Propagates a revocation through typed evidence under `use` or `influence` policies, with an ancestry baseline for comparison | [propagation](docs/propagation.md) |
| Import in-toto / SLSA | Builds the graph from SLSA Provenance v1, bare or in DSSE envelopes, `.intoto.jsonl` bundles | [importing](docs/importing.md#importing-in-toto--slsa-provenance) |
| Import OpenLineage | Adds data-pipeline lineage from RunEvents (Airflow, Spark, dbt…), merged per run | [importing](docs/importing.md#importing-openlineage) |
| Import influence | Adds measured influence (ablation, attribution) to existing edges, bare or signed | [importing](docs/importing.md#importing-influence-measurements) |
| Signature verification | Checks DSSE signatures (ECDSA P-256, Ed25519) against a trust root you control | [verification](docs/verification.md#verifying-signatures) |
| `verify` | Re-checks recorded evidence against its source records, so edits to `graph.json` show up | [verification](docs/verification.md#re-verifying-recorded-evidence) |
| `coverage` | Lists what the graph does not back: declared-only edges, missing digests, models without recorded inputs | [coverage](docs/coverage.md) |
| Benchmark | Compares evidence-typed analysis with ancestry on synthetic graphs, including where it loses | [benchmark](docs/benchmark.md) |
| Case study | Checks the tool on a real Fashion-MNIST pipeline against re-training ground truth | [case study](docs/case-study.md) |

## Commands

| Command | Purpose |
|---|---|
| `origin-trace validate <graph.json>` | Schema, references, acyclicity, digest consistency |
| `origin-trace impact -g <graph> -e <type>:<target> [-mode evidence\|ancestry] [-policy ID] [-trust trust.json] [-o text\|json]` | Revocation impact analysis |
| `origin-trace import intoto <attestation>... -into <graph.json> [-trust trust.json] [-o <out.json>]` | Build or extend a graph from in-toto / SLSA provenance |
| `origin-trace import openlineage <events>... -into <graph.json> [-o <out.json>]` | Build or extend a graph from OpenLineage run events |
| `origin-trace import influence <report>... -into <graph.json> [-trust trust.json] [-o <out.json>]` | Add influence measurements to existing edges |
| `origin-trace verify -g <graph> -trust <trust.json> [-base dir] [-o report.json]` | Re-verify recorded evidence against its source files |
| `origin-trace coverage -g <graph> [-trust trust.json] [-reverify [-base dir]] [-o text\|json]` | List what the graph does not back with evidence |
| `origin-trace dot <graph.json>` | Graphviz export (`\| dot -Tsvg > lineage.svg`) |

## What it is, and what it is not

- **An integration layer, not a new standard.** It reads existing formats (in-toto / SLSA, DSSE, OpenLineage) and borrows concepts from W3C PROV and ODRL. It does not define a provenance standard of its own.
- **`cleared` only holds within the graph.** It means "no influence along any path the graph records". Missing lineage cannot be seen; run [`coverage`](docs/coverage.md) before relying on a clearance.
- **It tells you what needs action and why; it does not act.** It does not retrain, unlearn or delete anything.
- **On a real pipeline, per-edge influence cleared only the eval-only case.** In the [case study](docs/case-study.md), the evidence cleared the app for the evaluation-only source and nothing else. Every other wrong call came from influence not composing edge by edge.
- **It does not establish safe influence-based clearances across multi-step pipelines.** A `cleared` status reached through several steps rests on per-edge measurements, which do not compose. The cheaper alternatives tried in [RFC 0001](docs/rfc/0001-dev-results.md) could not clear more pairs safely than the per-edge analysis.
- **It does not beat ancestry everywhere.** On synthetic data it helps only with dense, low-noise measurements, and most of the saving becomes manual review. See [evidence vs. ancestry](docs/propagation.md#evidence-vs-ancestry) and the benchmark's *Limitations*.
- **It verifies raw public keys only.** It does **not** check X.509 certificate chains, Sigstore (Fulcio / Rekor) or trusted timestamps.

## Documentation

- [Graph format](docs/graph-format.md): every field of `graph.json` and its validation rules
- [Importing](docs/importing.md): in-toto / SLSA, OpenLineage, influence reports
- [Verification](docs/verification.md): signatures, trust roots, `verify`, release binaries
- [Coverage](docs/coverage.md) and [propagation](docs/propagation.md): what results mean, and their limits
- [Case study](docs/case-study.md): a real (small) ML pipeline with re-training as ground truth
- [Benchmark](docs/benchmark.md), [examples](examples), [contributing](CONTRIBUTING.md), [security](SECURITY.md)

## Roadmap

- [x] Import in-toto / SLSA Provenance v1 (statements, DSSE envelopes, `.intoto.jsonl` bundles)
- [x] Import OpenLineage RunEvents (merged per run, COMPLETE runs only); match in-toto artifacts through the `originTrace_digest` facet
- [x] Import influence reports (bare or signed); `influence_methods` on policies
- [x] Verify DSSE signatures against a trust root (ECDSA P-256, Ed25519); `require_verified` policies
- [x] Re-verify recorded evidence from its source attestation or report (`verify`, `impact -reverify`)
- [x] Coverage report of evidence gaps; caveats on `cleared` and a note on models without recorded inputs
- [x] Synthetic benchmark vs. the ancestry baseline ([docs/benchmark.md](docs/benchmark.md))
- [ ] Versioned OpenLineage dataset IDs (`namespace/name@version`); use `columnLineage` to annotate edges
- [ ] Influence across several hops (e.g. dataset → distilled model)
- [ ] X.509 / Sigstore (Fulcio, Rekor) verification and trusted timestamps
- [ ] ODRL import for policy expression; multi-policy combination and conflict reporting
- [ ] C2PA manifest ingest (ingredients → edges)
- [x] Case study on a real (small) ML pipeline with retraining as ground truth ([docs/case-study.md](docs/case-study.md))
- [ ] Case study on an enterprise-scale pipeline

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party attribution.
