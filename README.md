# origin-trace

[![CI](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml/badge.svg)](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vdtry-06/origin-trace)](https://github.com/Vdtry-06/origin-trace/releases/latest)
[![License](https://img.shields.io/github/license/Vdtry-06/origin-trace)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Vdtry-06/origin-trace)](go.mod)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Vdtry-06/origin-trace/badge)](https://scorecard.dev/viewer/?uri=github.com/Vdtry-06/origin-trace)

**Your right to use a dataset is withdrawn. Which models used it, through which steps, and how sure can you be?**

That question is hard to answer. The records are scattered: the data pipeline logs one part, the build system another, and nobody joins them. An audit that misses a path looks exactly like an audit that found everything.

origin-trace answers it from the records you already have. For an event such as a withdrawn dataset, it tells you:

- **affected**: what derives from the dataset, by a path the records support;
- **needs review**: what may derive from it, where the records cannot say for sure;
- **gaps**: what the records do not show, so you know where the answer could be incomplete.

Each result comes with its path and the evidence on every step: whether a record is signed, whether the signature checks out, and whether it names the data by its exact content or only by name.

```mermaid
flowchart LR
    PG[("Postgres · photo_uploads (withdrawn)")]
    S3["S3 export"]
    DS[("photos-clean-v1.tar · dataset")]
    M["vit-ft-photos · model"]
    PG -. "OpenLineage run (unsigned)" .-> S3
    S3 -->|"in-toto, signed ci-runner-2026"| DS
    DS -->|"in-toto, signed gpu-runner-2026"| M
    classDef source fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a
    classDef affected fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class PG source
    class S3,DS,M affected
```

*[`examples/openlineage`](examples/openlineage/README.md): an Airflow export from Postgres feeds a signed preprocessing and training build. Red = affected by the withdrawal. The dashed step rests only on an unsigned pipeline event; the audit report says so, and says that the Postgres table has no digest that would identify the version withdrawn.*

## How it works

```mermaid
flowchart LR
    subgraph yours["Records your systems already produce"]
        OL["OpenLineage events<br/>Airflow · Spark · dbt"]
        AT["in-toto / SLSA attestations<br/>signed by your builds"]
        TR["trust.json<br/>keys and identities you trust"]
    end
    OL -->|import openlineage| G[("graph.json<br/>artifacts · edges · evidence")]
    AT -->|import intoto| G
    TR -.->|signature checks| G
    G --> V["verify<br/>does the graph match its records?"]
    G --> C["coverage<br/>where is evidence missing?"]
    EV["event<br/>e.g. dataset_right_revoked"] --> I["impact<br/>follows the evidence on each step"]
    G --> I
    V --> R["audit report · md / html / json<br/>affected · needs review · gaps<br/>exit code for CI"]
    C --> R
    I --> R
```

origin-trace reads these records; it does not collect them. Each result names the evidence it rests on.

It reads two kinds of records. Data pipelines (Airflow, Spark, dbt) report what each run read and wrote as [OpenLineage](https://openlineage.io) events. Builds and training jobs can sign what they used as [in-toto / SLSA](https://slsa.dev) attestations. origin-trace joins both into one graph, matching files by their digest (a hash of the content). Then:

- `verify` checks every recorded claim against its signed source record;
- `coverage` lists what the graph does not back with evidence;
- `audit` writes one report for an event, in Markdown, HTML or JSON.

## Status

origin-trace is before 1.0. Commands and output can still change; every change in behavior is listed in the release notes. The project is looking for teams to run a pilot on a real pipeline: see [Discussions #77](https://github.com/Vdtry-06/origin-trace/discussions/77) and the [pilot guide](docs/pilot.md).

## Scope

origin-trace answers one question: a dataset or build input has a problem, so which models are affected, by which path, and how strong is the evidence. It works where OpenLineage and in-toto / SLSA meet. Other domains, such as packages, containers or deployments, are added only when a pilot needs them for this question. It is not a replacement for GUAC, Marquez or DataHub, and it can sit next to them ([comparison](docs/comparison.md)).

## What it is not

- It does not collect lineage. It reads records that your pipelines and builds already produce.
- It does not sign anything for you. It checks signatures that your builds made.
- It does not act on what it finds. It does not retrain, unlearn or delete.
- Its answers hold only within the records it is given. Missing lineage cannot be seen; `coverage` shows where the records are thin.

The full list, with the evidence for each: [what it is, and what it is not](docs/limits.md).

## Install

Download a binary for Linux, macOS or Windows (amd64, arm64) from the [latest release](https://github.com/Vdtry-06/origin-trace/releases/latest). Each binary has a SHA-256 checksum and signed build provenance ([verifying a release binary](docs/verification.md#verifying-a-release-binary)). Or build from source with Go 1.27.5 or later:

```sh
go install github.com/Vdtry-06/origin-trace/cmd/origin-trace@latest
```

`origin-trace-keyless` checks keyless Sigstore signatures, such as GitHub artifact attestations. It is a separate binary in each release ([keyless signatures](docs/verification.md#keyless-signatures)).

## Quickstart

From `examples/openlineage`, build the graph from two signed attestations and the pipeline events, then check it:

```console
$ origin-trace import intoto ../slsa-build/preprocess.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind dataset
$ origin-trace import intoto ../slsa-build/train.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind model
$ origin-trace import openlineage events.jsonl -into graph.json

$ origin-trace verify -g graph.json -trust ../slsa-build/trust.json -base ..
verified 12 evidence: ok=10 skipped=2

$ origin-trace coverage -g graph.json -trust ../slsa-build/trust.json -reverify -base ..
edges_without_valid_signed_evidence  2/7  28.6%  edges with no evidence whose verification is valid
artifacts_without_digest             2/8  25.0%  artifacts with no digest
…

$ origin-trace audit -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" \
    -trust ../slsa-build/trust.json -reverify -base .. -format html -o audit.html
```

An excerpt of the [audit report](examples/openlineage/audit.md):

> - Under policy builtin:default-use (trigger use): 3 affected, 0 needs review, 0 cleared.
>
> | Status | Artifact | Name | Kind | Version | Reason |
> |---|---|---|---|---|---|
> | **AFFECTED** | sha256:2329964a2db7 | photos-clean-v1.tar | dataset |  | use trigger; backed by \[execution,integrity\] |
> | **AFFECTED** | sha256:840bef319f51 | s3://example-raw/photos-2026-10/ | dataset |  | use trigger; backed by \[execution\] |
> | **AFFECTED** | sha256:a3bc7702f692 | vit-ft-photos.safetensors | model |  | use trigger; backed by \[execution,integrity\] |
>
> 1. postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; sha256:840bef319f51 **\[affected\]**: use trigger; backed by \[execution\]
>    - execution; recorded verification: unsigned; verify skipped; ref 0193a1c0-5c2e-7d40-9f00-00000000aa02

The report ([HTML](examples/openlineage/audit.html)) lists the three affected artifacts, each with its path, the evidence on every step and whether it re-verified, the gaps on those paths, and the report's limits. The exit code works as a CI gate: `4` means the graph claims more than its records, `3` means something is affected or needs review, `0` neither ([audit](docs/audit.md)).

For a first run on your own pipeline, follow [getting started](docs/getting-started.md).

## GitHub Action

Run the audit in CI. The action downloads the release you name, checks its checksum and signed build provenance before it runs, writes the report to the job summary and uploads it:

```yaml
- uses: Vdtry-06/origin-trace@1282ca69f625b8acd301be19c23d5f4827cc2d95 # v0.27.4
  with:
    version: v0.27.4
    graph: lineage/graph.json
    event: dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads
    trust: lineage/trust.json
    reverify: true
    fail-on: discrepancy   # fail on exit 4; "affected" also fails on exit 3 (affected or needs review)
```

Pin the action to a commit SHA and set `version` to the same release ([GitHub Action](docs/github-action.md)).

## Features

- **Import in-toto / SLSA**: SLSA Provenance v1, bare or signed, including Sigstore bundles from `gh attestation download` ([importing](docs/importing.md#importing-in-toto--slsa-provenance)).
- **Import OpenLineage**: run events from Airflow, Spark, dbt and others, joined to builds by digest, or at a place (a file location, a table) without one, a weaker link that coverage and audit point out ([importing](docs/importing.md#importing-openlineage)).
- **One graph, whatever the order**: artifacts are content (by digest), places and versions, so the same records give the same `graph.json` in any order of import ([identity](docs/identity.md)).
- **Dataset versions**: each version of a table is its own artifact, and an event can name the table or one version ([importing](docs/importing.md#dataset-versions)). A run whose events name two versions of one dataset keeps an edge to each, as needs review at most ([propagation](docs/propagation.md#runs-that-name-two-versions-of-one-dataset)).
- **Warehouse tables** (Postgres only): a signed build that names a Postgres table is joined to the table's pipeline events, as needs review at most ([importing](docs/importing.md#joining-warehouse-tables)).
- **Signatures**: DSSE signatures are checked against a trust root you control; keyless Sigstore signatures with `origin-trace-keyless` ([verification](docs/verification.md)). A key or identity can be limited to the builders, evidence types or influence methods it is trusted for ([scopes](docs/verification.md#scopes)); limiting it to subjects is not supported yet, and a trust root that tries is refused.
- **`verify`**: re-checks recorded evidence against its source records, so an edited graph shows up ([verification](docs/verification.md#re-verifying-recorded-evidence)).
- **`coverage`**: lists what the graph does not back, such as unsigned steps, missing digests and models without recorded inputs ([coverage](docs/coverage.md)).
- **`audit`**: one report for an event, joining verify, coverage and impact, and, given the import reports, what the imports left out and whether the reports lead to the graph it reads. When something needs review, it ranks the missing records by how many findings each would settle, with the action that fills it; records whose effect is too costly to predict exactly (`-gaps-exact`) are listed with their action, unranked ([audit](docs/audit.md), [gaps to fill first](docs/audit.md#gaps-to-fill-first)).
- **Impact analysis**: follows an event through the evidence on each step, under the policies you set ([propagation](docs/propagation.md)).
- **Provenance and facets**: writes the SLSA predicate a build signs and the digest facet a pipeline adds ([getting started](docs/getting-started.md#6-github-actions-attest-what-the-build-used)).
- **Pilot kit**: `stats` holds counts only, so a team can share it; import reports also hold the graph's digests and stay with the team ([pilot](docs/pilot.md)).
- **Safe imports**: importing all the same records again changes nothing, and concurrent imports into one graph wait for each other ([importing](docs/importing.md#repeating-an-import-and-import-order)).
- **Influence evidence** (experimental): measured influence can clear a model, but only in narrow conditions, shown by the [benchmark](docs/benchmark.md) and [case study](docs/case-study.md), and a per-edge score does not compose over several steps. `impact` and `audit` mark every clearance that rests on it, and those that rest on a measurement with no margin ([propagation](docs/propagation.md#clearing-with-no-margin)).

## Commands

| Command | Purpose |
|---|---|
| `origin-trace import intoto <attestation>... -into <graph.json>` | Add signed build records to a graph |
| `origin-trace import openlineage <events>... -into <graph.json>` | Add pipeline run events to a graph |
| `origin-trace verify -g <graph> -trust <trust.json>` | Re-check recorded evidence against its source records |
| `origin-trace coverage -g <graph>` | List what the graph does not back with evidence |
| `origin-trace impact -g <graph> -e <type>:<target>` | What an event reaches, and on what evidence |
| `origin-trace audit -g <graph> -e <type>:<target> -format md\|html\|json -o <file>` | One report for an auditor |

Every command and flag: [commands](docs/commands.md).

## Quality

- **Coverage.** At commit `1282ca6` (v0.27.4), `go test -cover ./...` runs 89.0% of the statements of the main module (9,419 of 10,576). By package with tests it goes from 51.2% (`cmd/origin-perf`, which takes measurements) to 100% (`pkg/facet`). This is statement coverage: it says that a line ran, not that its result was checked.
- **Property tests.** The [five properties of impact analysis](docs/properties.md) and the order of import are tested on random graphs and records. The gap ranking is compared, on small random graphs, with trying every way to fill the gaps. These tests can miss a case; they are not proofs.
- **Against released versions.** CI builds v0.27.2 and v0.27.3 from their tags, runs them and the current code on the same random records, and fails when a result becomes less cautious, except for the intended changes that [properties](docs/properties.md#1-not-reached-is-exact-with-respect-to-the-records) lists.
- **Security advisories.** A bug that lets untrusted input mislead `verify`, `coverage`, `audit` or `impact` is handled as a security problem ([security policy](SECURITY.md)). Five advisories are published so far: [GHSA-cmwf-vq8p-h8xh](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-cmwf-vq8p-h8xh), [GHSA-mxjj-f28x-qf6m](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-mxjj-f28x-qf6m), [GHSA-9f5p-vqh3-pf2m](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-9f5p-vqh3-pf2m), [GHSA-4w4p-7g7q-frv3](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-4w4p-7g7q-frv3) and [GHSA-2rr3-wmq7-v77p](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-2rr3-wmq7-v77p). In each, an artifact that needs action could be missed or cleared. All are fixed in v0.27.4, but upgrading does not repair a graph that an earlier release built: import the records again ([limits](docs/limits.md)).
- **Contributions.** The first change from outside the project is [#187](https://github.com/Vdtry-06/origin-trace/pull/187), by [@BrandonDucar](https://github.com/BrandonDucar), merged as [#194](https://github.com/Vdtry-06/origin-trace/pull/194).

The project is maintained by one person working with AI tools, and the process is public: the [playbook](docs/autopilot.md) the tools follow, and the [reports](https://github.com/Vdtry-06/origin-trace/issues?q=label%3Aautopilot-report) of their runs.

## Stability before 1.0

- A graph written by any release stays readable by every later release. Graphs are in format `origin-trace/v1` since v0.22.0; `origin-trace/v0` is still read, and `origin-trace migrate` converts it before an import writes to it ([format v0](docs/graph-format.md#format-v0)).
- Every change in behavior is listed in the release notes, under **Behavior changes**.
- A graph or trust root with a field that a release does not know, or an unknown value where the format lists the values, is refused by that release, with a message that says to upgrade. New values of open lists, such as `basis` and `source` of `names`, are read ([stability](docs/stability.md)).
- JSON output names its layout in a `schema` field. A release may add fields under the same name; a change that is not compatible gets a new name. Issue codes, coverage metrics and verification statuses are open lists, so a reader should accept values it does not know.

What may still change, how a break is handled, and the conditions for 1.0: [stability and the road to 1.0](docs/stability.md).

## Documentation

- [Getting started](docs/getting-started.md): from a verified binary to a first audit report, then your own Airflow and GitHub Actions pipelines
- [GitHub Action](docs/github-action.md): the audit in CI
- [Running a pilot](docs/pilot.md): a one-week checklist, and what a team shares
- [Commands](docs/commands.md): every command and flag
- [Graph format](docs/graph-format.md), [importing](docs/importing.md), [identity and joins](docs/identity.md)
- [Verification](docs/verification.md), [audit](docs/audit.md), [coverage](docs/coverage.md), [propagation](docs/propagation.md)
- [Properties of impact analysis](docs/properties.md): five properties, why they hold, and their tests
- [Stability and the road to 1.0](docs/stability.md)
- [Comparison](docs/comparison.md) and [what it is, and what it is not](docs/limits.md)
- [Performance](docs/performance.md), [benchmark](docs/benchmark.md) and its [ablation](docs/bench/ablation.md), [case study](docs/case-study.md), [examples](examples)
- [Contributing](CONTRIBUTING.md), [security](SECURITY.md)

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party attribution.
