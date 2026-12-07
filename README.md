# origin-trace

[![CI](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml/badge.svg)](https://github.com/Vdtry-06/origin-trace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Vdtry-06/origin-trace)](https://github.com/Vdtry-06/origin-trace/releases/latest)
[![License](https://img.shields.io/github/license/Vdtry-06/origin-trace)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/Vdtry-06/origin-trace)](go.mod)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Vdtry-06/origin-trace/badge)](https://scorecard.dev/viewer/?uri=github.com/Vdtry-06/origin-trace)

**Verifiable lineage for AI systems. Know what your AI depends on — and what the evidence shows.**

Integrate, verify and audit lineage for AI/ML artifacts.

## The problem

When the right to use a dataset is withdrawn, an auditor has to answer three questions: which models and datasets derive from it, whether the records behind that answer are authentic, and what the lineage does not show. The records are spread across systems: data pipelines report through [OpenLineage](https://openlineage.io), builds sign [in-toto / SLSA](https://slsa.dev) attestations. origin-trace joins them into one graph, matched by digest, re-checks every recorded claim against its signed source record (`verify`), lists what the graph does not back (`coverage`), and writes one report (`audit`).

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

*[`examples/openlineage`](examples/openlineage/README.md): an Airflow export from Postgres feeds a signed preprocessing and training build. Red = affected by the withdrawal. The dashed edge rests only on an unsigned OpenLineage event; the audit report says so, and that the Postgres table has no digest that would identify the version withdrawn.*

## Install

Download a binary for Linux, macOS or Windows (amd64, arm64) from the [latest release](https://github.com/Vdtry-06/origin-trace/releases/latest). Each binary has a SHA-256 checksum and signed SLSA build provenance; see [verifying a release binary](docs/verification.md#verifying-a-release-binary). Or build from source (Go 1.27.4+, standard library only):

```sh
go install github.com/Vdtry-06/origin-trace/cmd/origin-trace@latest
```

`origin-trace-keyless`, which checks keyless Sigstore signatures such as GitHub artifact attestations, is a separate binary with its own dependencies (sigstore-go). It comes with each release, checked the same way; it is not installable with `go install` ([keyless signatures](docs/verification.md#keyless-signatures)).

## Quickstart

From `examples/openlineage`, build the graph from the two signed attestations and the OpenLineage events, then check it:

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

The [audit report](examples/openlineage/audit.md) ([HTML](examples/openlineage/audit.html)) lists the three affected artifacts with each path (a path that continues another's links to it), the evidence on every hop and its re-verified status, the coverage gaps on those paths, and the report's limits. Exit codes work as CI gates: `4` means verify found a discrepancy between the graph and its records, `3` means something is affected or needs review, `0` neither. See [audit](docs/audit.md).

## GitHub Action

Run the audit in CI. The action downloads the release you name, checks its checksum and its signed build provenance before running it, writes the report to the job summary and uploads it:

```yaml
- uses: Vdtry-06/origin-trace@aff0c16cf50e9298e8fc8cc742b7d890b8f06732 # v0.20.0
  with:
    version: v0.20.0
    graph: lineage/graph.json
    event: dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads
    trust: lineage/trust.json
    reverify: true
    fail-on: discrepancy   # fail on exit 4; "affected" also fails on exit 3 (affected or needs review)
```

Pin the action to a commit SHA and set `version` to the same release. `keyless: true` also checks keyless signatures (GitHub artifact attestations). See [GitHub Action](docs/github-action.md).

## Features

| Feature | What it does | Docs |
|---|---|---|
| Import in-toto / SLSA | Builds the graph from SLSA Provenance v1, bare, in DSSE envelopes, `.intoto.jsonl` bundles or Sigstore bundles (`gh attestation download`); artifact kinds per import | [importing](docs/importing.md#importing-in-toto--slsa-provenance) |
| Import OpenLineage | Adds data-pipeline lineage from RunEvents (Airflow, Spark, dbt…), merged per run, joined to in-toto by digest, or by URI (a weaker join by name, marked in coverage and audit) | [importing](docs/importing.md#importing-openlineage) |
| Dataset versions | With the OpenLineage version facet, each table snapshot is its own artifact (`namespace/name@version`); an event on the table applies to every version, one on `@version` to that version, and marks what derives from the table without a version needs review, as does a path that reaches a version or the table ([example](examples/openlineage-versions/README.md)) | [importing](docs/importing.md#dataset-versions), [propagation](docs/propagation.md#events-on-one-version-of-a-table) |
| Warehouse tables | A signed build that names a Postgres table by URI, without a digest, is joined by name to the table's OpenLineage dataset: to one version with the `originTrace_datasetVersion` annotation, else to the table. Being a join by name, it makes the model needs review at most, never affected or cleared. A file or object named without a digest is skipped, with a warning ([dependencies without a digest](docs/importing.md#dependencies-without-a-digest)). Postgres only, tested on events recorded from real Airflow and dbt runs ([end-to-end test](e2e/README.md)). The scheme and host of Postgres namespaces are lowercased on import, since integrations spell them differently; tables under another port or host are listed by coverage, never merged ([example](examples/warehouse-join/README.md)) | [importing](docs/importing.md#joining-warehouse-tables) |
| Signature verification | Checks DSSE signatures (ECDSA P-256, Ed25519) against a trust root you control | [verification](docs/verification.md#verifying-signatures) |
| Keyless signatures | `origin-trace-keyless`, a separate binary, checks Sigstore bundles signed keyless (GitHub artifact attestations): signature, signer identity (workflow, repository and its numeric IDs, ref, runner) and the verified signing time are recorded separately. A signer revoked after a verified signing time gets its own status, counted as revoked unless a policy accepts it for a rotated signer ([example](examples/keyless/README.md)) | [verification](docs/verification.md#keyless-signatures) |
| `verify` | Re-checks recorded evidence against its source records, so edits to `graph.json` show up | [verification](docs/verification.md#re-verifying-recorded-evidence) |
| `coverage` | Lists what the graph does not back: unsigned or declared-only edges, missing digests, models without recorded inputs, and inputs another source records that a signed build record does not mention (reported, not resolved) | [coverage](docs/coverage.md) |
| `audit` | One report (Markdown, self-contained HTML, JSON) joining verify, coverage and impact for an event | [audit](docs/audit.md) |
| Impact analysis | Propagates a revocation through typed evidence (`declared`, `integrity`, `execution`) under `use` policies, with an ancestry baseline | [propagation](docs/propagation.md) |
| Generate provenance and facets | `predicate slsa` writes the SLSA Provenance v1 predicate a build signs (for example with `actions/attest`); `facet digest` prints the `originTrace_digest` facet a producer adds to an OpenLineage dataset, also as a standard-library Python helper. Files are hashed from one open descriptor; links, directories and special files are refused | [getting started](docs/getting-started.md#6-github-actions-attest-what-the-build-used), [importing](docs/importing.md#generating-the-predicate-and-the-facet) |
| Pilot kit | `import -report` writes what an import read, added and left out, by reason; `stats` counts what a graph holds. Both hold counts only, no IDs, names, URIs or messages, so a team can share them. That is not anonymization: counts show a pipeline's size and structure | [pilot](docs/pilot.md) |
| Safe repeated and concurrent imports | Importing the same records again changes nothing, the order of records within one importer does not matter, and concurrent imports into one graph wait for each other (`<graph>.lock`) | [importing](docs/importing.md#repeating-an-import-and-import-order) |

## Commands

| Command | Purpose |
|---|---|
| `origin-trace import intoto <attestation>... -into <graph.json> [-trust trust.json] [-subject-kind K] [-dependency-kind K] [-join-by-uri=false] [-o <out.json>] [-report <r.json>]` | Build or extend a graph from in-toto / SLSA provenance |
| `origin-trace import openlineage <events>... -into <graph.json> [-join-by-uri=false] [-o <out.json>] [-report <r.json>]` | Build or extend a graph from OpenLineage run events |
| `origin-trace validate <graph.json>` | Schema, references, acyclicity, digest consistency |
| `origin-trace verify -g <graph> -trust <trust.json> [-base dir] [-o report.json]` | Re-verify recorded evidence against its source files |
| `origin-trace-keyless verify -g <graph> -trust <trust.json> (-trusted-root <file> \| -tuf) [-base dir] [-o report.json] [-write]` | Check keyless Sigstore bundles (separate binary); `-write` records the results in the graph |
| `origin-trace coverage -g <graph> [-trust trust.json] [-reverify [-base dir]] [-format text\|json] [-o file]` | List what the graph does not back with evidence |
| `origin-trace stats -g <graph> [-trust trust.json] [-import-report <r.json>]...` | Counts only, as JSON, to share during a pilot |
| `origin-trace audit -g <graph> -e <type>:<target> [-trust trust.json [-reverify] [-base dir]] [-mode evidence\|ancestry] [-policy ID] [-format md\|html\|json] [-o file]` | One report for an auditor |
| `origin-trace impact -g <graph> -e <type>:<target> [-mode evidence\|ancestry] [-policy ID] [-trust trust.json [-reverify [-base dir]]] [-format text\|json] [-o file]` | Revocation impact analysis |
| `origin-trace import influence <report>... -into <graph.json> [-trust trust.json] [-o <out.json>] [-report <r.json>]` | Add influence measurements to existing edges (see Advanced) |
| `origin-trace predicate slsa -build-type <uri> -builder <uri> [-dep <uri>[=<alg>:<hex>]]... [-dep-file <path>]... [-dataset-version <table>=<v>]... [-param k=v]... [-started-on t] [-finished-on t] [-o predicate.json]` | Write the SLSA Provenance v1 predicate for a build (no subject, no signature: sign it with `actions/attest`) |
| `origin-trace facet digest <file>... [-follow-symlinks] [-o facets.json]` | Print the `originTrace_digest` facet of each file, keyed by path |
| `origin-trace dot <graph.json>` | Graphviz export (`\| dot -Tsvg > lineage.svg`) |

Input files are UTF-8 JSON or JSON Lines. A UTF-8 byte order mark at the start is ignored; a UTF-16 file is refused with exit 1 ([file encoding](docs/importing.md#file-encoding)).

## Advanced: influence evidence

Edges can also carry **measured influence** (ablation, attribution), and policies can use an `influence` trigger with a threshold, so that a model whose measured dependence on the source is below it is `cleared` instead of flagged. This is a secondary feature: it helps only in narrow conditions, and the evidence for that is in the repository.

- [Benchmark](docs/benchmark.md): on synthetic graphs, evidence-typed analysis beats ancestry only with dense, low-noise measurements, and most of the saving becomes manual review.
- [Case study](docs/case-study.md): on a real Fashion-MNIST pipeline with re-training as ground truth, per-edge influence cleared only the evaluation-only source.
- [RFC 0001](docs/rfc/0001-source-conditional-influence.md) and its [development-set results](docs/rfc/0001-dev-results.md): cheaper ways to measure influence across several steps did not clear more pairs safely.

The [`examples/model-lineage`](examples/model-lineage/graph.json) and [`examples/influence`](examples/influence) graphs show influence policies; [propagation](docs/propagation.md) explains the rules, including `clear_margin` and `influence_methods`.

## What it is, and what it is not

- An integration layer over existing formats, not a new standard.
- Results hold only within the graph: missing lineage cannot be seen, and it never acts on what it finds.
- Influence-based clearance helps only in narrow conditions, and `origin-trace` itself verifies raw public keys only.

The full list, with the evidence for each: [what it is, and what it is not](docs/limits.md).

## Documentation

- [Getting started](docs/getting-started.md): from a verified binary to a first audit report, then your own Airflow and GitHub Actions pipelines
- [GitHub Action](docs/github-action.md): the audit in CI, with the binaries' checksum and provenance checked first
- [Graph format](docs/graph-format.md): every field of `graph.json` and its validation rules
- [Importing](docs/importing.md): in-toto / SLSA, OpenLineage, influence reports, and the [issue codes](docs/importing.md#issue-codes) of import warnings and errors
- [Identity and joins](docs/identity.md): when two records name one artifact, what is normalized, what is never merged, how import order affects IDs, and what real Airflow and dbt runs showed
- [Verification](docs/verification.md): signatures, trust roots, `verify`, release binaries
- [Audit](docs/audit.md): the audit report, its exit codes and its guarantees
- [Running a pilot](docs/pilot.md): a one-week checklist with the GitHub Action, how to count false positives and misses, and what `stats` and import reports share
- [Coverage](docs/coverage.md) and [propagation](docs/propagation.md): what results mean, and their limits
- [Case study](docs/case-study.md): a real (small) ML pipeline with re-training as ground truth
- [Comparison](docs/comparison.md): GUAC, Marquez / OpenLineage, Apache Atlas, and when not to use origin-trace
- [What it is, and what it is not](docs/limits.md): the tool's limits, with the evidence for each
- [Performance](docs/performance.md): time and memory on synthetic graphs of 1K to 1M nodes, on one machine
- [Benchmark](docs/benchmark.md), [examples](examples), [contributing](CONTRIBUTING.md), [security](SECURITY.md)

## Roadmap

- [x] Import in-toto / SLSA Provenance v1 (statements, DSSE envelopes, `.intoto.jsonl` bundles)
- [x] Import OpenLineage RunEvents (merged per run; runs that did not complete give edges marked with their outcome, needs review at most); match in-toto artifacts through the `originTrace_digest` facet
- [x] Import influence reports (bare or signed); `influence_methods` on policies
- [x] Verify DSSE signatures against a trust root (ECDSA P-256, Ed25519); `require_verified` policies
- [x] Re-verify recorded evidence from its source attestation or report (`verify`, `impact -reverify`)
- [x] Coverage report of evidence gaps; caveats on `cleared` and a note on models without recorded inputs
- [x] Synthetic benchmark vs. the ancestry baseline ([docs/benchmark.md](docs/benchmark.md))
- [x] Audit report joining verify, coverage and impact (Markdown, self-contained HTML, JSON)
- [x] Artifact kinds on in-toto import (`-subject-kind`, `-dependency-kind`)
- [x] Versioned OpenLineage dataset IDs (`namespace/name@version`) from DatasetVersionDatasetFacet; events on a table or on one version
- [x] Join OpenLineage to SLSA by URI when no digest does; read Sigstore bundles directly ([importing](docs/importing.md#joining-by-uri))
- [x] Join Postgres tables named by a signed build to OpenLineage, by version or by table; an event on one version marks what used the table without a version needs review ([importing](docs/importing.md#joining-warehouse-tables))
- [x] Generate the SLSA predicate a build signs and the `originTrace_digest` facet, with safe file hashing; Python helper for the facet
- [x] Case study on a real (small) ML pipeline with retraining as ground truth ([docs/case-study.md](docs/case-study.md))

Up to v1.0 the roadmap has one goal: an ML team can link lineage from a warehouse table to a model, run an audit for a dataset withdrawal and understand the result, without help from the tool's author. The plan is in [docs/PLAN.md](docs/PLAN.md).

- [x] v0.13 Core hardening: graph format versioning and compatibility tests, deterministic imports and reports, property and adversarial tests for impact, a lock against concurrent writes, provenance conflicts in coverage and audit, measured performance
- [x] v0.14 Join warehouse tables (Postgres first) to attestations; event semantics for a table and its versions
- [x] v0.15 Generate SLSA provenance predicates and the digest facet, with safe file hashing
- [x] v0.16 End-to-end test with real tools (Airflow, dbt, Postgres on GitHub Actions), replacing the Postgres test templates with recorded events
- [x] v0.17 Keyless signature verification (Sigstore), as a separate module, including validity at signing time
- [x] v0.18 GitHub Action (with keyless verification), shorter README, issue templates
- [x] v0.19 Pilot kit: `stats` and import reports that contain no IDs, `docs/pilot.md`
- [ ] v1.0 Compatibility commitments (`docs/compatibility.md`) for the graph format, CLI, exit codes and JSON output; released only after at least one pilot runs the whole dataset-withdrawal case (warehouse → model → audit)

Later, only when a pilot needs it: one AI-metadata integration (MLflow or Hugging Face Hub), Sigstore model signing, CycloneDX ML-BOM, Iceberg / Delta, more of OpenLineage (`columnLineage`, `JobEvent`, `symlinks`), source-to-target influence, ODRL policies and conflict reporting, C2PA via `c2patool`, partition lineage, a server or UI, X.509 chains outside Sigstore.

## Stability before 1.0

- A graph written by any release (`"version": "origin-trace/v0"`) stays readable by every later release.
- Every change in behavior is listed in the release notes, under **Behavior changes**.
- A graph or trust root with a field or value that a release does not know is refused by that release, with a message that says to upgrade, never read in part (from v0.21.0; earlier releases print only the JSON error).
- JSON output names its layout in a `schema` field: `origin-trace/impact/v1`, `origin-trace/coverage/v1`, `origin-trace/verify-report/v1`, `origin-trace/audit-report/v1` (from v0.21.0). A release may add fields under the same name; a change that is not compatible gets a new name. Issue codes, coverage metrics and verification statuses are open lists: a later release may add values, so a reader should accept ones it does not know.

Commands, flags and JSON output may still change before 1.0; `docs/compatibility.md` will fix what 1.0 commits to.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party attribution.
