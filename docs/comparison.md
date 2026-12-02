# How origin-trace relates to other tools

This page places origin-trace next to tools and work people ask about. It states only what each source says, read on 2026-12-01, with its URL and version. It is not a benchmark: none of these tools was run or measured here, and nothing below claims that origin-trace does better. Where a source could not be read, that is said.

## At a glance

| | What its source says it is | Inputs relevant here | Where it overlaps with origin-trace |
|---|---|---|---|
| **GUAC** | Aggregates software security metadata into a graph database and answers questions through a GraphQL API | SBOMs (SPDX, CycloneDX), DSSE, in-toto ITE6, SLSA, Scorecard, OSV, VEX, deps.dev | Ingests in-toto / SLSA attestations into a queryable graph |
| **Marquez** | A metadata service that collects, aggregates and visualises dataset, job and run metadata | OpenLineage events | Builds dataset lineage from OpenLineage |
| **Apache Atlas** | Metadata management and governance services: catalog, classification, lineage, search, security | Its own type system, with hooks and bridges (Hadoop ecosystem and others) | Lineage, and classifications that propagate along it |
| **Atlas** (Intel Labs, arXiv 2502.19567; unrelated to Apache Atlas) | A framework that makes ML pipelines attestable while they run, using trusted execution environments and a transparency log | Measurements and attestations it produces itself, as C2PA manifests | Verifying a model's lineage from signed records |
| **origin-trace** | A CLI that joins in-toto / SLSA and OpenLineage records into one graph, re-checks them against their signed sources, lists what the graph does not back, and reports what an event (a revoked right, a revoked key) reaches | in-toto / SLSA (bare, DSSE, JSON Lines), OpenLineage RunEvents, its own influence reports | — |

## GUAC

Source: the [GUAC README at v1.1.0](https://github.com/guacsec/guac/blob/v1.1.0/README.md) (latest release, 2026-03-13), and the source tree at that tag.

- **What it says it is.** GUAC "aggregates software security metadata into a high fidelity graph database—normalizing entity identities and mapping standard relationships between them", for "audit, policy, risk management, and even developer assistance". It is an OpenSSF incubating project.
- **Inputs.** CycloneDX, DSSE, the deps.dev API, in-toto ITE6, OpenSSF Scorecard, OSV, SLSA, SPDX, CSAF / CSAF VEX, OpenVEX. OpenLineage is not in that list, and there is no OpenLineage parser in [`pkg/ingestor/parser`](https://github.com/guacsec/guac/tree/v1.1.0/pkg/ingestor/parser) at v1.1.0.
- **Linking.** The README says identifiers "are not always available and heuristics need to be used to link them".
- **Interfaces.** A GraphQL API over several backends: an in-memory one, and ent with PostgreSQL.
- **Signatures.** The tree has a verifier package, [`pkg/ingestor/verifier`](https://github.com/guacsec/guac/tree/v1.1.0/pkg/ingestor/verifier), with a Sigstore verifier. Its exact coverage was not reviewed here.

**Relation.** Both read in-toto / SLSA into a graph. GUAC covers a much wider range of software supply-chain documents (SBOMs, vulnerabilities, VEX, Scorecard) and runs as a service with a query API. origin-trace is a single CLI over JSON files. It reads data-pipeline lineage from OpenLineage and joins it to attestations by digest. It also re-checks recorded evidence against its source records (`verify`) and answers one question per run: what does this event reach, on what evidence, and what does the graph not show (`impact`, `coverage`, `audit`).

## Marquez and OpenLineage

Source: the [Marquez README at 0.50.0](https://github.com/MarquezProject/marquez/blob/0.50.0/README.md) (latest release).

- **What it says it is.** "An open source metadata service for the collection, aggregation, and visualization of a data ecosystem's metadata. It maintains the provenance of how datasets are consumed and produced", and gives "global visibility into job runtime and frequency of dataset access" and "centralization of dataset lifecycle management". It is an LF AI & Data Foundation graduated project.
- **Inputs and interfaces.** It collects dataset, job and run metadata through OpenLineage, and serves an HTTP API and a web UI. The README has an OpenLineage compatibility table.

**Relation.** Marquez is a service that stores and shows OpenLineage lineage over time. origin-trace does not run a service, store history or show a UI, and it does not read Marquez's API. It reads OpenLineage events from files (for example the client's `file` transport) and adds what OpenLineage does not carry: signed build records joined by digest, and an audit of a revocation.

OpenLineage itself defines no signatures, so its events say what a system reported, not what a key holder signed ([importing](importing.md#importing-openlineage)). The two can be used together: the same producer can send events to Marquez and to a file.

## Apache Atlas

Source: the [Atlas overview](https://github.com/apache/atlas/blob/master/docs/src/documents/Overview.md) in the Apache Atlas repository (latest release tag: `release-2.5.0`).

- **What it says it is.** "A scalable and extensible set of core foundational governance services", providing "open metadata management and governance capabilities for organizations to build a catalog of their data assets, classify and govern these assets".
- **Features listed:**
  - metadata types and instances with REST APIs;
  - classifications, with "propagation of classifications via lineage";
  - a lineage UI and REST APIs;
  - search, including a DSL;
  - fine-grained security for metadata;
  - integration with Apache Ranger for authorisation and data masking based on classifications.

**Relation.** Atlas is an enterprise catalog with governance and access control; its classifications travel along lineage. origin-trace has no catalog, search, UI or access control, and enforces nothing. What it shares with Atlas's propagation is the idea of carrying a consequence along lineage. It does that for revocation events, typed by the evidence on each edge, and reports the result rather than acting on it.

## Atlas: A Framework for ML Lifecycle Provenance & Transparency (arXiv 2502.19567)

Source: Spoczynski, Melara and Szyller (Intel Labs), [arXiv:2502.19567](https://arxiv.org/abs/2502.19567), v2 of 14 May 2025; pages 1–6 were read. The name is shared with Apache Atlas; the two are unrelated.

- **What it says it is.** "A framework that enables fully attestable ML pipelines". It "leverages runtime pipeline monitoring and open specifications for data and software provenance to collect model artifact integrity and end-to-end lineage metadata", and "combines trusted hardware and transparency logs".
- **How, according to the paper:**
  - an attestation client runs next to each ML system inside a trusted execution environment (Intel TDX, or AMD SEV-SNP). It measures every input and output artifact by hash, monitors the pipeline (for training: PyTorch hooks, checkpoints, hyperparameters), and signs *transformation attestations* with keys generated in the TEE;
  - each attestation embeds the hashes of its precursor attestations, forming a provenance chain;
  - a transparency log built on Merkle trees, implemented by extending Sigstore's Rekor, stores golden values and attestations;
  - a verification service checks signatures, compares artifacts with golden values, checks the TEE attestations and traverses the chain.
- **Prototype and evaluation.** It integrates PyTorch and Kubeflow and writes metadata as C2PA manifests through a Rust CLI ([IntelLabs/atlas-cli](https://github.com/IntelLabs/atlas-cli)); other provenance formats (SLSA, SPDX Build) are listed as future work. The case study fine-tunes BERT on CPU in a TDX environment. The paper reports training overhead under 8% and a provenance chain of 20 artifacts.
- **Limits it states.** TEE protection covers CPU operations, not GPUs or accelerators without equivalent features. Confidentiality of data and models is future work.

**Relation.** Atlas *produces* evidence: it instruments the pipeline and roots the records in trusted hardware and a transparency log, and its trust model assumes those components. origin-trace *consumes* evidence that already exists: in-toto / SLSA attestations and OpenLineage events, with no TEE, no transparency log, and no C2PA reader (C2PA is planned, see [plan](PLAN.md)). Both check a model's lineage against signed records. Atlas compares artifacts with golden values and verifies hardware attestations, which origin-trace does not do. The questions origin-trace answers are different: what a revocation reaches, on which typed evidence, whether the graph still matches its source records, and what the graph does not show.

## "Verifiable AI Provenance" (OpenSSF Community Day Europe 2026)

Source: the OpenSSF blog posts of [2026-07-29](https://openssf.org/blog/2026/07/29/openssf-community-day-europe-2026-schedule-highlights-what-to-expect/) and [2026-11-06](https://openssf.org/blog/2026/11/06/openssf-community-day-europe-2026-driving-systemic-security-and-operational-resilience-in-open-source/).

- **What can be read.** *Verifiable AI Provenance: Closing the Attestation Gap in the Machine Learning Supply Chain*, by Sheng Sun and Sarah Evans (Dell Technologies), was presented at OpenSSF Community Day Europe 2026 in Prague on 6 October 2026. The first post describes it as "asking how teams can actually verify what went into a model before it reaches production". The second says the speakers "introduced verifiable AI provenance to close the attestation gap in ML supply chains".
- **What could not be read.** The session's page on the [conference schedule](https://openssfcdeu2026.sched.com/), which lists slides as attached, refused automated access (HTTP 403). No abstract, slides or recording were read.

**Relation.** The talk and origin-trace address the same question, what went into a model and whether that can be verified. Without the talk's content, this page makes no comparison of approaches. Read the slides or the recording for that.

## When not to use origin-trace

- **You need evidence produced at run time with a hardware root of trust.** origin-trace only reads records that already exist. Frameworks such as Atlas (arXiv 2502.19567) instrument the pipeline inside trusted execution environments.
- **You need a lineage service, history or UI.** origin-trace is a CLI over files. Marquez (OpenLineage) or a catalog such as Atlas are built for that.
- **You need a catalog, search, classification or access control.** Atlas with Ranger is built for that. origin-trace enforces nothing.
- **Your question is about software dependencies and vulnerabilities.** That means SBOMs, VEX, OSV or Scorecard across many artifacts; GUAC ingests those, origin-trace does not.
- **You want influence measurements to clear models across several pipeline steps.** The case study and RFC 0001 found that per-edge influence does not compose, and the cheaper alternatives tried did not clear more pairs safely ([case study](case-study.md), [RFC 0001 results](rfc/0001-dev-results.md)).
- **Your OpenLineage datasets and your build attestations share neither a digest nor a file location.** For example, the dataset is a warehouse table. Then the two halves of the graph do not join, and an event on the table will not reach the models trained from it. A shared location joins them only by name, which the reports mark ([getting started](getting-started.md#7-join-check-and-audit)).
- **You need GitHub artifact attestations verified inside the tool.** origin-trace imports them directly but records them as `unverified`; keyless verification is planned as a separate module ([plan](PLAN.md)).
- **You need policy expression in ODRL, or conflict resolution between policies.** Not implemented. ODRL import is planned and will report conflicts, not resolve them ([plan](PLAN.md)).
- **Your graphs are very large.** origin-trace loads `graph.json` into memory, and it has not been measured at enterprise scale.
