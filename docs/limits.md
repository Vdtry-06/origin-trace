# What it is, and what it is not

- **An integration layer, not a new standard.** It reads existing formats (in-toto / SLSA, DSSE, OpenLineage) and borrows concepts from W3C PROV and ODRL. It does not define a provenance standard of its own.
- **`cleared` only holds within the graph.** It means "no influence along any path the graph records". Missing lineage cannot be seen; run [`coverage`](coverage.md) before relying on a clearance.
- **It tells you what needs action and why; it does not act.** It does not retrain, unlearn or delete anything.
- **On a real pipeline, per-edge influence cleared only the eval-only case.** In the [case study](case-study.md), the evidence cleared the app for the evaluation-only source and nothing else. Every other wrong call came from influence not composing edge by edge.
- **It does not establish safe influence-based clearances across multi-step pipelines.** A `cleared` status reached through several steps rests on per-edge measurements, which do not compose. The cheaper alternatives tried in [RFC 0001](rfc/0001-dev-results.md) could not clear more pairs safely than the per-edge analysis.
- **It does not beat ancestry everywhere.** On synthetic data it helps only with dense, low-noise measurements, and most of the saving becomes manual review. See [evidence vs. ancestry](propagation.md#evidence-vs-ancestry) and the benchmark's *Limitations*.
- **It sees only the lineage the records join.** Where the records do not let it decide, it says so rather than guess, and never joins on doubt:
  - a table held both without a version and with versions, and an input a build names without a digest (a warehouse table, a file by URI): what derives from them is **needs review** at most ([propagation](propagation.md#inputs-named-without-a-digest));
  - an OpenLineage run that failed, was aborted, never ended or streams: its edges are recorded, and are **needs review** at most ([propagation](propagation.md#runs-that-did-not-complete)). An edge of such a run that would close a cycle with lineage already in the graph is left out, with a `cycle` warning at import: that lineage is missing from the graph;
  - an OpenLineage dataset joined by its digest facet to an artifact that in-toto named by digest keeps that artifact's ID; its own name is not recorded. A later event that names the dataset without the facet gets another artifact, and lineage between the two is missing. Recording the name as an alias was tried and withdrawn: a table without a version changes content, so a name cannot stand for one digest;
  - one content named by `sha256` in one record and by `sha512` alone in another: two artifacts, not joined. `coverage` reports it (`digest_algorithm_unmatched`), and lineage between them is missing ([identity](identity.md#by-digest)).

  Run [`coverage`](coverage.md) and read its gaps before relying on a result.
- **`origin-trace` verifies raw public keys only.** It imports GitHub artifact attestations (Sigstore bundles) but records them as `unverified`; the separate `origin-trace-keyless` binary checks their certificates, transparency log entries and timestamps. Neither checks X.509 certificate chains outside Sigstore.
