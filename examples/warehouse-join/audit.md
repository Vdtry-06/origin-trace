# Audit report: dataset\_right\_revoked postgres://db.example.com:5432/shop.public.orders@2026-11-28

## Inputs

| | |
|---|---|
| Graph | graph.json (sha256 f3b3be2b24bd10e984ae80a54f1e31830187d8feca4c0e0c8f495e888075e9c1) |
| Trust root | trust.json (sha256 7379045748fe55e02dbf050fbff68341ee55b891c6fc249785df203d3349e5d2) |
| Event | dataset\_right\_revoked postgres://db.example.com:5432/shop.public.orders@2026-11-28 |
| Settings | mode evidence, reverify true |
| Tool | origin-trace dev, report format origin-trace/audit-report/v0 |
| Generated | 2026-12-01T00:00:00Z |

## Conclusion

- Under policy builtin:default-use (trigger use): 0 affected, 1 needs review, 0 cleared.
- Verify re-read the source records of 6 evidence and found no discrepancy.
- 6 coverage gaps lie on the paths of this event (see Coverage).
- Note: trust root applied: valid evidence signed by a key now revoked counts as revoked\_key, or as valid\_at\_signing\_revoked\_now if its recorded signed\_at is before revoked\_at (downgrade only; -reverify or origin-trace-keyless verify -write to upgrade)
- Note: postgres://db.example.com:5432/shop.public.orders is in the graph without a version; what was derived from it is marked needs\_review at least, since which version it used is not known
- Note: no policy attached to postgres://db.example.com:5432/shop.public.orders@2026-11-28; defaulting to use trigger

## Gaps to fill first

Each gap is a record the graph does not have. Importing it settles some needs\_review findings: they get a certain verdict. The gaps are ranked by how many findings they settle either way, then if confirmed. Import adds records and never replaces one, so a fill can only confirm, except for influence measurements; that is why "if refuted" is mostly n/a. Gaps that no import fills today, or whose fill cannot be named, are not ranked: they are counted with the reason.

### Policy builtin:default-use

1 finding needs review; no single gap settles any of them.

Gaps whose fill must be predicted on a copy of the graph: at most 8 analysed (the default for this graph's size).

Not ranked:

- 1 version\_unknown gap: the version has no digest, and the record that read the table is an attestation, which names its inputs by digest only: no single import records that it read this version. It takes two: the event that wrote the version again, with the originTrace\_digest facet next to its datasetVersion on that output, and the attestation again, listing that digest.
- 1 by\_name gap: no run in the graph wrote the input by name, only versions of it; which of them was read is a version\_unknown question, not one a by\_name fill answers.

How to read these numbers:

- settles\_if\_confirmed counts the needs\_review findings that get a certain verdict once the record the gap asks for is imported: affected, or, under an influence trigger, cleared when that record lets an existing measurement below the threshold count.
- a fill by import can only confirm: import adds records next to the existing ones and never replaces one, so a record saying the path does not go through the gap leaves the existing record, and the verdict, as they are; for version\_unknown too: an event that names another version of the table adds that version, while the run's earlier record still names the table, so what derives from it stays needs\_review; settles\_if\_refuted is given only where an added record can show it today: an influence measurement below the threshold clears the edge (influence\_missing). A measurement already on the edge that keeps it from clearing stays there, so influence\_close is not ranked, nor is influence\_missing on such an edge; nor does any measurement clear an edge with an end that has more than one digest, version or earlier ID (several\_keys).
- settles\_either\_way counts the findings that depend on the gap alone: confirmed, they are settled; every path to them passes the gap, so a refutation, once one can be recorded, would leave them unreached; not given for influence gaps, whose fill can be inconclusive.
- the suggestion is greedy: each step takes the gap that settles the most further findings, so when gaps help only together (two runs in series, for example) it can settle far fewer findings than the best combination, or none; with at most k gaps to fill, filling all of them is compared too; choosing the best k gaps is NP-hard; it counts the findings that become affected.
- the counts predict what the next impact run says after the fill; that run decides, and its verdicts are about the records, not about the world.

## Findings

### Policy builtin:default-use

trigger use, source postgres://db.example.com:5432/shop.public.orders@2026-11-28. Affected 0, needs review 1, cleared 0.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **NEEDS_REVIEW** | sha256:e72a7bee38a9 | churn-gbm.onnx | model |  | postgres://db.example.com:5432/shop.public.orders has no version: which version was used is not known (the event is on postgres://db.example.com:5432/shop.public.orders@2026-11-28) |

#### NEEDS_REVIEW: sha256:e72a7bee38a9 <a id="p1-f1"></a>

Digest: sha256:e72a7bee38a99d7cedb4a375cd5dc97f917d02777da396fbe8bad58cfe800e3f

1. postgres://db.example.com:5432/shop.public.orders -\[built\_from\]-&gt; sha256:e72a7bee38a9 **\[needs_review\]**: postgres://db.example.com:5432/shop.public.orders has no version: which version was used is not known (the event is on postgres://db.example.com:5432/shop.public.orders@2026-11-28)
   - execution; recorded verification: valid; verify ok; signer ml-runner-2026; source train.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer ml-runner-2026; source train.intoto.jsonl

## Coverage

Valid means: re-verified from source records.

### On the paths of this event

| Gap | Item |
|---|---|
| artifacts\_without\_digest | postgres://db.example.com:5432/shop.public.orders |
| artifacts\_without\_digest | postgres://db.example.com:5432/shop.public.orders@2026-11-28 |
| datasets\_without\_version | postgres://db.example.com:5432/shop.public.orders |
| artifacts\_joined\_by\_name | postgres://db.example.com:5432/shop.public.orders |
| name\_joins\_without\_version | postgres://db.example.com:5432/shop.public.orders |
| tables\_with\_and\_without\_version | postgres://db.example.com:5432/shop.public.orders |

### Whole graph

7 artifacts (1 models, 5 datasets; not evaluated as model or dataset: artifact 1), 4 edges.

| Gap | Count | Meaning |
|---|---|---|
| declared\_only\_edges | 0/4 (0.0%) | edges with only declared evidence, or none |
| edges\_without\_valid\_signed\_evidence | 2/4 (50.0%) | edges with no evidence whose verification is valid |
| artifacts\_without\_digest | 5/7 (71.4%) | artifacts with no digest |
| datasets\_without\_version | 3/5 (60.0%) | datasets with neither a digest nor a recorded version |
| models\_without\_inputs | 0/1 (0.0%) | models with no incoming edge: their inputs are not recorded |
| models\_without\_signed\_provenance | 0/1 (0.0%) | models with inputs, none backed by signed provenance (execution evidence that is valid) |
| artifacts\_joined\_by\_name | 1/7 (14.3%) | artifacts a record names by URI alone (a name, not a digest) |
| name\_joins\_without\_version | 1/7 (14.3%) | warehouse tables an in-toto dependency names without a version (no digest, no originTrace\_datasetVersion): which version was used is not known |
| tables\_with\_and\_without\_version | 1/5 (20.0%) | datasets (tables, file locations) in the graph both without a version and with versions: what derives from the dataset without a version may have used any version, so impact marks it needs\_review at least when an event reaches the dataset or a version |

## Imports

No import report was given: whether an import left out records is not known.

## Verify

Re-read 6 evidence: ok 4, skipped 2. Discrepancies: 0.

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Whether an import left out records is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Some paths cross an artifact that a record names by URI alone (a name, not a digest): naming a location does not say which content was there.
- Some paths cross a dataset (a table, a file location) that the graph holds both without a version and with versions. Lineage recorded on the dataset and lineage recorded on a version do not meet: what derives from the dataset may have used any version, so it is marked needs\_review at least; neither affected nor cleared can be decided from the records.
- Some paths cross a warehouse table that a build names without a version: it may have used any version of the table. Such artifacts are marked needs\_review when the event is on one version; neither affected nor cleared can be decided from the records.
