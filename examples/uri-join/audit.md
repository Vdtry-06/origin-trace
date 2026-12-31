# Audit report: dataset\_right\_revoked postgres://db.example.com:5432/app.public.photo\_uploads

## Inputs

| | |
|---|---|
| Graph | graph.json (sha256 1739fa86136a92b43d118762ca51ca6680339eb6d16bb62fe321cf1fad8e68d2) |
| Trust root | ../slsa-build/trust.json (sha256 0356b1163519378143af754a9c3762de04d6028ffae1d036fbf649eb81b8c794) |
| Event | dataset\_right\_revoked postgres://db.example.com:5432/app.public.photo\_uploads |
| Settings | mode evidence, reverify true, base .. |
| Tool | origin-trace dev, report format origin-trace/audit-report/v0 |
| Generated | 2026-12-01T00:00:00Z |

## Conclusion

- Under policy builtin:default-use (trigger use): 1 affected, 2 needs review, 0 cleared.
- Verify re-read the source records of 12 evidence and found no discrepancy.
- 6 coverage gaps lie on the paths of this event (see Coverage).
- Note: trust root applied: valid evidence signed by a key now revoked counts as revoked\_key, or as valid\_at\_signing\_revoked\_now if its recorded signed\_at is before revoked\_at (downgrade only; -reverify or origin-trace-keyless verify -write to upgrade)
- Note: no policy attached to postgres://db.example.com:5432/app.public.photo\_uploads; defaulting to use trigger
- Note: the event reaches s3://example-raw/photos-2026-10, which is in the graph without a version; what was derived from its versions (sha256:840bef319f51) is marked needs\_review at least, since which version the event concerns is not known

## Gaps to fill first

Each gap is a record the graph does not have. Importing it settles some needs\_review findings: they get a certain verdict. The gaps are ranked by how many findings they settle either way, then if confirmed. Import adds records and never replaces one, so a fill can only confirm, except for influence measurements; that is why "if refuted" is mostly n/a. Gaps that no import fills today, or whose fill cannot be named, are not ranked: they are counted with the reason.

### Policy builtin:default-use

2 findings need review; 1 gap settles at least one of them.

Gaps whose fill must be predicted on a copy of the graph: at most 8 analysed (the default for this graph's size).

| # | Gap | Where | Settles if confirmed | Settles either way | Settles if refuted | Findings settled | Action |
|---:|---|---|---:|---:|---:|---|---|
| 1 | version\_unknown | s3://example-raw/photos-2026-10, version sha256:840bef319f51; run 0193a1c0-5c2e-7d40-9f00-00000000aa02 | 2 | 2 | n/a | sha256:2329964a2db7, sha256:a3bc7702f692 | record which version of s3://example-raw/photos-2026-10 run 0193a1c0-5c2e-7d40-9f00-00000000aa02 wrote: add the originTrace\_digest facet (or a dataset version facet) to that output in the run's event, and import the event again. After the import, s3://example-raw/photos-2026-10 itself stays a finding: the run's earlier record still names it, so it keeps its edges. That is expected, not an error |

How to read these numbers:

- settles\_if\_confirmed counts the needs\_review findings that get a certain verdict once the record the gap asks for is imported: affected, or, under an influence trigger, cleared when that record lets an existing measurement below the threshold count.
- a fill by import can only confirm: import adds records next to the existing ones and never replaces one, so a record saying the path does not go through the gap leaves the existing record, and the verdict, as they are; for version\_unknown too: an event that names another version of the table adds that version, while the run's earlier record still names the table, so what derives from it stays needs\_review; settles\_if\_refuted is given only where an added record can show it today: an influence measurement below the threshold clears the edge (influence\_missing). A measurement already on the edge that keeps it from clearing stays there, so influence\_close is not ranked, nor is influence\_missing on such an edge; nor does any measurement clear an edge with an end that has more than one digest, version or earlier ID (several\_keys).
- settles\_either\_way counts the findings that depend on the gap alone: confirmed, they are settled; every path to them passes the gap, so a refutation, once one can be recorded, would leave them unreached; not given for influence gaps, whose fill can be inconclusive.
- the suggestion is greedy: each step takes the gap that settles the most further findings, so when gaps help only together (two runs in series, for example) it can settle far fewer findings than the best combination, or none; with at most k gaps to fill, filling all of them is compared too; choosing the best k gaps is NP-hard; it counts the findings that become affected.
- the counts predict what the next impact run says after the fill; that run decides, and its verdicts are about the records, not about the world.

## Findings

### Policy builtin:default-use

trigger use, source postgres://db.example.com:5432/app.public.photo\_uploads. Affected 1, needs review 2, cleared 0.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **AFFECTED** | s3://example-raw/photos-2026-10 |  | dataset |  | use trigger; backed by \[execution\] |
| **NEEDS_REVIEW** | sha256:2329964a2db7 | photos-clean-v1.tar | dataset |  | sha256:840bef319f51 is a version of s3://example-raw/photos-2026-10, which the event reaches without a version: which version the event concerns is not known |
| **NEEDS_REVIEW** | sha256:a3bc7702f692 | vit-ft-photos.safetensors | model |  | sha256:840bef319f51 is a version of s3://example-raw/photos-2026-10, which the event reaches without a version: which version the event concerns is not known |

#### AFFECTED: s3://example-raw/photos-2026-10 <a id="p1-f1"></a>

1. postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; s3://example-raw/photos-2026-10 **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; verify skipped; ref 0193a1c0-5c2e-7d40-9f00-00000000aa02

#### NEEDS_REVIEW: sha256:2329964a2db7 <a id="p1-f2"></a>

Digest: sha256:2329964a2db786cff53a3dc9a2775c525b70835b0a3c3ce8070152b942af509d

1. sha256:840bef319f51 -\[built\_from\]-&gt; sha256:2329964a2db7 **\[needs_review\]**: sha256:840bef319f51 is a version of s3://example-raw/photos-2026-10, which the event reaches without a version: which version the event concerns is not known
   - execution; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl

#### NEEDS_REVIEW: sha256:a3bc7702f692 <a id="p1-f3"></a>

Digest: sha256:a3bc7702f6926ee71d4d71cfda353f73b9f361cc6f2cd5bb25199f2db80b6d66

Path: 2 hops from sha256:840bef319f51. Hop 1 is the path of [sha256:2329964a2db7](#p1-f2).

2. sha256:2329964a2db7 -\[built\_from\]-&gt; sha256:a3bc7702f692 **\[affected\]**: use trigger; backed by \[execution,integrity\]
   - execution; recorded verification: valid; verify ok; signer gpu-runner-2026; source ../slsa-build/train.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer gpu-runner-2026; source ../slsa-build/train.intoto.jsonl

## Coverage

Valid means: re-verified from source records.

### On the paths of this event

| Gap | Item |
|---|---|
| edges\_without\_valid\_signed\_evidence | postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; s3://example-raw/photos-2026-10 |
| artifacts\_without\_digest | postgres://db.example.com:5432/app.public.photo\_uploads |
| artifacts\_without\_digest | s3://example-raw/photos-2026-10 |
| datasets\_without\_version | postgres://db.example.com:5432/app.public.photo\_uploads |
| datasets\_without\_version | s3://example-raw/photos-2026-10 |
| tables\_with\_and\_without\_version | s3://example-raw/photos-2026-10 |

### Whole graph

9 artifacts (1 models, 4 datasets; not evaluated as model or dataset: artifact 4), 7 edges.

| Gap | Count | Meaning |
|---|---|---|
| declared\_only\_edges | 0/7 (0.0%) | edges with only declared evidence, or none |
| edges\_without\_valid\_signed\_evidence | 2/7 (28.6%) | edges with no evidence whose verification is valid |
| artifacts\_without\_digest | 3/9 (33.3%) | artifacts with no digest |
| datasets\_without\_version | 3/4 (75.0%) | datasets with neither a digest nor a recorded version |
| models\_without\_inputs | 0/1 (0.0%) | models with no incoming edge: their inputs are not recorded |
| models\_without\_signed\_provenance | 0/1 (0.0%) | models with inputs, none backed by signed provenance (execution evidence that is valid) |
| artifacts\_joined\_by\_name | 0/9 (0.0%) | artifacts a record names by URI alone (a name, not a digest) |
| tables\_with\_and\_without\_version | 1/4 (25.0%) | datasets (tables, file locations) in the graph both without a version and with versions: what derives from the dataset without a version may have used any version, so impact marks it needs\_review at least when an event reaches the dataset or a version |

## Imports

No import report was given: whether an import left out records is not known.

## Verify

Re-read 12 evidence: ok 10, skipped 2. Discrepancies: 0.

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Whether an import left out records is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Some paths cross a dataset (a table, a file location) that the graph holds both without a version and with versions. Lineage recorded on the dataset and lineage recorded on a version do not meet: what derives from the dataset may have used any version, so it is marked needs\_review at least; neither affected nor cleared can be decided from the records.
