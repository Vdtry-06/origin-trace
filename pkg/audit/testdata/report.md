# Audit report: dataset\_right\_revoked D

## Inputs

| | |
|---|---|
| Graph | testdata/graph.json (sha256 abababababababababababababababababababababababababababababababab) |
| Trust root | trust.json (sha256 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd) |
| Event | dataset\_right\_revoked D |
| Settings | mode evidence, reverify false |
| Tool | origin-trace test, report format origin-trace/audit-report/v0 |
| Generated | 2026-12-01T00:00:00Z |

## Conclusion

- Under policy lic-D (trigger use): 4 affected, 1 needs review, 0 cleared.
- Under policy consent-D (trigger influence): 1 affected, 3 needs review, 1 cleared.
- Verify found 1 discrepancy in 1 evidence: the graph claims more than its records support.
- 11 coverage gaps lie on the paths of this event (see Coverage).
- Note: 2 models have no recorded inputs and cannot be evaluated: M0, M3
- Note: 1 cleared result rests on influence measurements, which are experimental: a per-edge score does not compose over several steps, so check a clearance before relying on it (docs/limits.md)

## Gaps to fill first

Each gap is a record the graph does not have. Importing it settles some needs\_review findings: they get a certain verdict. The gaps are ranked by how many findings they settle either way, then if confirmed. Import adds records and never replaces one, so a fill can only confirm, except for influence measurements; that is why "if refuted" is mostly n/a. Gaps that no import fills today, or whose fill cannot be named, are not ranked: they are counted with the reason.

### Policy lic-D

1 finding needs review; 1 gap settles at least one of them.

Gaps whose fill must be predicted on a copy of the graph: at most 8 analysed (the default for this graph's size).

| # | Gap | Where | Settles if confirmed | Settles either way | Settles if refuted | Findings settled | Action |
|---:|---|---|---:|---:|---:|---|---|
| 1 | not\_accepted | D -\[trained\_on\]-&gt; M7 | 1 | 1 | n/a | M7 | record D -\[trained\_on\]-&gt; M7 with evidence the policy accepts (integrity, execution, influence) |

### Policy consent-D

3 findings need review; 3 gaps settle at least one of them.

Gaps whose fill must be predicted on a copy of the graph: at most 8 analysed (the default for this graph's size).

| # | Gap | Where | Settles if confirmed | Settles either way | Settles if refuted | Findings settled | Action |
|---:|---|---|---:|---:|---:|---|---|
| 1 | influence\_missing | M1 -\[merged\_from\]-&gt; M2 | 1 | n/a | 2 | M2 | measure the influence of M1 on M2 with a method in influence\_methods (ablation-retrain) and import the report |
| 2 | influence\_missing | D -\[trained\_on\]-&gt; M7 | 1 | n/a | 1 | M7 | measure the influence of D on M7 with a method in influence\_methods (ablation-retrain) and import the report |
| 3 | influence\_missing | M2 -\[distilled\_from\]-&gt; M4 | 0 | n/a | 1 | M4 | measure the influence of M2 on M4 with a method in influence\_methods (ablation-retrain) and import the report |

Suggestion (settles as much as filling every gap that is ranked or counted here): fill gaps 1, 3, 2 together; 3 findings become affected.

How to read these numbers:

- settles\_if\_confirmed counts the needs\_review findings that get a certain verdict once the record the gap asks for is imported: affected, or, under an influence trigger, cleared when that record lets an existing measurement below the threshold count.
- a fill by import can only confirm: import adds records next to the existing ones and never replaces one, so a record saying the path does not go through the gap leaves the existing record, and the verdict, as they are; for version\_unknown too: an event that names another version of the table adds that version, while the run's earlier record still names the table, so what derives from it stays needs\_review; settles\_if\_refuted is given only where an added record can show it today: an influence measurement below the threshold clears the edge (influence\_missing). A measurement already on the edge that keeps it from clearing stays there, so influence\_close is not ranked, nor is influence\_missing on such an edge; nor does any measurement clear an edge with an end that has more than one digest, version or earlier ID (several\_keys).
- settles\_either\_way counts the findings that depend on the gap alone: confirmed, they are settled; every path to them passes the gap, so a refutation, once one can be recorded, would leave them unreached; not given for influence gaps, whose fill can be inconclusive.
- the suggestion is greedy: each step takes the gap that settles the most further findings, so when gaps help only together (two runs in series, for example) it can settle far fewer findings than the best combination, or none; with at most k gaps to fill, filling all of them is compared too; choosing the best k gaps is NP-hard; it counts the findings that become affected.
- the counts predict what the next impact run says after the fill; that run decides, and its verdicts are about the records, not about the world.

## Findings

### Policy lic-D

trigger use, source D, accept\_evidence integrity,execution,influence. Affected 4, needs review 1, cleared 0.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **AFFECTED** | M1 | vit-ft-photos | model |  | use trigger; backed by \[execution,integrity,influence\] |
| **AFFECTED** | M2 | vit-merged | model |  | use trigger; backed by \[integrity\] |
| **AFFECTED** | M4 | vit-tiny-distill | model |  | use trigger; backed by \[execution,influence\] |
| **AFFECTED** | M6 | nsfw-filter | model |  | use trigger; backed by \[execution,influence\] |
| **NEEDS_REVIEW** | M7 | partner-model | model |  | evidence \[declared\] not accepted by policy |

#### AFFECTED: M1 <a id="p1-f1"></a>

Digest: sha256:51c0de77

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: use trigger; backed by \[execution,integrity,influence\]
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json

#### AFFECTED: M2 <a id="p1-f2"></a>

Digest: sha256:2b8a6f40

Path: 2 hops from D. Hop 1 is the path of [M1](#p1-f1).

2. M1 -\[merged\_from\]-&gt; M2 **\[affected\]**: use trigger; backed by \[integrity\]
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026

#### AFFECTED: M4 <a id="p1-f3"></a>

Digest: sha256:4f4d2c19

Path: 3 hops from D. Hops 1–2 are the path of [M2](#p1-f2).

3. M2 -\[distilled\_from\]-&gt; M4 **\[affected\]**: use trigger; backed by \[execution,influence\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m4-distill.intoto.jsonl
   - influence score 0.88 (teacher-agreement); recorded verification: none

#### AFFECTED: M6 <a id="p1-f4"></a>

Digest: sha256:6c61a0d5

1. D -\[read\_during\_preprocessing\]-&gt; M6 **\[affected\]**: use trigger; backed by \[execution,influence\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m6-train.intoto.jsonl
   - influence score 0 (ablation-retrain); recorded verification: none; ref reports/m6-ablation.json

#### NEEDS_REVIEW: M7 <a id="p1-f5"></a>

Digest: sha256:7a7b7c7d

1. D -\[trained\_on\]-&gt; M7 **\[needs_review\]**: evidence \[declared\] not accepted by policy
   - declared; recorded verification: none; ref partner-disclosure.pdf

### Policy consent-D

trigger influence, source D, threshold 0.05, clear\_margin 0.02, influence\_methods ablation-retrain, accept\_evidence influence. Affected 1, needs review 3, cleared 1.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **AFFECTED** | M1 | vit-ft-photos | model |  | influence 0.31 &gt;= threshold 0.05 |
| **NEEDS_REVIEW** | M2 | vit-merged | model |  | evidence \[declared,integrity\] not accepted by policy |
| **NEEDS_REVIEW** | M4 | vit-tiny-distill | model |  | evidence \[declared,integrity\] not accepted by policy |
| **NEEDS_REVIEW** | M7 | partner-model | model |  | evidence \[declared\] not accepted by policy |
| **CLEARED (influence, experimental)** | M6 | nsfw-filter | model |  | influence 0 + margin 0.02 &lt; threshold 0.05 (unverified) |

#### AFFECTED: M1 <a id="p2-f1"></a>

Digest: sha256:51c0de77

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: influence 0.31 &gt;= threshold 0.05
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json

#### NEEDS_REVIEW: M2 <a id="p2-f2"></a>

Digest: sha256:2b8a6f40

Path: 2 hops from D. Hop 1 is the path of [M1](#p2-f1).

2. M1 -\[merged\_from\]-&gt; M2 **\[needs_review\]**: evidence \[declared,integrity\] not accepted by policy
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026

#### NEEDS_REVIEW: M4 <a id="p2-f3"></a>

Digest: sha256:4f4d2c19

Path: 3 hops from D. Hops 1–2 are the path of [M2](#p2-f2).

3. M2 -\[distilled\_from\]-&gt; M4 **\[needs_review\]**: influence measured only by \[teacher-agreement\], not in influence\_methods \[ablation-retrain\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m4-distill.intoto.jsonl
   - influence score 0.88 (teacher-agreement); recorded verification: none

#### NEEDS_REVIEW: M7 <a id="p2-f4"></a>

Digest: sha256:7a7b7c7d

1. D -\[trained\_on\]-&gt; M7 **\[needs_review\]**: evidence \[declared\] not accepted by policy
   - declared; recorded verification: none; ref partner-disclosure.pdf

#### CLEARED (influence, experimental): M6 <a id="p2-f5"></a>

Digest: sha256:6c61a0d5

1. D -\[read\_during\_preprocessing\]-&gt; M6 **\[cleared\]**: influence 0 + margin 0.02 &lt; threshold 0.05 (unverified)
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m6-train.intoto.jsonl
   - influence score 0 (ablation-retrain); recorded verification: none; ref reports/m6-ablation.json

## Coverage

Valid means: stored, not re-verified.

### On the paths of this event

| Gap | Item |
|---|---|
| declared\_only\_edges | D -\[trained\_on\]-&gt; M7 |
| edges\_without\_valid\_signed\_evidence | D -\[trained\_on\]-&gt; M1 |
| edges\_without\_valid\_signed\_evidence | M1 -\[merged\_from\]-&gt; M2 |
| edges\_without\_valid\_signed\_evidence | M2 -\[distilled\_from\]-&gt; M4 |
| edges\_without\_valid\_signed\_evidence | D -\[read\_during\_preprocessing\]-&gt; M6 |
| edges\_without\_valid\_signed\_evidence | D -\[trained\_on\]-&gt; M7 |
| models\_without\_signed\_provenance | M1 |
| models\_without\_signed\_provenance | M2 |
| models\_without\_signed\_provenance | M4 |
| models\_without\_signed\_provenance | M6 |
| models\_without\_signed\_provenance | M7 |

### Whole graph

8 artifacts (7 models, 1 datasets), 7 edges.

| Gap | Count | Meaning |
|---|---|---|
| declared\_only\_edges | 2/7 (28.6%) | edges with only declared evidence, or none |
| edges\_without\_valid\_signed\_evidence | 7/7 (100.0%) | edges with no evidence whose verification is valid |
| artifacts\_without\_digest | 0/8 (0.0%) | artifacts with no digest |
| datasets\_without\_version | 0/1 (0.0%) | datasets with neither a digest nor a recorded version |
| models\_without\_inputs | 2/7 (28.6%) | models with no incoming edge: their inputs are not recorded |
| models\_without\_signed\_provenance | 5/7 (71.4%) | models with inputs, none backed by signed provenance (execution evidence that is valid) |
| artifacts\_joined\_by\_name | 0/8 (0.0%) | artifacts a record names by URI alone (a name, not a digest) |

## Imports

No import report was given: whether an import left out records is not known.

## Verify

Re-read 1 evidence: content\_mismatch 1. Discrepancies: 1.

| | Result | Edge | Evidence | Reason |
|---|---|---|---|---|
| **DISCREPANCY** | CONTENT\_MISMATCH | D -\[trained\_on\]-&gt; M1 | execution | builder differs |

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Whether an import left out records is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Verify ran, but the analysis used the recorded statuses (downgraded by the trust root), not the re-verified ones; use -reverify for that.
