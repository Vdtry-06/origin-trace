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

#### AFFECTED: M1

Digest: sha256:51c0de77

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: use trigger; backed by \[execution,integrity,influence\]
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json

#### AFFECTED: M2

Digest: sha256:2b8a6f40

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: use trigger; backed by \[execution,integrity,influence\]
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json
2. M1 -\[merged\_from\]-&gt; M2 **\[affected\]**: use trigger; backed by \[integrity\]
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026

#### AFFECTED: M4

Digest: sha256:4f4d2c19

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: use trigger; backed by \[execution,integrity,influence\]
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json
2. M1 -\[merged\_from\]-&gt; M2 **\[affected\]**: use trigger; backed by \[integrity\]
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026
3. M2 -\[distilled\_from\]-&gt; M4 **\[affected\]**: use trigger; backed by \[execution,influence\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m4-distill.intoto.jsonl
   - influence score 0.88 (teacher-agreement); recorded verification: none

#### AFFECTED: M6

Digest: sha256:6c61a0d5

1. D -\[read\_during\_preprocessing\]-&gt; M6 **\[affected\]**: use trigger; backed by \[execution,influence\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m6-train.intoto.jsonl
   - influence score 0 (ablation-retrain); recorded verification: none; ref reports/m6-ablation.json

#### NEEDS_REVIEW: M7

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
| **CLEARED** | M6 | nsfw-filter | model |  | influence 0 + margin 0.02 &lt; threshold 0.05 (unverified) |

#### AFFECTED: M1

Digest: sha256:51c0de77

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: influence 0.31 &gt;= threshold 0.05
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json

#### NEEDS_REVIEW: M2

Digest: sha256:2b8a6f40

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: influence 0.31 &gt;= threshold 0.05
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json
2. M1 -\[merged\_from\]-&gt; M2 **\[needs_review\]**: evidence \[declared,integrity\] not accepted by policy
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026

#### NEEDS_REVIEW: M4

Digest: sha256:4f4d2c19

1. D -\[trained\_on\]-&gt; M1 **\[affected\]**: influence 0.31 &gt;= threshold 0.05
   - execution; recorded verification: none; verify content\_mismatch, DISCREPANCY; signer ci-runner-2026; ref attestations/m1-train.intoto.jsonl
   - integrity; recorded verification: none; signer ci-runner-2026
   - influence score 0.31 (ablation-retrain); recorded verification: none; ref reports/m1-ablation.json
2. M1 -\[merged\_from\]-&gt; M2 **\[needs_review\]**: evidence \[declared,integrity\] not accepted by policy
   - declared; recorded verification: none; signer alice-2026; ref model-cards/vit-merged.md
   - integrity; recorded verification: none; signer alice-2026
3. M2 -\[distilled\_from\]-&gt; M4 **\[needs_review\]**: influence measured only by \[teacher-agreement\], not in influence\_methods \[ablation-retrain\]
   - execution; recorded verification: none; signer ci-runner-2026; ref attestations/m4-distill.intoto.jsonl
   - influence score 0.88 (teacher-agreement); recorded verification: none

#### NEEDS_REVIEW: M7

Digest: sha256:7a7b7c7d

1. D -\[trained\_on\]-&gt; M7 **\[needs_review\]**: evidence \[declared\] not accepted by policy
   - declared; recorded verification: none; ref partner-disclosure.pdf

#### CLEARED: M6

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
| artifacts\_joined\_by\_name | 0/8 (0.0%) | artifacts joined to an OpenLineage dataset by URI (name), not digest |

## Verify

Re-read 1 evidence: content\_mismatch 1. Discrepancies: 1.

| | Result | Edge | Evidence | Reason |
|---|---|---|---|---|
| **DISCREPANCY** | CONTENT\_MISMATCH | D -\[trained\_on\]-&gt; M1 | execution | builder differs |

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Verify ran, but the analysis used the recorded statuses (downgraded by the trust root), not the re-verified ones; use -reverify for that.
