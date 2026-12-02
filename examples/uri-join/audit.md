# Audit report: dataset\_right\_revoked postgres://db.example.com:5432/app.public.photo\_uploads

## Inputs

| | |
|---|---|
| Graph | graph.json (sha256 128f132c10762cd7bdf331ce0ce600f5b74c0436421c0deab27b4a783d43b615) |
| Trust root | ../slsa-build/trust.json (sha256 0356b1163519378143af754a9c3762de04d6028ffae1d036fbf649eb81b8c794) |
| Event | dataset\_right\_revoked postgres://db.example.com:5432/app.public.photo\_uploads |
| Settings | mode evidence, reverify true, base .. |
| Tool | origin-trace dev, report format origin-trace/audit-report/v0 |
| Generated | 2026-12-01T00:00:00Z |

## Conclusion

- Under policy builtin:default-use (trigger use): 3 affected, 0 needs review, 0 cleared.
- Verify re-read the source records of 12 evidence and found no discrepancy.
- 4 coverage gaps lie on the paths of this event (see Coverage).
- Note: trust root applied: valid evidence signed by a key now revoked counts as revoked\_key (downgrade only; re-import to upgrade)
- Note: no policy attached to postgres://db.example.com:5432/app.public.photo\_uploads; defaulting to use trigger

## Findings

### Policy builtin:default-use

trigger use, source postgres://db.example.com:5432/app.public.photo\_uploads. Affected 3, needs review 0, cleared 0.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **AFFECTED** | sha256:2329964a2db7 | photos-clean-v1.tar | dataset |  | use trigger; backed by \[execution,integrity\] |
| **AFFECTED** | sha256:840bef319f51 | s3://example-raw/photos-2026-10/ | artifact |  | use trigger; backed by \[execution\] |
| **AFFECTED** | sha256:a3bc7702f692 | vit-ft-photos.safetensors | model |  | use trigger; backed by \[execution,integrity\] |

#### AFFECTED: sha256:2329964a2db7

Digest: sha256:2329964a2db786cff53a3dc9a2775c525b70835b0a3c3ce8070152b942af509d

1. postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; sha256:840bef319f51 **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; verify skipped; ref 0193a1c0-5c2e-7d40-9f00-00000000aa02
2. sha256:840bef319f51 -\[built\_from\]-&gt; sha256:2329964a2db7 **\[affected\]**: use trigger; backed by \[execution,integrity\]
   - execution; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl

#### AFFECTED: sha256:840bef319f51

Digest: sha256:840bef319f5145c6677be7ee060e63860bac3b8b949bfb0ae7eab81dfbab0bd4

Joined by URI (name), not digest: openlineage dataset s3://example-raw/photos-2026-10/ at s3://example-raw/photos-2026-10

1. postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; sha256:840bef319f51 **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; verify skipped; ref 0193a1c0-5c2e-7d40-9f00-00000000aa02

#### AFFECTED: sha256:a3bc7702f692

Digest: sha256:a3bc7702f6926ee71d4d71cfda353f73b9f361cc6f2cd5bb25199f2db80b6d66

1. postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; sha256:840bef319f51 **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; verify skipped; ref 0193a1c0-5c2e-7d40-9f00-00000000aa02
2. sha256:840bef319f51 -\[built\_from\]-&gt; sha256:2329964a2db7 **\[affected\]**: use trigger; backed by \[execution,integrity\]
   - execution; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer ci-runner-2026; source ../slsa-build/preprocess.intoto.jsonl
3. sha256:2329964a2db7 -\[built\_from\]-&gt; sha256:a3bc7702f692 **\[affected\]**: use trigger; backed by \[execution,integrity\]
   - execution; recorded verification: valid; verify ok; signer gpu-runner-2026; source ../slsa-build/train.intoto.jsonl
   - integrity; recorded verification: valid; verify ok; signer gpu-runner-2026; source ../slsa-build/train.intoto.jsonl

## Coverage

Valid means: re-verified from source records.

### On the paths of this event

| Gap | Item |
|---|---|
| edges\_without\_valid\_signed\_evidence | postgres://db.example.com:5432/app.public.photo\_uploads -\[airflow://scheduler.example.com/photos.export\_uploads\]-&gt; sha256:840bef319f51 |
| artifacts\_without\_digest | postgres://db.example.com:5432/app.public.photo\_uploads |
| datasets\_without\_version | postgres://db.example.com:5432/app.public.photo\_uploads |
| artifacts\_joined\_by\_name | sha256:840bef319f51 |

### Whole graph

8 artifacts (1 models, 3 datasets; not evaluated as model or dataset: artifact 4), 7 edges.

| Gap | Count | Meaning |
|---|---|---|
| declared\_only\_edges | 0/7 (0.0%) | edges with only declared evidence, or none |
| edges\_without\_valid\_signed\_evidence | 2/7 (28.6%) | edges with no evidence whose verification is valid |
| artifacts\_without\_digest | 2/8 (25.0%) | artifacts with no digest |
| datasets\_without\_version | 2/3 (66.7%) | datasets with neither a digest nor a recorded version |
| models\_without\_inputs | 0/1 (0.0%) | models with no incoming edge: their inputs are not recorded |
| models\_without\_signed\_provenance | 0/1 (0.0%) | models with inputs, none backed by signed provenance (execution evidence that is valid) |
| artifacts\_joined\_by\_name | 1/8 (12.5%) | artifacts joined to an OpenLineage dataset by URI (name), not digest |

## Verify

Re-read 12 evidence: ok 10, skipped 2. Discrepancies: 0.

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Some paths cross an artifact joined to an OpenLineage dataset by URI only (a name, not a digest): the two records name the same location, which does not prove they describe the same content.
