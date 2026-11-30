# origin-trace

**Evidence-typed lineage and revocation impact analysis for AI artifacts.**

When a dataset's usage right is withdrawn, which models have to be retrained, unlearned or re-reviewed? And on what evidence?

Most lineage tools answer by walking ancestry: every descendant is "affected". That over-remediates models that only *read* the data and under-informs auditors about *why*. origin-trace takes a different approach:

- every derivation edge carries **typed evidence**: `declared`, `integrity`, `execution`, `influence`;
- every policy has a **trigger**: `use` (any derivation counts, as with typical licences) or `influence` (only measurable influence above a threshold counts, as with consent or unlearning obligations);
- every revocation event is one of four **types**: `key_revoked`, `artifact_revoked`, `dataset_right_revoked`, `derived_right_revoked`.

The result for each descendant is `affected`, `needs_review` or `cleared`, plus the exact path and the evidence that decided it.

> **Scope, honestly stated.** origin-trace is an integration layer over existing standards (in-toto / SLSA attestations, OpenLineage, W3C PROV, ODRL concepts). It is not a new provenance standard. Today it does **not** cryptographically verify attestations; signer IDs are recorded and used for key-revocation analysis, and integrity evidence is checked against artifact digests. See the [roadmap](#roadmap).

## Install

```sh
go install github.com/Vdtry-06/origin-trace/cmd/origin-trace@latest
```

Single static binary, zero dependencies outside the Go standard library.

## Example

[`examples/model-lineage/graph.json`](examples/model-lineage/graph.json):

```
D (dataset) ──trained_on──▶ M1 ──merged_from──▶ M2 ──distilled_from──▶ M4
M0 ──fine_tuned_from──▶ M1        M3 ──merged_from──▶ M2
D ──read_during_preprocessing──▶ M6   (influence measured: 0.0)
D ──trained_on (declared only)──▶ M7
```

D has two policies: a non-commercial licence (`use` trigger) and a consent obligation (`influence` trigger, threshold 0.05). The owner withdraws the right to use D:

```console
$ origin-trace impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D

policy lic-D (trigger=use)  affected=4 needs_review=1 cleared=0
  AFFECTED      M1  use trigger; backed by [execution,integrity,influence]
  AFFECTED      M2  use trigger; backed by [integrity]
  AFFECTED      M4  use trigger; backed by [execution,influence]
  AFFECTED      M6  use trigger; backed by [execution,influence]
  NEEDS_REVIEW  M7  evidence [declared] not accepted by policy

policy consent-D (trigger=influence, threshold=0.05)  affected=1 needs_review=3 cleared=1
  AFFECTED      M1  influence 0.31 >= threshold 0.05
  NEEDS_REVIEW  M2  evidence [declared,integrity] not accepted by policy
  NEEDS_REVIEW  M4  evidence [declared,integrity] not accepted by policy
  NEEDS_REVIEW  M7  evidence [declared] not accepted by policy
  CLEARED       M6  influence 0 < threshold 0.05
```

Compare with the ancestry baseline (`-mode ancestry`), which marks all five descendants affected under both policies.

The same data shows why the evidence types must stay separate. M6 *read* D (execution evidence), so the licence applies. Ablation shows D did not *influence* M6, so the consent obligation does not.

## Commands

| Command | Purpose |
|---|---|
| `origin-trace validate <graph.json>` | Schema, references, acyclicity, digest consistency |
| `origin-trace impact -g <graph> -e <type>:<target> [-mode evidence\|ancestry] [-policy ID] [-o text\|json]` | Revocation impact analysis |
| `origin-trace dot <graph.json>` | Graphviz export (`\| dot -Tsvg > lineage.svg`) |

Exit code `3` means the event affects something. You can use it as a CI gate.

## How propagation works

For each edge, the policy gives a verdict:

| Verdict | When |
|---|---|
| propagate | `use` trigger and at least one accepted, valid evidence; or `influence` trigger and score ≥ threshold |
| review | no accepted evidence, or `influence` trigger without a measurement |
| block | `influence` trigger and measured score < threshold |

An artifact's status is the best path from the source, and each path is only as strong as its weakest edge (`max` over paths of `min` over edges, ordered `cleared < needs_review < affected`). Integrity evidence whose digests no longer match the artifact is ignored.

| Event | Rule |
|---|---|
| `dataset_right_revoked`, `derived_right_revoked` | Propagate the source's attached policies (default: `use`) |
| `artifact_revoked` | Built-in `use` policy: anything derived from a withdrawn artifact is affected |
| `key_revoked` | Edges with evidence signed by the key → target `needs_review`. Revoking a key does not by itself revoke a usage right |

## Roadmap

- [ ] Import in-toto / SLSA provenance (DSSE envelopes) and OpenLineage RunEvents into the graph
- [ ] Verify DSSE signatures against a trust root; drop evidence from untrusted or revoked keys
- [ ] ODRL import for policy expression; multi-policy combination and conflict reporting
- [ ] C2PA manifest ingest (ingredients → edges)
- [ ] Synthetic benchmark: precision/recall of affected sets against retrain-ablation ground truth, vs. the ancestry baseline

## License

[Apache-2.0](LICENSE)
