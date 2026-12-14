# Example: importing influence measurements

This example adds a signed influence report to the [model-lineage](../model-lineage) graph. Under the consent policy `consent-D` (influence trigger, threshold 0.05, `clear_margin` 0.02, `influence_methods: ["ablation-retrain"]`), two artifacts that were `needs_review` get a decision:

| Artifact | Before | After | Why |
|---|---|---|---|
| M7 | needs_review | **cleared** | D → M7 measured at 0.0008 ± 0.0008 |
| M2 | needs_review | **affected** | M1 → M2 measured at 0.1945 ± 0.0025 |
| M4 | needs_review | needs_review | M2 → M4 has only a `teacher-agreement` score, which `consent-D` does not count |

| File | Contents |
|---|---|
| `ablation.py` | toy ablation that writes the report |
| `influence-report.json` | the report it wrote |
| `influence-report.intoto.jsonl` | the same report as a signed in-toto Statement (DSSE) |
| `trust.json` | the public key that verifies it |
| `sign.go` | regenerates the signed report and `trust.json` (key in memory only) |
| `graph.json` | `../model-lineage/graph.json` after importing the signed report with `-trust` |

## The numbers are an illustration

`ablation.py` trains a logistic regression on scikit-learn's digits dataset, with and without part of the training data, and reports the relative accuracy drop. It repeats this over 5 train/test splits and reports the mean score with its standard error (`stderr`). M7 is cleared only because 0.0008 + max(`clear_margin` 0.02, 2 × 0.0008) is below the threshold 0.05. It is **not** a training-data attribution method. Its scores were measured on toy data, not on the artifacts D, M1, M2 or M7, which are fictional. The point is the shape of a measurement and of the report.

The report refers to artifacts by full digest, so the signature binds the measured content rather than a name in the graph. The subject of the signed Statement lists the `to` digests.

## Rebuild

From the repository root:

```sh
cd examples/influence
python ablation.py --measured-at 2026-11-20T09:00:00Z \
  --measure sha256:1d9f0c7a sha256:7a7b7c7d random:0.2 \
  --measure sha256:51c0de77 sha256:2b8a6f40 classes:0,1 > influence-report.json
cd ../..
go run examples/influence/sign.go
cd examples/influence
cp ../model-lineage/graph.json graph.json
go run ../../cmd/origin-trace import influence influence-report.intoto.jsonl -into graph.json -trust trust.json
```

The committed report was produced with scikit-learn 1.7.1 and numpy 2.2.6. Other versions may give slightly different scores. `ablation.py` needs Python with numpy and scikit-learn, and CI does not run it. CI does re-run the import, compares the result with `graph.json`, and checks that M7 is cleared and M2 affected.

```console
$ origin-trace impact -g graph.json -e dataset_right_revoked:D -policy consent-D
event: dataset_right_revoked D   mode: evidence
note:  2 models have no recorded inputs and cannot be evaluated: M0, M3
note:  2 cleared results rest on influence measurements, which are experimental: a per-edge score does not compose over several steps, so check a clearance before relying on it (docs/limits.md)

policy consent-D (trigger=influence, threshold=0.05)  affected=2 needs_review=1 cleared=2
  AFFECTED      M1  influence 0.31 >= threshold 0.05
  AFFECTED      M2  influence 0.195 >= threshold 0.05
  NEEDS_REVIEW  M4  influence measured only by [teacher-agreement], not in influence_methods [ablation-retrain]
  CLEARED       M6  influence 0 + margin 0.02 < threshold 0.05 (unverified)
  CLEARED       M7  influence 0.0008 + margin 0.02 < threshold 0.05
```

The first note comes from the model-lineage graph. M0 and M3 are models whose own inputs are not recorded, so the analysis cannot tell whether D reached them. It changes no result. The second note says that the two clearances rest on influence measurements, which are experimental.

M7's clearance has no `(unverified)` mark: it rests on a measurement whose signature verified. M6's rests on the unsigned report in the original graph.
