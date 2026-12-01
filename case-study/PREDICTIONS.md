# Predictions (written before any ground truth or evidence was measured)

Committed before running the cheap evidence or the ground truth. At this point only the baseline pipeline had been run for seeds 0 and 1: test accuracy A 0.852/0.866, B 0.855/0.858, A' 0.862/0.861, M 0.845/0.858, D 0.824/0.837. M is within 3 points of min(A', B), so the weight-average merge is kept.

**Ground truth as defined.** For a withdrawn source S and an artifact Y downstream, `d_s` is the share of test predictions that change between the original and the re-run without S, with the same seed s. `e_s` is the share that changes between seeds s and s+1, with the same data. *Affected* means mean(d) − mean(e) > δ = 0.01 **and** min(d) > max(e). *Not affected* means mean(d) − mean(e) ≤ δ/2 and not min(d) > max(e). Anything else is *ambiguous*. For datasets (P1, P2), d is the share of rows that change, and e = 0.

**Key expectation.** Seed noise between two MLPs at about 85% accuracy should be large: several percent of test predictions, likely 6–10%. Removing a source changes the data order in every downstream training run, so a same-seed comparison then behaves much like a different-seed one. This means **an influence smaller than the seed noise will read as "not affected"**, even when it is real.

## Per source

| Source | Downstream | Predicted ground truth | Why |
|---|---|---|---|
| S1 web-a | P1, A, A', M, D, app | **all affected** | P1 becomes empty and A is not produced, so both differ entirely. A' must be trained from scratch on S3 (5,000 examples), which is far from a fine-tuned A, and M and D inherit that. The least certain is D: distillation on the same P2 transfer set may absorb part of the change, so D could come out *ambiguous*. |
| S2 web-b | P2, B, M, D, app | **all affected** | P2 shrinks to the 500 noisy S6 examples, so B collapses. M averages in a much worse B, and D loses most of its transfer set. |
| S3 curated | A', M, D, app | **probably not affected, or ambiguous** | Without S3, A' is just A. Three epochs of fine-tuning at a low learning rate change only a few percent of predictions, likely less than the seed noise. M and D dilute it further. |
| S4 eval-holdout | app | **not affected** | S4 only feeds the evaluation report; the served predictions are D's. d = 0 exactly. |
| S5 dedup-ref | P1, A, A', M, D, app | **P1 affected; the models not affected (maybe ambiguous)** | Removing S5 puts back about 7% of S1 into P1 (dataset change ≈ 0.065 > δ). For the models, 7% more similar data plus a new data order should look like seed noise. This is the interesting case: S5 is read but never trained on, yet it does change P1. |
| S6 noisy-small | P2, B, M, D, app | **P2 affected; the models not affected (maybe ambiguous)** | P2 loses 500 of 20,500 rows (≈ 0.024 > δ). Removing 2.4% of the data, even noisy, should be within seed noise for B and everything after it. |

## What we expect the tool to do

Cheap evidence measures each edge locally (one step re-run, one seed, on 2,000 held-out examples), and the tool combines edges by max-min:

- **S4:** the local score for S4 → app is 0, so `evidence` clears the app. This should be correct, and ancestry flags it as a false positive.
- **S5 and S6: likely false positives for `evidence` too.** Their dataset edges score above τ (≈ 0.065 and 0.024), and the next edge, P → model, is a *required input* that scores 1. The min along the path stays above τ, so the models are marked affected, while we expect the ground truth to say not affected. Local ablation of a required input overstates how much a small change to that input matters. That is a known weakness of the cheap evidence, not a bug.
- **S3:** the local score of S3 → A' compares A with A' on the same seed. This is the same quantity as the ground truth's d, but without the seed-noise correction across seeds, so it may exceed τ while the ground truth says not affected. Expect a disagreement here.
- **Ancestry** has full recall by construction, and its precision depends on how many of S3, S5 and S6's descendants are truly not affected.

If these predictions hold, the case study will show `evidence` helping mainly on S4-like read-only edges, and not on small data changes. Under this ground truth those changes look like noise, but the local evidence treats them as influence.
