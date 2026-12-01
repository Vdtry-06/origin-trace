# Predictions: RFC 0001 trials on the development set

Written and committed **before** any trial code exists and before anything is run. The protocol is [RFC 0001 §7](../../docs/rfc/0001-source-conditional-influence.md#7-development-set-protocol-fixed-before-running). This file is never edited after the run; the report compares against it.

**Development set.** The case study's 27 (source, artifact) pairs. Nothing here or in the results supports a claim; the final evaluation needs a new pipeline (RFC §5).

The only data looked at for these predictions:
- the committed case-study results (`case-study/results/gt.json`, `evidence.json`);
- the seed standard deviations computed from `gt.json` for the plan (table in §1).

## 0. Implementation choices fixed now

These fill in details that §7 leaves open. They are fixed before running.

1. **(d) seeds and noise.**
   - Seeds s = 0 and 1 use baselines R0, R1 and R2.
   - N_s(Y) = dis_E(Y in R_s, Y in R_{s+1}).
   - Attenuation at seed s replaces X by X from R_{s+1} and re-runs Y's step at seed s, with the other inputs from R_s.
2. **(d) stderr.** The score is averaged over the 2 seeds.
   - stderr = sqrt(s²/2 + se_E²), where s² is the sample variance of the 2 per-seed scores.
   - se_E² = mean over seeds of (Δ(1−Δ) + N(1−N)) / |E|, divided by 2.
   - This counts E sampling twice, on purpose (conservative): with 2 seeds, s² alone can be near 0 by chance.
3. **(d) "step 1 alone".** It is the per-edge max-min analysis with one change. For each source S and each model Y in its frontier, the score of the path S → … → Y is replaced by the conditional score max(0, Δ_S(Y) − N(Y)), with its stderr. Edges after the frontier keep their case-study scores. Paths are then combined by max-min, as the tool does.
4. **Full (d).** It is §7.2 steps 1–5: frontier, attenuation, propagation and verdict, with no max-min.
5. **Datasets** (P1, P2) keep their exact case-study values in both variants. They are not among the 12 errors.
6. **app** is D (`build_app` serves D). Its Δ and N equal D's for every source except S4, where Δ = 0 exactly.
7. **(a)** follows §7.3:
   - windows {w, w+1, w+2} mod 8, for w = 0…7;
   - held-out labels come from the other 5 seeds, using e pairs whose two seeds are both in that set;
   - the official labels are the 27 committed ones.

## 1. Basis: seed variance from `gt.json` (8 seeds, test set)

| Pair | score (8 seeds) | sd(d) | sd(e) | se at k = 3 | seeds needed to clear |
|---|---|---|---|---|---|
| S1 → A' | +0.0654 | 0.0254 | 0.0125 | 0.0163 | – (affected) |
| S1 → M | −0.0063 | 0.0157 | 0.0156 | 0.0128 | 8 |
| S1 → D, app | −0.0147 | 0.0229 | 0.0142 | 0.0156 | 5 |
| S2 → M | +0.0156 | 0.0191 | 0.0156 | 0.0142 | – (ambiguous) |
| S3 → A' | +0.0060 | 0.0072 | 0.0125 | 0.0083 | – (ambiguous) |
| S3 → M | −0.0468 | 0.0079 | 0.0156 | 0.0101 | 2 |
| S3 → D, app | −0.0511 | 0.0077 | 0.0142 | 0.0094 | 2 |
| S5 → A | −0.0017 | 0.0207 | 0.0080 | 0.0128 | 15 |
| S5 → A' | −0.0345 | 0.0019 | 0.0125 | 0.0073 | 2 |
| S5 → M | −0.0363 | 0.0042 | 0.0156 | 0.0093 | 2 |
| S5 → D, app | −0.0451 | 0.0062 | 0.0142 | 0.0090 | 2 |
| S6 → B | −0.0041 | 0.0215 | 0.0091 | 0.0135 | 11 |
| S6 → M | −0.0257 | 0.0077 | 0.0156 | 0.0100 | 2 |
| S6 → D, app | −0.0280 | 0.0044 | 0.0142 | 0.0086 | 2 |

## 2. (a) Budgeted ground truth, k_a = 3, all 5 flagged sources (18 re-runs, 32% of GT)

Prediction per error, in most windows. The basis is score + 2·se(3) against τ = 0.01 (margin 0.005).

| Error | Prediction | Why |
|---|---|---|
| S1 → M | **needs_review** | −0.006 + 0.026 > τ; needs about 8 seeds |
| S1 → D, app | **needs_review** | −0.015 + 0.031 > τ; needs about 5 seeds |
| S5 → A | **needs_review** | −0.002 + 0.026 > τ; needs about 15 seeds |
| S5 → A', M, D, app | **cleared** | scores −0.035 to −0.045, well below τ − 2·se |
| S6 → B | **needs_review** | −0.004 + 0.027 > τ; needs about 11 seeds |
| S6 → M | **cleared**, marginal | −0.026 + 0.020 = −0.006 < τ − margin, but close; review in some windows |
| S6 → D, app | **cleared** | −0.028 + 0.017 < 0.005 |

- **Summary:** all 12 errors leave `affected` (7 cleared, 5 needs_review). This meets the "at least 6 of 12" criterion.
- **Truly affected pairs** stay `affected`: S1 → A' (+0.065), S2 → B, D, app, and the required and dataset rows. Recall is 1.0 with ambiguous pairs counted as not affected.
- **S2 → M** (ambiguous, +0.016) is `affected` in some windows and `needs_review` in others.
- **Precision** (ambiguous as affected) is about 0.9–1.0, against 0.407 for ancestry. It is **biased upward against the official labels**, because the windows reuse the runs that define them.
- **Main risk: S3 → A'** (ambiguous, +0.006, se 0.008).
  - A window clears it only if its score falls below about −0.007. That is about 6% per window, and 8 windows give a sizeable chance that one does.
  - **Predicted probability that (a) is dropped by a false clearance in some window, against held-out labels: about 30%.** It is lower if the held-out label of S3 → A' comes out `not_affected` (its score is right at δ/2).
- **k_a = 2** (21%): more `needs_review`, and S6 → M stays under review. **k_a = 4** (43%): S1 → D and app become clearable in some windows.

## 3. (d) Source-conditional edges with attenuation (2 seeds, E = 2,000)

### 3.1 Expected attenuation coefficients
- **a(A → A'): about 0.7–1.1.** Fine-tuning a differently initialised A gives a model about as far from A'⁰ as A¹ is from A⁰.
- **a(A' → M) and a(B → M): above 3, likely capped.** In a seed, A and B share their initialisation (`init_big(seed)`), and that is what makes weight averaging work. The protocol replaces one input with its R_{s+1} version, which has a **different initialisation**, and averages it with the other input's R_s version. The merged model should degrade badly, so dis(M) ≫ dis(X). The protocol is fixed, so this is predicted, not fixed. A same-initialisation perturbation would be a post-hoc change, and if tried it is reported as exploratory.
- **a(M → D): about 0.4–1.0.** M from R_{s+1} is a proper merge, and the distillation step's own noise on E is 0.041.
- **a(D → app) = 1** by definition.

### 3.2 Predictions per error

| Error | Step 1 alone | Full (d) | Why |
|---|---|---|---|
| S1 → M | affected (not addressed) | **affected** | Frontier A': Δ ≈ 0.13 vs N ≈ 0.065. Through merge with a ≫ 1, Δ(M) is capped at 1. |
| S1 → D, app | affected (not addressed) | **affected** | Δ(D) = a(M → D) · 1 ≈ 0.4–1.0, far above N(D) ≈ 0.09 |
| S5 → A | **needs_review** | **needs_review** | Frontier A: score ≈ −0.002, stderr ≈ 0.016; affected by chance in about 20% |
| S5 → A' | **needs_review** | **needs_review** (affected about 30%) | Step 1: bounded by S5 → A. Full: Δ(A') ≈ a · 0.075 ≈ 0.07 vs N ≈ 0.065 |
| S5 → M | **needs_review** | **affected** | Full: the merge amplification |
| S5 → D, app | **needs_review** | **affected** | Full: inherits M |
| S6 → B | **needs_review** | **needs_review** | Frontier B: score ≈ −0.004, stderr ≈ 0.018; cannot be cleared on this E (RFC §7.1) |
| S6 → M | **needs_review** | **affected** | Full: the merge amplification |
| S6 → D, app | **needs_review** | **affected** | Full: inherits M; the frontier part at D (P2 without S6, M at baseline) is small |

- **Step 1 alone: reverses about 7–9 of the 9 errors from failure mode 1, all to `needs_review` and none to `cleared`.** Each frontier score has a chance of about 20% to reach τ, so "at least 5 of 9" holds with about 70% probability. It does not touch the 3 dilution errors.
- **Full (d): reverses neither M nor D for S1, so (d) step 2 is stopped (RFC §6).** Confidence is about 80%; the cause is the merge amplification in §3.1.
- **Full (d) adds false positives:** S3 → M, D, app, which are `needs_review` today, become `affected` through the merge. Under step 1 alone they stay `needs_review`.
- **False clearances:** none predicted in either variant. The stderr from 2 seeds is about 0.016 or more, so nothing near τ can be cleared. S4 → app is the only `cleared` row, which is correct (Δ = 0).

### 3.3 Checks and cost
- **Reproducibility checks pass:**
  - R0 digests match `evidence.json`;
  - frontier re-runs on the test set match `gt.json` d[S][Y][0] exactly.
- **ML re-runs:**
  - R0, R1 and R2;
  - frontier re-runs for S1, S2, S5 and S6 at 2 seeds;
  - attenuation re-runs (fine-tune, merge, distill) at 2 seeds.
- **Estimated wall time:** under 1 minute of training on the case-study laptop, about 10–20% of the ground truth's 326 s. Data loading and torch start-up come on top.
- **The ground truth is not re-run.**

## 4. What would change the plan
- **If step 1 alone passes and full (d) fails as predicted:** keep step 1 as the fix for failure mode 1. Dilution remains open, and the RFC records that the attenuation measure is confounded by merges that rely on a shared initialisation.
- **If (a) passes:** it goes to the final pipeline as the budgeted ground truth, with its cost scaling stated.
- **If (a) fails** on S3 → A': record that 3 seeds cannot separate a pair at δ/2.
