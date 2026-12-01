# RFC 0001: Source-conditional multi-hop influence

| | |
|---|---|
| Status | Development-set trials concluded: (a) rejected, (d) step 2 stopped, (d) step 1 passed its criterion but cleared no additional pair and avoided a false clear only through the score clamp; direction paused. Results: [0001-dev-results.md](0001-dev-results.md). |
| Created | 2026-12-01 |
| Amended | 2026-12-01: §7 added; the (d) stopping criterion counts distinct artifacts; (a) is named budgeted ground truth. All before any trial was run. |
| Depends on | [Case study](../case-study.md) (v0.9.0), [influence report v0](../schemas/influence-report.json) |

This RFC asks one question: **can origin-trace estimate, at low cost, whether withdrawing a data source changes an artifact several steps downstream?** It reviews what existing work already answers and proposes candidate methods with their costs and assumptions. It extends the influence report format for source-to-target measurements, and fixes the evaluation plan and the stopping criteria before any code is written.

It is not a research contribution. Every candidate method below is an application of existing techniques. What origin-trace could add is listed honestly in [§2.3](#23-what-origin-trace-would-add-and-what-it-would-not).

## 1. Problem

For a source S and an artifact Y downstream of it, define

> **I(S, Y)**: the change in Y's behaviour caused by withdrawing S from the pipeline and re-running everything between S and Y.

The case study measures I(S, Y) as the share of test predictions that change, beyond the change caused by seed alone (k = 8 seeds; criterion in [the case study](../case-study.md#how-influence-is-measured)). That is expensive: 326 s of re-training against 8 s for the cheap evidence on that pipeline.

The tool today estimates I(S, Y) from **per-edge** scores, by max-min along the path. Each score comes from a local ablation: re-run the one step that produces Y without input X, with one seed. On the case study this produced **12 wrong "affected" verdicts out of 27 pairs**, and no wrong clearance ([case study, "Why per-edge evidence does not help here"](../case-study.md#why-per-edge-evidence-does-not-help-here)). They have two causes.

### 1.1 Failure mode 1: part of an input is not the whole input

The edge P2 → B scores **1** because B cannot be trained without P2 at all. The question for S6, however, is what happens when **500 of P2's 20,500 rows** disappear (S6 → P2 scores **0.024**). Max-min gives min(0.024, 1) = 0.024 > τ = 0.01, so B is marked affected. The ground truth says B is **not affected**: mean prediction change 0.0815 against seed noise 0.0856. The same happens through P1 → A for S5, the deduplication reference.

The two scores answer different questions, "does B depend on P2?" and "does P2 depend on S6?". **No per-edge score can say how much of B's dependence on P2 is a dependence on S6's part of P2.** Five of the 12 errors come from S5, and four from S6.

### 1.2 Failure mode 2: influence is diluted by merge and distillation

Without S1, A' changes beyond seed noise (mean change 0.1302 against 0.0648: affected). One step later, M is the weight average of A' and B. There the change is 0.0770 against a seed noise of 0.0833: **not affected**. D, distilled from M, gives 0.0799 against 0.0945: not affected. Each local edge on the way scores above τ (A' → M 0.074, M → D 0.050), so max-min keeps the path above τ, and M, D and app are marked affected. Three of the 12 errors are these.

Both failures have the same root: **influence measured edge by edge does not compose into source-to-artifact influence**, under max-min or under any other rule that only sees the per-edge numbers. The case study's sample is small (27 pairs; no precision difference is statistically significant), so these are the failure modes to fix, not a measured error rate.

## 2. Related work

Each entry was read from its original paper; the URL and year are given. Claims about a paper are limited to what its abstract or the cited pages state.

| Work | What it solves | Relevance here |
|---|---|---|
| **Influence functions**: Koh & Liang, *Understanding Black-box Predictions via Influence Functions*, ICML 2017. [arXiv:1703.04730](https://arxiv.org/abs/1703.04730) | Traces a model's prediction "through the learning algorithm and back to its training data" using gradients and Hessian-vector products. The theory needs smoothness and convexity; the authors show approximations "can still provide valuable information" on non-convex models where the theory breaks down. | Per-example, single model, single training run. No pipeline stages, merges or filters. |
| **Group effects**: Koh, Ang, Teo & Liang, *On the Accuracy of Influence Functions for Measuring Group Effects*, 2019. [arXiv:1905.13289](https://arxiv.org/abs/1905.13289) | Studies removal of *large groups*, explicitly including "apportion credit between different data sources". Finds that predicted and actual group effects correlate "surprisingly well … even if the absolute and relative errors are large". Its theory shows this need not hold in general. | Closest to "remove a source", but for one model trained on the union. Correlation, not calibrated magnitude, which a threshold τ needs. |
| **Second-order group influence**: Basu, You & Feizi, ICML 2020. [arXiv:1911.00418](https://arxiv.org/abs/1911.00418) | Notes the first-order approximation "can be loose" when removing a group changes the parameters a lot. Second-order terms improve the correlation with ground truth, shown for linear models. | Same single-model setting; the evidence is for linear models. |
| **Data Shapley**: Ghorbani & Zou, *Data Shapley: Equitable Valuation of Data for Machine Learning*, 2019. [arXiv:1904.02868](https://arxiv.org/abs/1904.02868) | Defines an equitable value of each datum for predictor performance, estimated with Monte Carlo and gradient methods. | Values data for **performance**, not for whether a prediction changes. Monte Carlo needs many re-trainings. A source-level (group) version is a natural cousin of candidate (b). |
| **Datamodels**: Ilyas, Park, Engstrom, Leclerc & Madry, *Datamodels: Predicting Predictions from Training Data*, 2022. [arXiv:2202.00622](https://arxiv.org/abs/2202.00622) | Fits g(1_{S'}) ≈ f(x; S') for a fixed target x over random subsets S'. A linear g is enough to predict model outputs and "the effect of dataset counterfactuals". It studies *model classes*, including seed variation, not one trained model. Cost on CIFAR-10: **m = 300,000 models** at α = 50%; about 40,000 models/day on 8×A100 (§3.1). | Treats the learning algorithm as a black box, so a **whole pipeline** can be the algorithm. With sources instead of examples as features, d drops from 50,000 to about 6, which is candidate (b). |
| **TRAK**: Park, Georgiev, Ilyas, Leclerc & Madry, *TRAK: Attributing Model Behavior at Scale*, 2023. [arXiv:2303.14186](https://arxiv.org/abs/2303.14186) | Matches datamodels with "only a handful of trained models", 100–1000× faster (Fig. 1). It assumes θ* minimises the empirical loss over one training set S (eq. 1), a differentiable model, and that a group's effect is the **sum** of its members' scores (Def. 2.3). | Grouping by source is a sum over the source's examples, which is candidate (c). It needs a single training objective; dedup filtering, weight averaging and distillation are outside eq. 1. |
| **Multi-stage influence**: Chen, Si, Li, Chelba, Kumar, Boning & Hsieh, *Multi-Stage Influence Function*, 2020. [arXiv:2007.09081](https://arxiv.org/abs/2007.09081) | Tracks fine-tuned predictions back to **pretraining** data, with pretrained embeddings fixed or updated. | Two stages, pretrain → fine-tune. Merge, distillation and filtering are not covered. |
| **Scalable multi-stage influence for LLMs**: Bao et al., IJCAI 2025. [arXiv:2505.05017](https://arxiv.org/abs/2505.05017) | Extends multi-stage influence to full-parameter fine-tuning of LLMs, scaled with EK-FAC. | Same two-stage shape, at scale. |
| **Distillation**: Jagielski, Nasr, Choquette-Choo, Lee & Carlini, *Students Parrot Their Teachers: Membership Inference on Model Distillation*, 2023. [arXiv:2303.03446](https://arxiv.org/abs/2303.03446) | Shows distillation "provides only limited privacy": membership of the teacher's training data can be inferred through the student, strongest when student and teacher sets are similar. | A *membership* signal survives distillation, while in the case study the *prediction-change* signal from S1 fell below seed noise after merge and distillation. These measure different things. Influence through distillation depends on the measure, which matters for §5. |
| **Source-level removal at training time**: Bourtoule et al., *Machine Unlearning* (SISA), IEEE S&P 2021. [arXiv:1912.03817](https://arxiv.org/abs/1912.03817) | Shards and slices training so that removing data needs only partial re-training: 4.63× (Purchase) and 2.45× (SVHN) faster than from scratch. | It makes removal cheap rather than predicting its effect. A pipeline built this way makes candidate (a) cheaper. |
| **Data-mixture recovery from weights (WARP)**: Huang, Goyal, Cooper & Sala, *WARP: Weight-Space Analysis for Recovering Training Data Portfolios*, 2026, ICML 2026 Workshop on Weight-Space Symmetries. [arXiv:2607.01686](https://arxiv.org/abs/2607.01686) | Recovers the **domain mixture proportions** of a fine-tuned model from its released weights and the base model, without the training data or intermediate checkpoints. It needs a small probing set with known domain labels. It interpolates between base and fine-tuned weights with **model merging** to build *pseudo-checkpoints* that stand in for the missing training trajectory (§3.1). It then maps per-domain gradient alignment to proportions with a softmax readout or an MLP. Reported MAE is as low as 0.046 (BERT) and 0.104 (GPT-2). | WARP answers **"what share of the training data came from source S?"**, not **"does withdrawing S change Y?"** (I(S, Y)). A share is not an effect: S6 is 2.4% of P2, yet withdrawing it does not change B beyond seed noise. WARP covers one fine-tuning step from a known base. Merging is a tool to simulate that step, not a pipeline step whose influence is traced. A source used only to filter (S5) leaves no share to recover. It could serve as a cheap signal that S was **used** in Y, which is the `use` trigger, not `influence`. |
| **STRIDE**: Dagli, Harrasse, Zhang, Draye, Abdullah, Schölkopf & Jin, *STRIDE: Training Data Attribution via Sparse Recovery from Subset Perturbations*, 2026. [arXiv:2606.05165](https://arxiv.org/abs/2606.05165) | Casts attribution as a set function F_x(A) over training subsets, like datamodels. It measures the perturbation response δ_x(A_k) = F_x(S) − F_x(S \ A_k) for K random subsets A_k and recovers per-example influence w by **sparse recovery** from y ≈ M w, where M is the subset membership matrix (eq. 4–6). It does not re-train per subset: it learns low-rank "steering operators" on a frozen model's activations that mimic the effect of each subset (§4.1). The paper assumes influence is **additive** over examples (Assumption 1) and **sparse**, for a model obtained by empirical risk minimisation over one training set (eq. 1). It reports state of the art for LLM pre-training attribution, 13× faster than previous art. | Directly relevant to candidate (b), the same subset → response → linear recovery scheme. Two differences matter. At source level, N is small (6 here), so the system is not underdetermined and sparse recovery is not needed. And STRIDE's steering operators simulate subset effects on **one** model trained by eq. 1; a pipeline with filtering, merging and distillation is not that. Its additivity assumption is the one the case study violates for sources (S5 matters only when S1 is present). |

The search covered attribution through knowledge distillation and attribution across multi-stage pipelines. It found work on explanation transfer between teacher and student and on membership inference (above). Model merging does appear in the reviewed work, in WARP, but as a technique to **simulate** a training trajectory between a base and a fine-tuned model, not as a pipeline step to attribute through. STRIDE estimates subset effects, but for one model trained by empirical risk minimisation. **In the reviewed literature, no data-attribution method traces a source's effect through a weight-averaging merge that is itself a step of the pipeline, or through a data-dependent filtering step.** That absence is a limit of this review, not proof that no such work exists.

### 2.1 What is already solved
- Per-example attribution for one model trained by loss minimisation (influence functions, TRAK), including group removal for that model, with known accuracy limits (group effects, second-order).
- Black-box prediction of counterfactual subsets of any learning algorithm (datamodels), at a cost of many training runs.
- Attribution across pretrain → fine-tune (multi-stage influence).
- Cheaper removal by construction (SISA).

### 2.2 What is not solved, for this problem
- Influence through **data-dependent steps that never train on the source**. S5 is only used to filter S1, so per-example methods give it no score at all: none of its examples is in any training set.
- Influence through **weight averaging and distillation** chained after other steps.
- A **calibrated magnitude** for a whole source: a value to compare with a threshold, not only a ranking or a correlation.

### 2.3 What origin-trace would add, and what it would not
- **Not** a new attribution method. Candidates (a)–(c) apply existing ideas. (d) is a repair of origin-trace's own composition rule.
- **Possibly useful:**
  - recording source-to-target measurements as signed, re-verifiable evidence bound to artifact digests across lineage from different producers (OpenLineage, in-toto), together with their method, seeds and evaluation set;
  - an evaluation harness with a re-training ground truth and pre-registered predictions on real pipelines.
  
  These are engineering and evaluation contributions. If the evaluation in §5 fails, they are what remains.

## 3. Candidate methods

All costs are in **pipeline re-runs**. One re-run of the case-study pipeline takes about 5.8 s on the laptop CPU used there (326 s of ground truth / 56 re-runs; k = 8 seeds × (1 + 6)). N is the number of sources, and k the number of seeds.

### (a) Budgeted ground truth: direct source ablation for flagged sources
**(a) is not a new estimation method.** It is the ground-truth measurement itself (withdraw S, re-run everything downstream, compare with seed noise), run with fewer seeds and only for flagged sources. What it tests is how few seeds and sources are enough, not a new way to estimate I(S, Y).

- **Method.** Run the per-edge analysis as today. For each source S with any `affected` or `needs_review` descendant, re-run the downstream pipeline without S for k_a seeds, and measure I(S, Y) for all its descendants at once, as the ground truth does. Spend at most a budget B of re-runs; sources beyond the budget keep their per-edge verdict.
- **Cost.** k_a × (number of flagged sources) re-runs, plus k_a baseline re-runs shared by all sources. **Each re-run is a re-training of the whole pipeline downstream of S**, so the cost grows as (number of flagged sources) × (cost of re-training the pipeline). It does not get cheaper as the pipeline grows, which is the case where per-edge evidence was meant to help. In the case study, 5 sources were flagged (all but S4). With k_a = 3: 3 × 5 + 3 = 18 re-runs ≈ 1.7 min, against 56 for the full ground truth.
- **Assumptions.**
  - Whoever runs the analysis can re-run the pipeline: same code, data access, and compute. Across organisational boundaries this often fails.
  - A small k_a estimates seed noise well enough. With k_a = 3, the "min(d) > max(e)" test is weak; §6 lists this.
- **What it fixes.** Both failure modes, because it measures I(S, Y) directly. It is the ground truth with fewer seeds.

### (b) Source-level datamodel
- **Method.** Treat the whole pipeline as the learning algorithm A, and the presence or absence of each source as the features (d = N instead of one feature per example). For random masks z ∈ {0,1}^N, run the pipeline on the kept sources and record, for each artifact Y and test example x, Y's output (e.g. the correct-class margin, as in Datamodels eq. 7). Fit g_Y(z) per artifact. I(S, Y) is the predicted change when z_S switches from 1 to 0, aggregated over the evaluation set.
- **Cost.** With N = 6, a linear model with pairwise interactions has 1 + 6 + 15 = 22 terms. Each mask needs several seeds because seed noise is large. A rough estimate is 64 masks × 2 seeds = 128 re-runs ≈ 12 min on the case-study pipeline, which is **more than the ground truth for N = 6** (56 re-runs). It only pays when N is large and the masks are reused across many artifacts and questions.
- **Assumptions.**
  - A low-order model of the masks is accurate. The case study already has an interaction: S5 only matters when S1 is present.
  - "Required" sources make the response non-smooth: without S1 there is no A at all.
  - The output measure fits the influence definition: prediction change is not linear in margins.
- **Prior work.** This is the datamodels framework ([arXiv:2202.00622](https://arxiv.org/abs/2202.00622)) with sources as features. STRIDE ([arXiv:2606.05165](https://arxiv.org/abs/2606.05165)) uses the same subset → response → linear recovery scheme at example level. It cuts the cost of each subset response with steering operators on one frozen model, and adds sparse recovery because K ≪ n. Neither part transfers directly. With N ≈ 6 sources, a plain least-squares fit on 2^N or fewer masks needs no sparsity. The steering-operator shortcut assumes one model trained by loss minimisation, which a pipeline with filtering and merging is not. What transfers is the evaluation habit: fit on random subsets, and check on held-out subsets (LDS).
- **What it fixes.** Both failure modes in principle, since it is end-to-end, at a cost that only falls below direct ablation for many sources.

### (c) Gradient attribution (TRAK-style) grouped by source, on the final model
- **Method.** Compute per-example attribution scores for the final model Y on the evaluation set, and sum the scores of each source's examples (Def. 2.3 additivity). Use a multi-stage influence variant where Y was fine-tuned.
- **Cost.** A handful of model copies and gradient features: minutes, not re-runs, and no re-training of the pipeline.
- **Assumptions.**
  - Y is a differentiable model trained by minimising a loss over a set that **contains the source's examples**.
  - Group effects are additive.
  - **It cannot see S5** (filtering only) or S4 (evaluation only); it gives them zero, which is right for S4 by coincidence and wrong in kind for S5.
  - Weight averaging (M) and distillation on another set (D) are outside the derivation. The "training set" of D is P2 *as labelled by M*, so S1's influence on D reaches it only through M's outputs.
- **What it fixes.** Possibly failure mode 1 for sources that are trained on (S6 inside P2). Not failure mode 2, and not filter-only sources.

### (d) Source-conditional edges with attenuation
- **Method.** Two changes to the per-edge analysis.
  1. Measure an edge **conditioned on the source**: for S → … → X → Y, re-run the step producing Y with **only S's part of X** removed, not the whole of X. For S6 that means B trained on P2 without S6's rows. That is still one local step, but only if S's part of X is identifiable, which holds for row-level data and fails for a model.
  2. Past the first model on the path, where "S's part" of a model is not separable, compose with a per-edge **attenuation coefficient** a(X → Y) = (change in Y) / (change in X), measured locally. Then I(S, Y) ≈ I(S, X) · a(X → Y), compared with seed noise.
- **Cost.** One local re-run per (source, first edge) for step 1, and one or two per edge for step 2, at one seed. That is close to today's cost (8 s on the case study), times the number of sources for step 1.
- **Assumptions.**
  - Row-level provenance of datasets is known: which rows of P2 came from S6. The case-study pipeline tracks it, but many pipelines do not.
  - Change propagates multiplicatively. This is exactly what failed for S1: A' changed by 0.13, but M only by about seed noise. Whether a locally measured coefficient predicts that is the open question.
  - One seed is enough to measure attenuation against seed noise.
- **What it fixes.** Failure mode 1 directly (step 1), and failure mode 2 only if attenuation composes.

| | Fixes part ≠ whole | Fixes dilution | Sees filter-only sources | Cost on case study | Key risk |
|---|---|---|---|---|---|
| (a) budgeted ground truth | yes | yes | yes | ≈ 18 re-runs | flagged sources × full re-training; few seeds |
| (b) source datamodel | yes | yes | yes | ≈ 128 re-runs | costs more than ablation for small N; interactions |
| (c) TRAK by source | partly | no | no | minutes, no re-runs | outside its assumptions for merge, distill, filter |
| (d) conditional edges + attenuation | yes | if attenuation composes | yes (step 1) | ≈ today | multiplicative composition may be false |

## 4. Influence report v1

v0 records **edge** measurements (`from → to` must be an existing edge). v1 adds **source → target** measurements and makes the measurement's conditions explicit. v0 documents stay valid.

```json
{
  "version": "origin-trace/influence-report/v1",
  "method": "source-ablation",
  "measured_at": "2026-12-01T12:00:00Z",
  "metric": "prediction-change-excess",
  "evaluation_set": { "digest": { "sha256": "…" }, "size": 10000, "ref": "fashion-mnist/t10k" },
  "seeds": [0, 1, 2],
  "results": [
    { "kind": "edge", "from": "sha256:…", "to": "sha256:…", "relation": "built_from", "score": 0.024, "stderr": 0.0 },
    {
      "kind": "source",
      "source": "sha256:…",
      "target": "sha256:…",
      "baseline": { "digest": "sha256:…", "seeds": [0, 1, 2] },
      "score": -0.0041, "stderr": 0.006,
      "seed_noise": 0.0856,
      "ref": "runs/s6-b.json"
    }
  ]
}
```

The values are illustrative. `score` and `seed_noise` of the source result are S6 → B from the case study (0.0815 − 0.0856); the digests, seeds and `stderr` are placeholders.

| Field | Rule |
|---|---|
| `version` | `origin-trace/influence-report/v1`. v0 is still accepted unchanged. |
| `metric` | Required in v1. Says what `score` measures; for example `prediction-change-excess` is mean change minus seed noise, as in the case study. Scores with different metrics are never compared, in the same way that `influence_methods` separates methods. |
| `evaluation_set` | Required in v1: digest, size, ref. |
| `seeds` | Required in v1: the seeds used. Its length is k. |
| `results[].kind` | `edge` (the v0 meaning; `from`, `to`, optional `relation`) or `source`. Omitted means `edge`. |
| `results[].source`, `.target` | `kind: source` only. Digests (or IDs) of the withdrawn source and the measured artifact. The target must be downstream of the source in the graph; a path is required, not an edge. |
| `results[].baseline` | `kind: source` only. The baseline artifact and its seeds. |
| `results[].seed_noise` | Optional: the seed noise the score was corrected for. |
| `score`, `stderr`, `ref` | As in v0. |
| signature | As in v0: the report is the predicate of a signed in-toto Statement. The subject lists the `target` digests (and `to` digests for edge results). |

**Graph format (additive, `omitempty`).** A source result is not an edge, so it cannot be stored as edge evidence. Proposed: a top-level `measurements` list (`source`, `target`, `metric`, `score`, `stderr`, `seeds`, `verification`, `source_digest`, …). `verify` re-checks it like other evidence. **Open question:** if a direct measurement for (revoked source, Y) exists, `impact` uses it instead of the path composition (direct beats derived), and says so in the note.

## 5. Evaluation plan (fixed before any implementation)

**Development set.** The case study's 27 (source, artifact) pairs, including the 12 false positives. These are used to develop and debug candidates and may be looked at freely. **No claim is made on them.**

**Final evaluation set.** A new pipeline that differs in structure and data. All of the following are fixed in a committed file **before it is run**, together with a new `PREDICTIONS.md`:
- **Data:** a different dataset (for example CIFAR-10 or a small text-classification set), CPU-feasible.
- **Structure:** at least 8 sources and at least 40 (source, artifact) pairs. Its steps must include a filter-only source, an evaluation-only source, a label-noise source, a source used only through a distillation transfer set, and a merge different from weight averaging (for example an ensemble or continued training). There must be at least one chain of four or more model steps.
- **Ground truth:** the case-study definition (k = 8 seeds, the same three levels), δ = τ = 0.01.
- **Fixed before running:** the method's own settings: k_a for (a), the mask count for (b), the clear margin. Settings may be tuned on the development set only.
- **Evidence set size |E|:** chosen by a power analysis and fixed before running. Using seed variances from a pilot run, |E| must be large enough that 2·stderr from sampling E alone, 2·sqrt(2q(1 − q)/|E|), is below τ, where q is the pipeline's median seed noise. At q = 0.08 that is |E| ≥ 5,900.
- **Metrics:**
  - **false_clear**, the primary safety metric: a candidate with any false clearance fails;
  - recall, with ambiguous pairs counted both ways;
  - precision, with a 95% Wilson interval;
  - `needs_review` count;
  - cost as re-runs and wall time relative to the ground truth.
- **Success:** the candidate has 0 false clearances and recall ≥ ancestry's. Its precision exceeds both ancestry's and the per-edge analysis's, and the lower bound of the 95% interval of the difference over ancestry (paired, bootstrap over sources) is above 0. Its cost must be at most 50% of the ground truth.
- **Reporting:** all candidates are reported, including those that fail, in the same table, as in the case study.

## 6. Open questions and stopping criteria

**Open questions**
1. **Who can re-run?** (a) and (b) need the pipeline's code, data and compute. Across organisations, only the pipeline owner can produce the measurement, and the signed report is how it travels. Is that acceptable as the main path?
2. **Which influence?** Prediction change beyond seed noise is one definition. Membership survives distillation even where prediction change does not ([arXiv:2303.03446](https://arxiv.org/abs/2303.03446)). A consent obligation may care about either. Should the report allow several metrics per target, and should policies select a metric as they select methods?
3. **Seeds.** Seed noise (6.5–9.5% of predictions on average in the case study) dominates small effects. Is "not distinguishable from seed noise" an acceptable meaning of not affected for consent and unlearning obligations, or must the policy say so explicitly?
4. **Interactions.** S5 matters only when S1 is present. Source-level effects are not additive in general; how much does that cost (b) and (d)?
5. **Graph semantics.** Should a direct source measurement override path composition, cap it, or only add a note?

**Stopping criteria.** Each is fixed now and decided on recorded results.
- **Stop (b)** if, on the development set, a source-level datamodel within 50% of the ground-truth cost does not reproduce the ground-truth label for at least 90% of the pairs.
- **Stop (c)** if it cannot be applied to at least half of the development pairs within its own assumptions (single training objective, source examples in that training set).
- **Stop (d) step 2** (attenuation) unless it reverses the dilution error at **both M and D** for S1 on the development set. Errors are counted per distinct artifact: app is D, so it is not counted separately. *Amended before any run; the first version allowed "2 of 3", which D alone would have met.*
- **Keep (d) step 1 on its own** only if it reverses at least 5 of the 9 errors from failure mode 1 (S5 → A, A', M, D, app; S6 → B, M, D, app), with no false clearance.
- **Drop (a)** before the final pipeline if, at k_a = 3 with all flagged sources (32% of the ground-truth cost), any seed window has a false clearance against held-out labels, or fewer than 6 of the 12 false positives leave `affected`.
- **Any candidate** with a false clearance on any of the 27 development pairs stops.
- "Reverses" means that the status is no longer `affected`, whether it becomes `cleared` or `needs_review`; the two are reported separately.
- **Stop the line of work** if no candidate meets the §5 success criteria on the final pipeline, or if the cheapest successful one costs more than 50% of the ground truth. The conclusion would then be that origin-trace should not claim influence-based clearances on multi-step pipelines. Its value would rest on lineage, verification and coverage, and on ancestry for decisions. The README and docs would say so.

## 7. Development-set protocol (fixed before running)

Agreed on 2026-12-01, before any trial. Everything here runs on the case study's 27 pairs, which are a **development set**: the results guide the work and support no claim.

### 7.1 Fixed parameters

| Parameter | Value |
|---|---|
| τ = δ | 0.01 |
| `clear_margin` | 0.005 (the case study's main table; not tuned again) |
| Clear rule | score + max(margin, 2·stderr) < τ; `affected` if score ≥ τ; otherwise `needs_review` (the tool's rule) |
| Evidence set E for (d) | the case study's 2,000 images, unchanged. With change and seed noise both near 0.08, sampling E alone gives 2·stderr ≈ 0.017 > τ, so **S1 → M (score −0.006) and S6 → B (−0.004) cannot be cleared on this E by construction**; the report says so. |
| Seeds for (d) | 2 (0 and 1), with seed-to-seed variance in the stderr |
| k_a for (a) | 3 (main); 2 and 4 for sensitivity |
| Metrics | recall, false_clear, precision with a 95% Wilson interval, `needs_review` count, cost (re-runs, wall time, % of ground truth); ambiguous counted both ways; `evidence` and `evidence-conservative` |

### 7.2 (d) precisely

Notation: R0 is the baseline at seed 0 and R1 the whole pipeline at seed 1. dis_E(·,·) is the share of predictions on E that differ. Dataset changes are row shares, as in the case study.

1. **Frontier.** F(S) is the set of first models Y on each path from S such that Y without S can be computed by re-running **only Y's step**. Row-separable dataset inputs are replaced by their deterministic version without S, and other inputs stay at baseline. If an input model no longer exists without S, the frontier moves on to the next step.
   - On the case study: S1 → A' (A no longer exists; A' is trained from scratch on S3); S2 → B and D; S3 → A'; S4 → app (model unchanged, Δ = 0 exactly); S5 → A; S6 → B and D.
2. **Conditional edge.** For Y in F(S): Δ_S(Y) = dis_E(Y⁰, Y without S), at the same seed.
3. **Attenuation.** For each model → model edge X → Y: a(X → Y) = dis_E(Y⁰, Y with X := X¹) / dis_E(X⁰, X¹), where X¹ comes from R1 and Y is re-run at the same seed with only X replaced. D → app has a = 1, because app serves D.
4. **Propagation**, in topological order, for Y outside the frontier: Δ_S(Y) = min(1, Σ_X a(X → Y)·Δ_S(X) + Δ_frontier(Y)). This assumes that changes add and multiply, which is what the trial tests.
5. **Verdict.** N(Y) = dis_E(Y⁰, Y¹), the same definition as the ground truth's e. score = Δ_S(Y) − N(Y), averaged over the 2 seeds, with the rule in §7.1.
6. **Diagnostics**, reported for every intermediate artifact: Δ_S and N against the ground truth's mean d and mean e, to show where composition breaks.
7. **Reproducibility checks.** The digests of R0 must equal those in `case-study/results/evidence.json`. At seed 0, a frontier re-run evaluated on the test set must equal `gt.json` d[S][Y][0] exactly.

### 7.3 (a) precisely: budgeted ground truth

- **Unit.** A source: one ablation measures all of its descendants. Dataset changes are already exact.
- **Flagged sources.** Sources with any descendant `affected` or `needs_review` under the per-edge analysis at margin 0.005: S1, S2, S3, S5, S6.
- **Order.** Ascending by the smallest max-min score among the source's flagged descendants (least certain first). Ties go to the source with more flagged descendants at least 2 steps away, then by name. On the development set the order is S3 (0), S6 (0.024), S1 (0.0455), S5 (0.0455), S2 (0.0715).
- **Budget.** m sources at k_a seeds cost k_a·(1 + m) whole-pipeline re-runs. m = 1…5 is reported as a curve: 6, 9, 12, 15 and 18 re-runs at k_a = 3, which is 11–32% of the ground truth's 56.
- **Verdict.** score = mean(d) − mean(e) and stderr = sqrt(var(d)/k_a + var(e)/(k_a − 1)), where e uses only consecutive seed pairs inside the window. The rule is the one in §7.1.
- **No ML.** (a) is simulated from the per-seed values in `case-study/results/gt.json`, over the 8 windows of 3 consecutive seeds (mod 8).
- **Labels.** Because the windows reuse the ground truth's own runs, agreement with the official labels is optimistic. Results are therefore also reported against **held-out labels**, computed from the other 5 seeds with the same three-level rule, and the worst window is reported.

### 7.4 Order of work

1. This amendment.
2. Predictions for the development set, committed before any trial.
3. Branch `feat/rfc0001-dev`: code in `case-study/dev/`, results in `case-study/results/dev-*.json`, and a report in `docs/rfc/0001-dev-results.md` titled as a development-set report.
