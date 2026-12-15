# RFC 0003: Forgery cost by signing identity

| | |
|---|---|
| Status | Accepted as design; implementation deferred pending RFC 0004 (identity scopes in the trust root). |
| Created | 2026-12-15 |
| Depends on | [verification and trust roots](../verification.md), [`impact` verdicts](../propagation.md), [audit report](../audit.md) |

The question asked: **how many distinct signing identities (keys, keyless identities, builders) would an attacker have to control to fake a finding?** The aim is an audit line such as "this finding rests on one signing identity".

The answer starts with a finding about the current trust model ([§2](#2-what-the-trust-model-allows-today)): **as the measure is asked, it is 0 or 1 for every finding**. Any key in the trust root can sign a statement about any artifact. So one key is enough to fake any edge, and an unsigned record is enough when the policy does not require verification. The RFC therefore separates three questions that the original one mixes, and says which is meaningful now and which needs a change to the trust root first ([§3](#3-three-questions)).

## 1. Why ask

A conclusion backed by records from several independent signers is harder to fake than one backed by a single signer. In-toto expresses this for verification: a layout step has a `threshold`, "how many pieces of link metadata must be provided to verify this step" (in-toto spec v1.0.0, §4.3.1). origin-trace has no such rule. A reader of an audit cannot see whether an `affected` finding rests on one signer's word.

## 2. What the trust model allows today

- `trust.json` lists keys and keyless identities with a status: trusted, or revoked with a reason. Neither carries a **scope**. Nothing says which subjects, steps or builders a key may attest.
- `impact` counts an evidence when the policy accepts its type. Under `require_verified` it must also verify as valid against the trust root. Which trusted key signed it does not matter.
- `builder.id` in SLSA provenance is a field **inside** the signed statement. It is what the signer claims, not an identity the trust root authenticates.

Consequences for faking a finding by **adding** records:

| Policy | Cost to fake an `affected` finding |
|---|---|
| `require_verified` not set (the built-in default `use` policy) | **0**: an unsigned record counts |
| `require_verified` set | **1**: any one trusted key signs every record on a path |

Hiding a finding by adding records is limited by the current rules, whatever the cost:

- An added record lowers an `affected` edge only through a cap. If the edge has no counted record of a completed run that binds the input by digest, a forged record that names the input without a digest, or records a run that did not complete, caps it at `needs_review`. An edge that has such a record cannot be lowered by adding.
- Under the `influence` trigger, the highest accepted score decides. A forged low score does not override an existing high one.
- A `needs_review` edge with no measurement can be cleared by one forged measurement. The `by_name` cap can be lifted by one forged run record that binds the input by digest. Both can be signed by any trusted key.

Checked on [`examples/slsa-build`](../../examples/slsa-build), event `dataset_right_revoked` on `sha256:840bef319f51`. Revoking either key (status `revoked`, reason `compromised`) leaves both findings `affected` without `require_verified`. With it, the findings change as in §3.1.

So the measure as posed would print "1" next to every finding of every signed graph and "0" next to the rest. That is true, and it should be said once per audit, at the level of the policy, not per finding. The per-finding questions below are the ones that can differ between findings.

## 3. Three questions

Let a **label** be a signing identity: a trust-root key ID, or a keyless identity ID. An edge is *supported* for a finding's status by the evidence that `impact` counts for that status. For `affected` under `use`, these are the counted records, plus the records that lift a `by_name` or outcome cap when such a record is present. Under `influence`, the supporting records are the scores at or above the threshold, **and** the cap-lifting records. That is two groups, both needed.

### 3.1 Dependence: does the finding rest on one identity? (meaningful now)

> **dep(f)**: the fewest identities whose records must stop counting (revoked as compromised, under `require_verified`) for f to lose its status.

This is the audit line asked for, read correctly: "f rests on identity K alone" means dep(f) = 1 with witness K.

- **k = 1, exact.** For each identity K, drop every record signed by K and redo the reachability of `affected`. The cost is O(I · (n + m)) for I identities, and I is the number of keys and identities in the trust root: tens, not thousands.
- **Why not dominators on identity nodes.** Routing every edge K signed through one node K creates paths that do not exist. If K signs X → Y and Z → W, the node gives X → K → W. A dominator computed there can miss a real dependence. The run-node construction of [RFC 0002](0002-gap-leverage.md#23-the-support-graph-of-one-event) is exact only because a run's edges are complete bipartite. A signer's edges are not.
- **k > 1.** The fewest labels whose edges cut every certain path is the **minimum label s–t cut**. It is NP-hard (Jha, Sheyner & Wing, by reduction from hitting set). The edge rule above is a little more general: an edge falls when every label of one of its groups is removed. Exact answers are cheap anyway when I is small: try all sets of up to k identities, C(I, k) · O(n + m). Past a size limit fixed in the implementation, report bounds:
  - **upper bound**: a cut found greedily (remove the identity whose removal loses the most findings, repeat);
  - **lower bound**: the number of paths found pairwise sharing no identity. Every such path needs its own identity removed. A greedy packing gives a valid bound.

  The report says "between L and U" with both witnesses. It never prints an estimate as exact.
- **Unsigned records.** Under `require_verified` they do not count, so they are not on any certain path. Without `require_verified`, revoking an identity changes nothing (§2): dep(f) is "∞, no identity", and the line says the policy accepts unsigned records.
- **needs_review findings.** Removing records never makes an edge `cleared`. An edge left with no counted evidence is `needs_review`. The one exception is the influence trigger, where removing the highest score can let a lower score clear. So dep(f) for a `needs_review` finding asks whether it can become `cleared`, and is computed only under the influence trigger.

[`examples/slsa-build`](../../examples/slsa-build) under `require_verified`, run for this RFC:

| Finding | Path | dep | Witnesses |
|---|---|---:|---|
| `sha256:2329964a2db7` (photos-clean) | 840bef → 2329 signed by `ci-runner-2026` | 1 | `ci-runner-2026` |
| `sha256:a3bc7702f692` (model) | 840bef → 2329 (`ci-runner-2026`) → a3bc (`gpu-runner-2026`) | 1 | `ci-runner-2026`, and also `gpu-runner-2026` alone |

Revoking `ci-runner-2026` turned both into `needs_review`; revoking `gpu-runner-2026` turned only the model.

### 3.2 Attribution: whose word is the whole conclusion? (meaningful now)

> **attr(f)**: the fewest identities whose **existing** records alone support some path to f.

attr(f) = 1 means one identity's statements could account for the whole conclusion. If that key had been stolen, every record that produces this finding could be the thief's. On slsa-build, attr(model) = 2: the only path needs both `ci-runner-2026` and `gpu-runner-2026`, although dep(model) = 1. The two measures answer different questions and are both shown.

This is the **minimum label s–t path** problem, which is NP-hard in general (Hassin, Monnot & Segev). With small I it is exact by trying sets of identities in order of size. Each trial is a reachability check that uses only records signed by the set.

### 3.3 Forgery cost: what would an attacker need? (needs scoped identities)

> **forge(f)**: the fewest identities an attacker must control to produce records that make f's status what it is now, using records those identities are **allowed** to sign.

Without scopes, "allowed" means "any", so forge(f) is 0 or 1 (§2). The measure becomes meaningful only when the trust root says which identity may attest what. A proposal, for review separately and not part of this RFC's audit output:

```json
{"keyid": "ci-runner-2026", "status": "trusted", "scope": {"builders": ["https://ci.example.com/runner"], "subjects": ["s3://example-raw/*"]}}
```

- `scope` is optional and additive. A key without one keeps today's meaning, "anything". Records signed outside a key's scope count as `unknown_key` would.
- Keyless identities already bind a repository (`source_repository`), but only to the certificate, not to the subjects the bundle attests. A scope on subjects would be new there too.

With scopes, forge(f) is a minimum label path over the edges each identity is allowed to sign. That is the same problem as attr(f), solved the same way. It is listed here so that it is not confused with dep(f) and attr(f), which do not need scopes.

## 4. Audit output

Only under a policy with `require_verified`. Otherwise one line per policy says so, with the costs of §2.

JSON, additive to `audit-report-v1` (all fields new and optional), per finding:

```json
"signers": {
  "dependence": {"k": 1, "exact": true, "identities": [["ci-runner-2026"], ["gpu-runner-2026"]]},
  "attribution": {"k": 2, "exact": true, "identities": ["ci-runner-2026", "gpu-runner-2026"]}
}
```

and per policy:

```json
"signers_note": "require_verified is not set: unsigned records count, so any record can be added without a key"
```

Markdown: a section **Findings that rest on one signing identity**, listing the `affected` findings with dependence 1 and the identity. The text is careful about what it claims. It says "if this identity's records stopped counting, this finding would no longer be affected". It does not say "this finding is fake", and it does not say "this finding is secure" for dependence ≥ 2.

## 5. Cost

I is the number of keys and keyless identities in the trust root; n and m are the nodes and edges `impact` walks for the event.

| Measure | Exact cost | Note |
|---|---|---|
| dep, k = 1 | O(I · (n + m)) | one reachability check per identity |
| dep, k ≤ K | O(C(I, K) · (n + m)) | bounds past the limit |
| attr | O(Σ_{j ≤ attr} C(I, j) · (n + m)) | stops at the first size that reaches f; one pass per set serves all findings |

For scale, `impact` takes 335 ms at 100K nodes on the measuring machine and 4.63 s at 1M on a 4-CPU runner (`performance.md`). With I = 10, dep at k = 1 is about ten reachability checks, so a few seconds at 100K and under a minute at 1M, **to be measured**. Bit-parallel checks (64 identity sets per pass, as in PLAN *Later*) cut this by up to 64. Standard library only.

## 6. Related work

| Topic | What it gives | Status for this RFC |
|---|---|---|
| in-toto spec v1.0.0 (2023-06-02), §4.3.1 layout `threshold` | k pieces of link metadata required per step, at verification time | already known: requiring several signers. Whether the threshold demands distinct functionaries or agreeing artifacts was not established from the text read. This RFC measures after the fact instead of requiring in advance |
| Minimum label cut: Jha, Sheyner & Wing, "Two formal analyses of attack graphs", CSFW 2002 (minimum critical set ≡ minimum hitting set); Zhang, Cai, Tang & Zhao, J. Comb. Optim. 21, 2011 (O(√m) approximation) | NP-hardness, approximation | already known; used in §3.1 |
| Minimum label path: Hassin, Monnot & Segev, J. Comb. Optim. 14(4), 2007 | NP-hardness, approximation of MinLP | already known; used in §3.2 and §3.3 |
| Resilience and causal responsibility: Freire, Gatterbauer, Immerman & Meliou, PVLDB 9(3), 2015 (VLDB 2016); Makhija & Gatterbauer, PACMMOD 1(4), SIGMOD 2023; Amarilli et al., resilience for regular path queries, PODS 2025 | minimum tuples to delete to make a query false; min-cut for path queries | already known: dep(f) is the resilience of "f is affected" with tuples grouped by signer, which makes it a label cut rather than a min-cut |
| Dominators: Lengauer & Tarjan, TOPLAS 1(1), 1979; Italiano, Laura & Santaroni, TCS 447, 2012 | single points of failure for single vertices or edges | already known; §3.1 says why they do not apply to labels |
| Secure network provenance: Zhou, Fei, Narayan, Haeberlen, Loo & Sherr, SOSP 2011 (SNooPy) | provenance that stays usable when some nodes are compromised | related threat model (compromised participants); a different setting, distributed systems at run time |
| SLSA Verification Summary Attestation (v1.1) | a verifier's signed result for an artifact against a policy | a single identity's statement; this RFC would count a VSA's signer like any other identity |
| GUAC, Marquez, OpenMetadata | ingest and traverse attestations or lineage | no per-finding signer-dependence measure in the documentation read |

**Possibly new**, to be confirmed: reporting, per finding of a revocation analysis, both the signer dependence (label cut) and the signer attribution (label path), exact through the small number of identities in a trust root. The pieces are standard. This combination did not appear in the sources read, which says something about this search, not about novelty.

**Not enough evidence**: whether trust roots in pilots are small enough (I in the tens) for the exact methods; whether pilots would maintain scopes (§3.3).

## 7. Acceptance criteria

1. **Exhaustive agreement.** On random graphs of up to 12 nodes and up to 6 identities, with random evidence, caps and policies: for every subset of identities, revoke it, re-run `impact`, and record each finding's status. dep(f) and its witnesses must equal the smallest subsets that change f, and attr(f) the smallest subset whose records alone keep f's status when every other identity is revoked. This is a property test.
2. **Bounds.** Where the implementation reports bounds, the true value from the enumeration must lie between them, with both witnesses valid.
3. **Example.** `examples/slsa-build` under `require_verified` gives the table in §3.1 and attr = 2 for the model, as a doc test. `examples/openlineage` under `require_verified` has no `affected` finding (its first step is unsigned), and the report says so instead of printing dependences.
4. **Cost.** Measured once at 100K and 1M against §5 and recorded in `perf/notes.md`.

## 8. Open questions

1. Is a builder an identity? Only if the trust root binds keys to builders (§3.3). Until then, labels are keys and keyless identities only.
2. Should dependence count `valid_at_signing_revoked_now` evidence under `accept_signed_before_revocation` as still counting when its key is revoked for `rotated`? The proposal: dependence assumes revocation for compromise, which makes that evidence stop counting.
3. Scopes (§3.3) change `trust.json`, which other tools read. That is a separate design, decided only if pilots ask for forgery cost rather than dependence.
