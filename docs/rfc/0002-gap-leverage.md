# RFC 0002: Ranking gaps by leverage

| | |
|---|---|
| Status | Accepted (implementation for v0.25.0). |
| Created | 2026-12-15 |
| Depends on | [`impact` verdicts and caps](../propagation.md), [coverage](../coverage.md), [audit report](../audit.md) |

When `impact` marks an artifact `needs_review`, the audit says why, artifact by artifact. It does not say which missing record, if someone supplied it, would settle the most of those findings at once. This RFC proposes to name every uncertainty the analysis already has as a **gap** on the graph, and to rank the gaps of one event by how many `needs_review` findings filling each one would settle.

Nothing here guesses lineage. The ranking adds no edge and joins nothing: it only reads the verdicts `impact` already computes and asks what a further record could change. Whether any of this is new is open: [§8](#8-related-work) compares it with what exists and keeps three columns apart, *already known*, *possibly new*, *not enough evidence*.

## 1. Problem

On a pipeline with many `needs_review` findings, the owner has a list of findings, each with a reason. Several findings often share one cause: one unsigned run record, one table read without a version. Fixing that cause settles all of them, while fixing the cause of another finding settles one. Today the owner has to work this out by hand from the paths in the report.

Two examples from the repository, with the event `dataset_right_revoked` on `postgres://db.example.com:5432/app.public.photo_uploads`:

- [`examples/uri-join`](../../examples/uri-join): the run `photos.export_uploads` wrote `s3://example-raw/photos-2026-10`, recorded without a version. Two models are `needs_review` (`sha256:2329964a2db7`, `sha256:a3bc7702f692`) for one reason: the event reaches the location, not a version, and which version the models were built from is not known.
- [`examples/openlineage`](../../examples/openlineage) under a policy with `require_verified: true` (not the example's own policy; run by hand for this RFC): all three findings are `needs_review` because the first step, run `0193a1c0-…-aa02`, is recorded by OpenLineage only, unsigned. One signed record of that run settles all three.

## 2. Model

### 2.1 Certain and possible

The graph is incomplete: records are missing, unsigned, or name an input without its content. Read each gap as a question whose answer is not recorded. A **completion** answers every gap. Following certain answers in incomplete databases ([§8](#8-related-work)):

- f is **certainly affected** when it is affected in every completion;
- f is **certainly not reached** when it is not reached (or `cleared`) in every completion;
- otherwise f is **possibly affected**. `needs_review` is this middle state.

The tool's verdicts already follow this reading, edge by edge. What this RFC adds is the object that connects them: which gaps stand between a finding and a certain verdict.

### 2.2 Gaps

A gap is an uncertainty the analysis already reports, given a name and a place. Each kind below exists in the code today. The right-hand columns say what filling it means and what a fill can show.

| Kind | Where it sits | Raised today by | Fill: the record that settles it | Fill can show |
|---|---|---|---|---|
| `by_name` | input X of run R | `impact` cap "input named without a digest" | a record of R that binds X by digest (an attestation listing X's digest, an OpenLineage event with the `originTrace_digest` facet on X) | confirm |
| `incomplete_run` | run R | cap "recorded only by runs that did not complete" | a record of a completed run of the same step reading X | confirm |
| `unverified` | run R or report | "policy requires verified evidence; … not valid" | a record of R whose signature the trust root verifies, by a signer whose scope covers it ([RFC 0004](0004-identity-scopes.md)) | confirm |
| `not_accepted` | edge | "evidence [...] not accepted by policy", "no valid evidence" | a record of a type the policy accepts | confirm |
| `two_versions` | run R and version V of dataset D (added after v0.26.1) | cap "run R names 2 versions of D" | a signed attestation of R that lists V, with the other end of each of R's edges at V, by digest | confirm |
| `version_unknown` | artifact A (a location or table reached without a version) | scope note "in the graph without a version" | which version of A the step read or wrote (a version facet, an output digest) | confirm; refute only if the import attaches the version to the run's existing output (open question 4) |
| `digest_algorithm` | integrity record on an edge | integrity evidence whose digest no recorded digest of the artifact matches (`ValidEvidence`) | the artifact's digest in the record's algorithm | confirm (a mismatch leaves the record ignored, as it is now) |
| `influence_missing` | edge, influence trigger | "influence trigger but no influence measurement" | an influence measurement with an accepted method | confirm, refute, inconclusive |
| `influence_close` | edge, influence trigger | "too close to clear" | a measurement with a smaller margin | confirm, refute, inconclusive |
| `invalid_by_name` | run R | "a record with an invalid signature names the input without a digest" | the record re-imported valid, or removed by re-verification | confirm |

*Confirm*: the fill makes the gap's part of the path propagate. *Refute*: the fill shows the path does not go through here (another version was read; the influence is below threshold). *Inconclusive*: the fill leaves the verdict where it was (a new measurement that is still too close).

**Most fills can only confirm, because of how import works today.** A new record is added next to the old one; it does not replace it. If a signed record of run R contradicts the unsigned one (it does not list input X), the unsigned evidence on X → Y stays in the graph, and the edge stays `needs_review`. A refutation needs a way to say that one record supersedes another, which the graph does not have. The planned work on conflicting evidence (keep both, flag the conflict; PLAN, *Later*) is where that rule belongs. Until then, this RFC counts refutation only where an added record already changes the verdict: an influence measurement below the threshold blocks the edge. For `version_unknown` it depends on what the OpenLineage import does with a second event of the same run that carries the version, which is not checked yet (open question 4).

Coverage lists gaps that never change a verdict: a model with no recorded inputs, an artifact joined by URI whose edges are otherwise backed. Such a gap stands on no path of the event, so its leverage is 0 by definition. It is not ranked; the audit keeps listing it under coverage as today. The leverage does not reach unrecorded lineage, and nothing here may suggest that it does.

### 2.3 The support graph of one event

Build it from the verdicts `impact` computes for the event and the policy:

1. Keep every edge whose verdict is `affected` or `needs_review`. A `cleared` or blocked edge is a certain refutation and is dropped.
2. Put the uncertainty on the path as nodes. An edge X → Y of run R becomes X → R → Y when its evidence names R (`ref`), so that a gap of the run is one node for all its inputs and outputs. A gap of kind *input X of run R* is a node on X → R. An artifact gap splits A into A_in → g → A_out. Edge gaps sit on the edge. An edge with two gaps gets two nodes in series: both must be filled.
3. An edge or run node with no gap is **certain**.

A path is certain when it has no gap node. Then:

- f is affected iff a certain path leads from the event's source to f;
- f is `needs_review` iff it is reachable but every path has a gap node;
- f is not reached or cleared iff no path is left.

This matches `impact` exactly when each gap is a node of its own. Step 2 is exact for a run because the import records the run's edges as a complete bipartite set (every input to every output), so routing them through one node R adds no path. Where the graph is not bipartite (an influence report whose results name single pairs), the gap stays on each edge; [§3.4](#34-where-the-model-is-not-exact) treats one action that fills several such gaps.

## 3. Leverage of one gap

Write NR for the event's `needs_review` findings, R0 for the nodes reached by certain paths, and C(g) for the nodes reachable from g's out-side by certain edges only, outside R0.

### 3.1 Three numbers

- **Confirm leverage** L⁺(g) = |NR ∩ C(g)|: the findings that become **certainly affected** if a fill confirms g. f counts when some path reaches it whose only gap is g.
- **Refute leverage** L⁻(g) = |NR ∩ Dom(g)|, where Dom(g) is g's subtree in the dominator tree of the support graph: the findings that become **certainly not reached** if a fill refutes g. Every path to them passes g. It is defined only for the kinds that can refute (§2.2).
- **Settled either way** L±(g) = |NR ∩ C(g) ∩ Dom(g)|: the findings that get a certain verdict whatever the fill shows.

The proposal in the request, "the findings in g's dominator subtree", is L⁻. It is the right count only for a refutation. If the fill confirms g, a finding under g with a second gap on every path stays `needs_review`: g dominates it, and filling g alone does not settle it. That is why the three numbers are kept apart.

### 3.2 Computing L± in linear time

**Lemma.** A finding f is in C(g) ∩ Dom(g) for at most one gap g: the gap nearest to f on f's chain of dominators.

*Proof.* Let g dominate f, with a certain path from g to f. Suppose another gap g′ lies strictly between them on the dominator chain (g dom g′ dom f). The path source → g → (certain) → f avoids g′, since its only gap is g, which contradicts g′ dom f. Any other gap that dominates f lies above g, and the certain path from it to f would have to pass g, a gap. ∎

> **One question, one gap (2026-12-24, [#142](https://github.com/Vdtry-06/origin-trace/issues/142)).** The lemma counts gaps as questions. When a run reads a table by name and the table has one version V in the graph, the `by_name` gap of that read, whose group sits on V, and the `version_unknown` gap of V can ask one question: did the run read V? They do when the `version_unknown` gap copies both records the `by_name` fill needs, the run's read and the writer's write, none of them refused because its copy closes a cycle: one question, and the `version_unknown` action asks for every record the `by_name` fill needed. Up to v0.26.1 both were ranked, and both settled the same findings either way (`TestPropertyGapLeverageExhaustive`, seed 42905, kept as a fixture). Since then the `by_name` gap is not raised in that case, and the test checks that the `version_unknown` gap settles, if confirmed, at least what the `by_name` gap would; its `settles_either_way` can be smaller, since it asks about every run that read or wrote the table. When it copies only the read (seed 84506, whose writer has only an integrity record, or seed 9190) or not the read (seed 534104, where copying it closes a cycle), both gaps stay, and the test counts them as one question.

So L± is found in one pass over the dominator tree:

1. Compute the dominator tree from the source (Lengauer–Tarjan, O(m α(m, n))).
2. For every node x, let g*(x) be the nearest gap among its proper dominators. This takes one DFS of the tree.
3. From each gap g, walk its certain out-edges, entering only nodes x with g*(x) = g. Every node is entered by at most one walk, so this is O(n + m) in total.
4. L±(g) counts the findings in NR entered from g.

Step 3 is correct because every node on a certain path from g to f has g as its nearest gap dominator. If such a node x were reached by a path avoiding g, then x → (certain) → f would give a path to f avoiding g.

L⁻ comes from subtree sizes of the dominator tree restricted to NR, in O(n).

### 3.3 Computing L⁺

L⁺ does not need dominance. A finding can be in C(g) for several gaps, each of which would open its own certain path. Summing |C(g)| exactly is a reachability count, with no linear-time exact method in general. Two ways:

- **Bit-parallel, exact.** One traversal of the needs_review region carries a 64-bit word per node: 64 gaps per pass, O(⌈G/64⌉ · m) in all. This is the bit-parallel pass already planned for auditing many events (PLAN, *Later*), applied to gaps instead of sources.
- **Estimated.** Reachability-size estimators give near-linear time with a stated relative error ([§8](#8-related-work)). This is the fallback only when the measured G makes the exact pass too slow, and the report says the number is an estimate.

### 3.4 Where the model is not exact

- **One action, several gaps not on one run.** "Add a version facet to dataset X" may fill the `version_unknown` gap of X in several places, or a single influence report may answer several edges. Treating such a group as one node is exact only when its edges are bipartite (§2.3). Otherwise the group is a *label*: the leverage of filling all its gaps at once is computed by re-running the walk with all of them confirmed, once per group, O(m) per group. The report must not present a group's leverage as the sum of its members'.
- **Inconclusive fills.** An influence measurement can leave an edge `needs_review` (too close). L⁺ and L⁻ for these kinds are "if the fill is conclusive"; L± is not given for them.

## 4. Choosing k gaps together

Picking the k gaps that settle the most findings is not ranking. Two gaps in series on every path to f settle f only together: each alone has L⁺ = 0 for f. Choosing k gaps to maximise the findings whose gaps are all chosen contains the densest k-subgraph problem, which is NP-hard (findings with exactly two gaps are the edges of a graph whose nodes are gaps; choosing k nodes to maximise the edges among them). So the proposal is:

- rank single gaps exactly (§3);
- for a combination, offer a **greedy suggestion** that at each step adds the gap with the largest marginal gain, counting a finding when all its gaps on some path are chosen, and say in the report that it is a suggestion. Greedy has no guarantee here, because the gain is not submodular: a gap's value can rise once its partner is chosen. Greedy with lookahead on pairs is the smallest improvement that catches the two-gap case. Whether it is needed is decided on pilot data.

## 5. What "settled" means

"Certainly affected" and "certainly not reached" are relative to the graph, the policy and the trust root. They are statements about the records, not about the world. A certain verdict after a fill is as reliable as the record that filled the gap. Documentation and reports keep the PLAN's rule: the graph records evidence and does not prove anything.

A fill is checked the way an import is. The ranking predicts what the next `impact` will say; the next `impact` decides.

## 6. Audit output

A new section **Gaps to fill first**, present only when the event has `needs_review` findings. Its JSON is additive to `audit-report-v1`; every field below is new and optional.

```json
"gaps": {
  "findings_needs_review": 3,
  "ranked": [
    {
      "gap": "unverified",
      "at": {"run": "0193a1c0-5c2e-7d40-9f00-00000000aa02", "step": "airflow://scheduler.example.com/photos.export_uploads"},
      "action": "sign an attestation of run 0193a1c0-…-aa02 (inputs and outputs by digest) with a key in the trust root",
      "settles_if_confirmed": 3,
      "settles_if_refuted": null,
      "settles_either_way": null,
      "findings": ["sha256:840bef319f51", "sha256:2329964a2db7", "sha256:a3bc7702f692"]
    }
  ],
  "suggestion": {"k": 2, "gaps": [0, 3], "settles": 5, "method": "greedy"},
  "limits": ["refutation is counted only for influence gaps: an added record does not supersede an existing one"]
}
```

Markdown, one line per gap, most settled first:

| Gap | Action | Settles if confirmed | if refuted |
|---|---|---:|---:|
| unverified run 0193a1c0-…-aa02 (photos.export_uploads) | sign an attestation of the run with a trusted key | 3 | n/a |

Actions are written per kind from the record's own fields: *add the `originTrace_digest` facet with X's digest to X in the run's event*, *sign an attestation of run R*, *record which version of A run R wrote*, *record A's sha256*, *measure influence of X on Y with method M*. Every action names an existing record type the importers already read; the section never suggests a link.

## 7. Cost

Everything is a traversal or a dominator computation over the event's support graph, which is at most the part of the graph `impact` already walks. Standard library only.

| Step | Time | At 100K / 1M (to be measured) |
|---|---|---|
| support graph from verdicts | O(n + m) | part of `impact` |
| dominator tree | O(m α(m, n)) | about one more traversal |
| L±, L⁻ | O(n + m) | one traversal |
| L⁺, exact | O(⌈G/64⌉ · m) | depends on G, the gaps on the support graph |
| greedy k | O(k · G · m) worst case | only when asked for a combination |

For scale, `impact` itself takes 335 ms at 100K nodes on the measuring machine and 4.63 s at 1M on a 4-CPU runner (`performance.md`, Go benchmarks). The target is that the section adds no more than `impact` itself at 100K and 1M with L±/L⁻ and L⁺ for up to 64 · 16 gaps, and that the report says so when L⁺ is estimated. These are targets, not measurements.

*Revised 2026-12-22.* The target above was set before every suggestion was counted by `impact` on a copy of the graph with its records (§11, correction for gaps of one run). That count costs about one `impact` per policy with a suggestion, and the section no longer meets the target: at 100,000 nodes, measured once in WSL, ranking takes 3.2 times `impact` under a `use` trigger (1.45 times before), and 8.0 times for an influence policy and a `use` policy together. At 1,000,000 nodes, on a 4-CPU runner, once each: 2.6 times `impact` under a `use` trigger (1.19 before; 6.50 s to 18.2 s) and 6.1 times for both policies (3.79 before; 20.6 s to 41.9 s) ([notes](../perf/notes.md#gap-ranking-at-100k)). On the code of v0.26.0, once each: 3.6 and 8.8 times at 100,000 nodes, 3.0 and 6.7 times at 1,000,000 (17.8 s and 39.5 s), with the ranking a little faster and `impact` 15 to 18% faster than in those runs. At `dc8baf1` (for v0.27.0), medians of three rounds: 3.3 and 8.2 times at 100,000 nodes, 3.0 and 6.8 times at 1,000,000 ([notes](../perf/notes.md#v0261-against-main-before-v0270)). The count is kept because it is the only one that agrees with import for any combination of gaps: the passes did not, and a number the user acts on must be right before it is fast. Counting on the copy only when the chosen gaps interact, or when one of them changes an edge's verdict, is left for later.

## 8. Related work

| Topic | What it gives | Status for this RFC |
|---|---|---|
| Dominators: Lengauer & Tarjan, "A fast algorithm for finding dominators in a flowgraph", TOPLAS 1(1), 1979 | dominator tree in O(m α) | already known; used as is |
| Italiano, Laura & Santaroni, "Finding strong bridges and strong articulation points in linear time", TCS 447, 2012 (COCOA 2010) | dominator trees answer "which single vertex or edge removal disconnects", in linear time | already known: single points of failure by dominators |
| Certain answers: Imieliński & Lipski, "Incomplete information in relational databases", JACM 31(4), 1984; survey: Console, Guagliardo, Libkin & Toussaint, "Coping with incomplete data: recent advances", PODS 2020 | certain vs possible answers over all completions | already known; §2.1 uses the notion, for reachability |
| Resilience and responsibility: Freire, Gatterbauer, Immerman & Meliou, PVLDB 9(3), 2015 (presented at VLDB 2016); Makhija & Gatterbauer, "A unified approach for resilience and causal responsibility with ILP and LP relaxations", PACMMOD 1(4), SIGMOD 2023; Amarilli, Gatterbauer, Makhija & Monet, "Resilience for regular path queries", PODS 2025 | minimum deletions to make a query false; for path queries, min-cut | already known; it is the dual question (delete to falsify), where this RFC asks "add to settle" |
| Cleaning under a budget: Cheng, Chen & Xie, "Cleaning uncertain data with quality guarantees", PVLDB 1(1), 2008 | choose which uncertain objects to probe to improve answer quality | already known in spirit: ranking what to resolve first. Its model is probabilistic; this RFC's is certain/possible over reachability |
| Densest k-subgraph: Feige, Kortsarz & Peleg, Algorithmica 29(3), 2001 | NP-hard (from Clique) | already known; used in §4 |
| GUAC (`guacone query known`, docs.guac.sh "What is known and unknown") | lists, per package or artifact, which attestation kinds are missing (for example no `hasSLSA`, no `hasSBOM`) | already known: listing gaps per node. The page read does not rank gaps or count what filling one settles |
| Marquez (lineage API with `depth`), OpenMetadata (lineage API, `upstreamDepth`/`downstreamDepth` 0–3) | traversal of recorded lineage | no gap model in the API documentation read |
| SLSA Verification Summary Attestation (v1.1) | a verifier's signed result: `verificationResult`, `verifiedLevels`, `policy` | related to how a settled verdict could be carried; not a gap model |
| Cohen, "Size-estimation framework with applications to transitive closure and reachability", JCSS 55(3), 1997 | an O(m) randomized estimate, with small relative error, of the sizes of all reachability sets | already known; the fallback of §3.3. Its error bounds were read in the abstract only, and are to be checked in the paper before the fallback is written |

**Possibly new**, to be confirmed before any claim: counting, per gap, the findings settled *either way* with the nearest-gap-dominator lemma (§3.2), on a graph where gaps are first-class nodes derived from the verdict rules of an impact analysis. The pieces are standard; this combination did not appear in the sources read above. That is a statement about this search, not a claim of novelty.

**Not enough evidence**: whether pilots have gap structures where the ranking changes what they fix first. Without that, this is a report section, not a result.

## 9. Acceptance criteria

1. **Exhaustive agreement on small graphs.** For random graphs of up to 12 nodes with random gaps of every kind, simulate each fill (add the confirming record; for kinds that can refute, the refuting record), re-run `impact`, and record which `needs_review` findings changed and to what. L⁺, L⁻ and L± must equal these counts exactly, for every gap. This is a property test alongside the existing generators.
2. **Groups.** For each multi-gap action (§3.4), the same, with all the group's gaps filled at once.
3. **Greedy.** On the same graphs, compare the greedy combination with the best combination found by enumeration for k ≤ 3. Record the gap; do not tune until the numbers are in.
4. **Examples.**
   - `examples/uri-join`: one `version_unknown` gap, the version of `s3://example-raw/photos-2026-10` that run 0193a1c0-…-aa02 wrote, with L⁺ = 2. The action is "add the `originTrace_digest` facet to the export run's output". The repository already shows the confirming outcome: `examples/openlineage` is the same pipeline built from the same events with that facet, and there all three artifacts are affected. The test must also add the faceted event to the existing uri-join graph and check that it gives the same verdicts; if it does not, the gap is not fillable by import and the report must say so. L⁻ is given only if open question 4 is settled.
   - `examples/openlineage` under `require_verified` (§1): one `unverified` gap, the same run, with L⁺ = 3 and no L⁻ (§2.2).
   - Both run as doc tests.
5. **Cost.** Measured once at 100K and 1M (density 1.5) against the targets in §7, and recorded in `perf/notes.md` as measured.

## 10. Open questions

1. Should a refutation be possible for the confirm-only kinds? Only with a supersede rule for records, which is the conflicting-evidence design (PLAN, *Later*). Until then the report says why `if refuted` is n/a.
2. Is L± the right primary sort key, or L⁺? L± is the honest "settled either way"; L⁺ is larger and is what a pipeline owner who expects a confirmation will act on. Proposal: sort by L±, then L⁺, and show both.
3. Groups (§3.4): which actions to group by default (one dataset's version facet across runs; one signer's attestations)? This needs pilot data.
4. What does `import openlineage` do with a second event of an imported run whose output now carries a version or digest facet: does the run's output become that version (the location edge replaced), or does a second output appear next to the location? The answer decides whether `version_unknown` can be refuted by import, and whether it can be filled at all without re-importing from scratch.

## 11. Implementation notes

Written with the implementation (`pkg/impact/gaps.go`, the audit section *Gaps to fill first*). Where it departs from the sections above, this section holds.

**Open question 4, answered by test** (`TestFillVersionIntoExistingGraph`). Importing the export run's event again, with the `originTrace_digest` facet on its output, into the existing `examples/uri-join` graph adds the version as a second output of the run, next to the location. Both models then become `affected`, as in `examples/openlineage`; the location `s3://example-raw/photos-2026-10` keeps its edges and stays a finding. An event whose facet names another version leaves the models `needs_review`. So `version_unknown` can be filled by import but not refuted, and its action says that the location stays a finding afterwards. A rule by which a record with a version replaces the run's unversioned output is later work, with conflicting evidence (PLAN, *Later*); it needs its own RFC.

**Eight kinds, not nine.** `digest_algorithm` cannot be raised. Integrity evidence whose digest matches no recorded digest of the artifact is a validation error of the graph, so `impact` never runs on it; and a record that names content in another algorithm leaves lineage unjoined, which is a coverage gap (`digest_algorithm_unmatched`), not a `needs_review` edge, with nothing for the ranking to settle.

**Fills checked against import.** The exhaustive tests build the graph after a fill with the ranking's own model of it, so they check the counting, not the model. End-to-end tests (`cmd/origin-trace/gaps_e2e_test.go`) check the model: for each kind, they import the record the action asks for with `origin-trace import`, run `impact` again, and compare the findings that changed status with the prediction; a property test does the same on generated OpenLineage pipelines, with attestations and influence reports. Three kinds differed at first, and were changed so that the numbers match import as it is today:

- **`by_name` is a group of two records.** An attestation that lists input X's digest, X a place, does not change the edge X → Y: it makes the content D a version of X and adds D → Y. D is then reached only by table scope (§11, open question 4). The event of the run W that wrote X, imported again with D's digest on that output, adds W's edges into D. The fill is both, modelled as a virtual edge w → Y for each edge w → X of W and X → Y of the record: its verdict is the lower of W's records and the record's, now binding X by digest. The existing edges stay as they are. Either record alone settles nothing (tested). When X already has one version in the graph, the action names it and the records join it, as `version_unknown` copies do. When X is not a place or table, has several versions, no run wrote X, several did, or W has no run ID, the gap is not ranked. When W is not an OpenLineage run, the action asks for a record of W that names the version as its output.
- **`influence_close` replaces.** A report with another ref is added next to the old measurement, which still keeps the edge from clearing; the same method and ref replace it. The prediction stays; the action lists the method and ref of each measurement to replace, and asks for a signed report when the current one is signed valid: an unsigned report, or one with an invalid signature, does not replace it (tested).
  > **Changed in v0.27.2.** Import no longer replaces a measurement: every one is kept, and the edge clears only when all agree and none is in doubt ([propagation](../propagation.md#when-a-measurement-clears-an-edge)). So no import clears an `influence_close` edge, and the kind is *not ranked*; nor is `influence_missing` where a measurement on the edge is in doubt. The action is to measure again and build a new graph. The counts below that name `influence_close` were measured before this change.
- **`invalid_by_name` is not ranked.** No tested import refutes it: a valid record by digest adds an edge from a new version of the input; a valid record still by uri is still by name; the two records of `by_name` leave the record with the invalid signature on the edge from X, which keeps it from clearing. *If refuted* is n/a, and the gap is listed under *gaps not ranked* with that reason.

- **`unverified` and `not_accepted` into a place.** An attestation names its output by digest, so its records never end at a place, an output without a digest: the attestation of the run adds an edge into the content, and the place stays `needs_review`. The property test found this (238 of 2,008 gaps at first). Into a place, the fills count only what import can put there: a signed influence report (`unverified` of a report), and an influence report or, when the policy accepts execution without requiring verification, an OpenLineage event (`not_accepted`). Otherwise, when the place has one version in the graph, with a digest, the action names it and the fill adds the edge into it, so what derives from the version is counted (tested end to end: the version's reader is settled, the place is not). A gap none of whose edges can be filled is not ranked; the reason says to record the output's version, the `originTrace_digest` facet, so that a signed record can reach the content.

**Gaps not ranked.** A gap whose fill no import gives today, or whose fill cannot be named, gets no numbers, is not in `no_leverage` and is not offered to greedy. The JSON report lists each in `not_ranked`, with the reason; Markdown and HTML count them by kind and reason.

**Fills that raise a cleared edge.** A fill can raise a cleared edge into an artifact the event does not reach now, for instance by signing a measurement above the threshold. The edges out of that artifact have no verdict in the passes, which compute verdicts only for edges out of what the event reaches. Such a fill is analysed, like a fill that lowers an edge, by `impact` on a copy of the graph with its records added. A fill that lowers an edge is no longer only a `version_unknown` one: a `by_name` group on a version in the graph, or an attestation that reaches a version, copies records into an edge that exists, and a copied record of a failed run caps it. The exhaustive test found both when the generator began to make places with a version.

> **Correction, 2026-12-24: a fill that clears an edge and raises another ([#140](https://github.com/Vdtry-06/origin-trace/issues/140)).** Under an influence trigger, signing a report can clear one edge and raise a cleared edge on another path to the same finding. The pass that finds what a fill clears works on the support graph, where a cleared edge is not support, so it counted the finding as cleared while the raised edge kept it `needs_review`. `settles_if_confirmed` and `settles_either_way` were too high, in v0.25.0 to v0.26.1. Since then, when a gap's record clears an edge, a fill that raises any cleared edge, into an artifact the event reaches or not, is analysed on a copy of the graph. `TestPropertyGapLeverageScoped` found it at seed 6021 of 20,000 after a change to the case generator, and the exhaustive test at seed 27068, outside the seeds run before; `TestGapFillRaisesClearedEdge` pins the smallest case (4 artifacts), and `TestGapLeverageSeed27068` the case of that seed, kept in `testdata`.

**Results.** Every kind agrees in its end-to-end test, the not-ranked kinds included. On 1,000 generated pipelines, with places that some signed runs read by digest (so that they have a version) and others by uri, with the event on such a version in some of them, with some places given a second version that another signed run reads (407 places), and with a third of the signed runs signed by a trusted key outside its scope ([RFC 0004](0004-identity-scopes.md), `out_of_scope`), 5,349 gaps were filled by import, confirmed and, where given, refuted. All agreed. Of these, 1,965 were ranked (unverified 464, not_accepted 448, incomplete_run 249, influence_missing 452, influence_close 109, version_unknown 233, by_name 10), and 3,384 were predicted to settle nothing if confirmed or refuted (unverified 536, not_accepted 566, incomplete_run 737, influence_missing 573, influence_close 56, version_unknown 847, by_name 69). 79 of the unverified gaps are records out of their signer's scope, and 16 of the unverified and not_accepted gaps name a version of a place. Not ranked: 295 by_name (154 whose input no run wrote, 125 whose input runs wrote only as versions, 16 whose input has several versions), 190 unverified, 210 not_accepted. The 539 suggestions of more than one gap were filled too, every gap of each in one graph, and each settled what it reported and took at most one version of a place; in 8 pipelines both versions of a place were ranked. Measured on 2026-12-22, with trust scopes, after the corrections for gaps of one run and for versions that are alternatives (below), and again on the code of v0.26.0, with the same numbers. Before the second versions, the same pipelines gave 4,231 gaps (1,883 ranked); before the correction for gaps of one run, incomplete_run 281 and version_unknown 140 ranked, and suggestions were not checked. 3,000 pipelines also agree (1,334 places with two versions, both ranked in 20); with the check for alternatives turned off, the same pipelines rank both versions of a place in 22, and 16 suggestions take both (measured again before the release; 14 of 20 was first given here). Before scopes, the same pipelines gave 4,113 gaps (1,825 ranked, 2,288 settling nothing), all agreeing; the out-of-scope runs also found that the test filled an unverified gap of an attestation file with a different record, which it now signs again unchanged. The pipelines have no cycles; those are tested one by one (`TestVersionFillClosesCycleByImport`, `TestGreedyNeverSuggestsACycle`). The exhaustive tests agree on seeds 1–6,000, 100,000–114,999 and 200,000–214,999.

> **Measured again, 2026-12-24,** at `dc8baf1` (for v0.27.0). The generated pipelines now also have runs that name two versions of a dataset, and the ranking has the `two_versions` kind, so the counts differ from those above. On 1,000 pipelines, 5,795 gaps were filled by import, and all agreed: 2,178 ranked (unverified 463, not_accepted 459, incomplete_run 230, influence_missing 480, influence_close 107, version_unknown 240, by_name 9, two_versions 190) and 3,617 predicted to settle nothing (unverified 532, not_accepted 586, incomplete_run 755, influence_missing 586, influence_close 57, version_unknown 857, by_name 65, two_versions 179). Not ranked: 308 by_name (158 whose input no run wrote, 132 whose input runs wrote only as versions, 18 whose input has several versions), 190 unverified, 210 not_accepted, 27 two_versions. All 566 suggestions of more than one gap settled what they reported. The exhaustive test agrees on the same three seed ranges, and `TestPropertyGapLeverageScoped` on seeds 1–20,000.

> **Measured again, 2026-12-27,** at `fa29e21` (for v0.27.1). All these counts are the same: 5,795 gaps, 2,178 ranked, 566 suggestions, and the same per kind. Since v0.27.1 no gap is ranked when the graph has edges left out for a cycle, and a gap whose own fill would make import leave one out is not ranked either ([edges left out](../graph-format.md)); the generated pipelines have no cycles. The exhaustive and the scoped tests agree on the same seeds.

> **Measured again, 2026-12-29,** with the code of `30ace15` (for v0.27.2). On the same 1,000 pipelines, 5,305 gaps were filled by import, and all agreed: 2,066 ranked, and 3,239 not ranked and predicted to settle nothing alone. Of the ranked ones 321 also settle nothing alone; they are ranked because the suggestion has them. The counts above list such a gap twice, once as ranked and once as settling nothing: counted once, the 5,795 gaps of v0.27.0 and v0.27.1 are 5,460 (335 twice; counted again with the code of v0.27.1), and the 5,349 of v0.26.0 have the same fault and were not counted again. The 155 gaps fewer are the `influence_close` gaps, which v0.27.2 does not rank and lists as not ranked. Every other kind has the same number of gaps. Five fewer `incomplete_run` gaps are ranked, 225 instead of 230: they settle nothing alone, and are no longer in a suggestion. There are 536 suggestions of more than one gap instead of 566, and all settled what they reported. The exhaustive and the scoped tests agree on the same seeds.

> **Measured again, 2027-01-01,** at `f9f45fc` (for v0.27.3). All these counts are the same: 5,305 gaps, 2,066 ranked, 321 in both lists, 536 suggestions, and the same per kind. The generated pipelines have no gap of the kind `several_keys`, new in v0.27.3. The exhaustive and the scoped tests agree on the same seeds. The pipelines were counted again at `daffbfc`, after a change to how `import influence` finds an artifact ([#192](https://github.com/Vdtry-06/origin-trace/pull/192)), with the same counts.

**Must-sets instead of the dominator tree (§3.2).** One gap, a run, can label many edges, and a negative answer removes all of them at once. The dominator tree of §3.2 is exact only when each gap is one node. The implementation computes, for every node of the support graph, the set of gaps that every support path to it passes (must(v) = ∩ over support in-edges of (must(u) ∪ the edge's labels), the greatest fixed point), 64 gaps per pass. L± is then the findings both settled if confirmed and in must. The lemma of §3.2 also fails when two gaps ask about the same records: `by_name` and `unverified` of one run, `by_name` on a version in the graph and that version's `version_unknown` (the first is no longer raised), or a `two_versions` gap and another gap necessary on an edge where the run's records of that version are the only records (one of the whole run, or `not_accepted` of the edge). Each is on every path. The test groups such gaps.

**What settles if confirmed.** Besides *affected*: under an influence trigger, the record a gap asks for can let an existing measurement below the threshold count, which clears the edge. Such findings are counted in *if confirmed*.

**Fills that lower an edge.** A `version_unknown` fill copies the run's records onto the version. When a copy names an input without a digest, it can add a cap to an edge that has one already, and lower it. Those fills are analysed on a copy of the graph with the records added, from the sources, not by the bit-parallel passes. A fill also changes cleared edges and edges where its run raised no gap; both are part of the model.

**Filling more can settle less.** What a set of fills settles is not monotone. The cause is a rule of `impact`, not an error of the model: a record of a run that did not complete caps an edge at `needs_review` unless accepted evidence includes a run that did, and declared or influence evidence does not lift that cap. Example, with import (`TestVersionFillLowersByImport`): the policy accepts declared evidence, and a declared edge from version V of a table to Y makes Y `affected`. A failed run read the table, version unknown, and wrote Y. Recording that it read V puts its record on the same edge, and Y goes back to `needs_review`. On the 3,274 random graphs of seeds 1 to 6,000 with 1 to 8 gaps to fill, trying every set, adding a gap settled fewer findings in 1 (random graph, seed 946: `not_accepted` of an edge settles 1 finding, and `version_unknown` of the table its source is a version of brings that to 0).

Measured again on 2026-12-22, after the correction for gaps of one run, and on the code of v0.26.0, with the same numbers; `main` before it gives 3,271 graphs and the same two seeds. The 3,878 graphs first given here came from a count that this one does not reproduce.

**Fills that import refuses together.** In 1 of the same graphs (random graph, seed 1902) import refuses all the fills together, because they close a cycle. Two versions of one table each derive from it, by runs that read it without a version. Each may be the version the other's run read, but not both. The records contradict each other, so refusing them is right. Each gap alone stays ranked; the suggestion takes at most one of the two. Since the correction for alternatives, the two are also alternatives (they copy the table's record), which leaves them out of the same set before a copy is built: of the 3,274 graphs below, 72 have gaps that are alternatives, seed 1902 among them, and no other set is refused.

**Cost (§7).** With every edge a gap, at 100,000 nodes the ranking takes 1.19 times `impact` under a `use` trigger, and 3.85 times for an influence policy and a `use` policy together ([notes](../perf/notes.md#gap-ranking-at-100k)). *Since the correction for gaps of one run, every suggestion is counted on a copy of the graph, about one `impact` more per policy: 3.2 times `impact` under a `use` trigger, and 8.0 times for both policies, measured once on 2026-12-22. That is above the target of §7.* A gap goes through the affected pass only if its fill opens an edge from an affected artifact, and the passes visit only what the fills reach, so no estimate was needed (§3.3). The times at 1,000,000 nodes are in §7.

**Cost of fills analysed on copies.** A fill that lowers or raises an edge as above is analysed on five copies of the graph (its own count, the affected pass, each of the three steps of the suggestion). A copy shares what the fills do not write and computes statuses only, without the caveats of cleared findings; each such gap then costs about 10 times `impact`, whatever their number. Before that (JSON copies, caveats computed), it cost about 18 times `impact` and grew with the number of such gaps. `audit -gaps-exact N` bounds them; by default N depends only on the graph's size, the largest N up to 8 with N × (artifacts + edges) at most 1,250,000, so the same graph gets the same N on any machine, and a value set by the flag wins: the N with the highest upper bound of what they can settle (the needs_review findings reachable from their edges, counted by paths), then by key, are analysed; the others are not ranked, as "too costly to predict exactly (raise -gaps-exact)", keep their action, and stay out of the suggestion. With 100 such gaps on 100,000 nodes, the section took 282 s without the limit and 23 s with it ([notes](../perf/notes.md#gap-ranking-the-worst-case)). The budget was chosen from the bench runner (4 CPUs), where a gap analysed on a copy cost about 17.6 µs per artifact or edge, so that the worst case stays near 30 s: on the runner, 14.5 s at 100,000 nodes, 29.9 s at 500,000 and 11.3 s at 1,000,000 with 40 such gaps; N does not bound the ranking's own passes, which grow with the graph. These times are for gaps of influence evidence. Up to v0.27.4, a by-name gap that lowers an edge could take longer than 30 s whatever the limit, about 50 s at 100,000 nodes, in an earlier pass of the ranking ([#175](https://github.com/Vdtry-06/origin-trace/issues/175), [notes](../perf/notes.md#gap-ranking-the-worst-case)). That pass now repeats only inside the cycles of the support graph: 14.9 s before and 1.8 s after with one such gap, on one runner ([notes](../perf/notes.md#main-after-v0274-against-faster-impact-and-gap-ranking)). On a graph with very long paths or cycles the ranking can still take longer than 30 s whatever the limit: 47 s for one cycle of 100,000 nodes (same notes).

**Groups (§3.4, acceptance criterion 2).** A gap of a run covers every edge with that run's records, so "sign an attestation of run R" is one gap, and the test fills it at once. Groups of several runs or datasets (open question 3) are not built; they wait for pilot data.

**Greedy (acceptance criterion 3).** On 3,776 generated cases with a combination to choose, greedy found less than the best combination of k ≤ 3 gaps in 106 cases (130 findings in all).

> **Correction, 2026-12-22.** These numbers were out of date when v0.25.0 was released. They were measured at `74a44ce`. The ranking then changed at `86e53d6`, before #103 was merged, so that its fills match what import does; no release has the earlier behavior. On the same seeds, v0.25.0 gives 73 of 3,774 cases (93 findings in all). The change of behavior accounts for 106 → 68, and a change of the test's generator at `3dccbb5` for 68 → 73. With the fills corrected as below, it is 56 of 3,774 cases (73 findings). With the correction for gaps of one run, 51 of 3,772 cases (67 findings).

> **Measured again, 2026-12-24,** at `dc8baf1` (for v0.27.0), seeds 1–6,000: 79 of 3,869 cases (110 findings). v0.26.1 on the same seeds gives 51 of 3,772 (67 findings), as above. Between the two, the test's generator gained runs that name two versions of a dataset, and the ranking the `two_versions` kind; their shares were not measured apart. At `fa29e21` (for v0.27.1, 2026-12-27) the same: 79 of 3,869 cases (110 findings).

> **Measured again, 2026-12-29,** with the code of `30ace15` (for v0.27.2), seeds 1–6,000: 84 of 3,939 cases (118 findings). `TestPropertyGapGreedy` now takes the best combination over the ranked gaps only, as *Greedy, measured* does; before, it also counted gaps that are not ranked, which greedy may not choose. The code of v0.27.1, counted in the same way, gives 85 of 3,902 cases (117 findings). Counted in the old way, v0.27.2 gives 280 of 3,849 cases (431 findings): some gaps that v0.27.2 no longer ranks can still settle a finding, `influence_missing` next to a measurement in doubt among them ([#178](https://github.com/Vdtry-06/origin-trace/issues/178)).

> **Measured again, 2027-01-01,** at `f9f45fc` (for v0.27.3), seeds 1–6,000: 84 of 3,990 cases (118 findings).

> **Correction, 2026-12-22: the fills were not all what import does ([#113](https://github.com/Vdtry-06/origin-trace/issues/113)).** The import test filled only the gaps the report ranks, so it could not see a gap wrongly predicted to settle nothing. With every gap filled, v0.25.0 was wrong in four ways. All are fixed after v0.25.0:
>
> 1. **`unverified`, for a run that did not complete either.** The model signed the run's record and kept its failed outcome, so it asked for the event of a completed run as well. Import adds the attestation as a record of its own, without an outcome, and that alone settles the edge. The ranking hid the gap: 115 gaps on 1,000 pipelines.
> 2. **`version_unknown`, under a policy that accepts `integrity` only.** The attestation that lists the version's digest adds an `integrity` record that binds it, which the model left out: 46 gaps.
> 3. **`version_unknown`, with an influence measurement on the table's edge.** The model copied the measurement onto the version's edge. Import adds no measurement, so the ranking promised findings that import did not settle. The generated pipelines did not contain this case; they do now.
> 4. **A record that closes a cycle.** The model dropped only the edge that closes it. Import refuses the whole record and writes nothing. An action could ask for such a record. Now the run is left out of the fill and of the action, and when no run is left the gap is not ranked. The suggestion no longer combines gaps whose records close a cycle together.
>
> *Results*, *Fills that lower an edge* and *Greedy, measured* are corrected. The last had also given a run that is unsigned and has no `COMPLETE` event as an example of gaps that help only together. It is not one, because of the first defect. Before the correction, greedy was the best in 91.9%, 83.2% and 79.1% of the pipelines (k = 2, 3, 4), and below the best in 20 of 170 pipelines with at most 3 gaps.

> **Correction, 2026-12-22: gaps of one run filled together, found by the independent review before v0.26.0.** The model gave the changes of every gap of one run to one copy of the run's record: completed, bound by digest, signed. Import does not: each gap's action is a separate record. The event of a completed run that an `incomplete_run` gap asks for names the table as before, and the event a `version_unknown` gap asks for is the run's own event again, which still did not complete. So a run that did not complete and wrote a table without its version had two gaps that the model said settle 2 findings together, and import settled 1. The review found the same for a `by_name` gap and a gap of the run that wrote its input, and for the suggestion, greedy and all gaps alike: 27 of 285 suggestions. Fixed:
>
> 1. Each gap's fill adds the record its action asks for. A copy of a run's record that a version or `by_name` fill adds keeps its outcome, and an `unverified` fill reaches it only when it is an attestation that names inputs and outputs by digest and both ends of the edge have one.
> 2. The number a suggestion reports is counted by `impact` on a copy of the graph with all its records, whatever the passes predicted. While choosing, a gap that concerns a run another chosen gap concerns is evaluated together with them, not added up.
> 3. A `version_unknown` gap of a version without a digest that an attestation read is not ranked: an attestation names its inputs by digest only, so no single import records that it read the version (`TestVersionNoDigestReadByAttestation`). The action for an event that read such a version asks for the dataset version facet, not a digest.
>
> `TestPropertyGapsByImport` now also fills every gap of each suggestion of more than one gap, as its action says, in one graph, and checks the count the suggestion reports.
>
> *Found by the re-review, same day.* 4. The `version_unknown` gaps of one table, for different versions, that copy a record in common are alternatives: that record wrote or read one version, not both. Greedy and `all_gaps` took both, and promised the sum; import accepts both records, a run then writing two versions of one table, so the import test did not see it. A suggestion now takes at most one of them (`TestVersionGapsAreAlternatives`, five generated graphs where it took both), and the exhaustive best of the measurements below leaves such sets out. The import test's pipelines now give some places a second version, read by another signed run, and fail when a suggestion fills two versions of one place.
>
> *Found after the release of v0.26.0* (2026-12-23). 5. With alternatives, `all_gaps` compared greedy's choice with one way of filling every gap: greedy's answer to each question, or the first found. Another answer could settle more, and the report still said the suggestion settled as much as filling every gap; its count was still what import gives. Seed 97 of a review's harness (k = 3): the suggestion settled 2, the other version of the table with the same two gaps settles 3. On generated graphs: P56 settled 1 of 2, P3013 1 of 3, A5222 0 of 2 (no suggestion was shown). `all_gaps` now compares every way of filling all the gaps, each maximal set of answers that are not alternatives, up to 16 ways, and claims nothing beyond that. `TestAllGapsTakesTheBetterAlternative` imports seed 97's suggestion; `TestAllGapsTriesEveryAlternative` checks the three cases against every set of at most k gaps without alternatives, and `TestAllGapsNotBelowBestSweep` every such case of 8,000 seeds of each generator. With it, the 1,000 pipelines of the import test give the same gaps and 542 suggestions of more than one gap (539 before), all settling what they report. 6. The action of a `version_unknown` gap of a version with a digest, read by an OpenLineage event, asked for "a dataset version facet with a digest on that input, or an attestation that lists the digest", which reads as if the digest went in `datasetVersion`. It now names the `originTrace_digest` facet and the digest on that input in the run's event; a version read by an attestation that names the table by uri gets "list sha256:… for that input in the attestation". The dataset version facet alone does not settle such a gap: it names the table at that version, another artifact than the version with the digest, so the action does not offer it (`TestVersionDigestActionByImport`).

### Greedy, measured

Measured on 2026-12-22, after the corrections above; measured again after the corrections for gaps of one run and for alternatives, which changed only the random graphs' rows (sets of alternatives no longer count as the best), and on the code of v0.26.0, with the same numbers.

**There is no constant bound.** Take k − 1 runs that each export two artifacts from the source, and next to them one run whose output is read by a training run that writes N models. No run is signed, and the policy requires verified evidence. Greedy takes the exports first and settles 2(k − 1) + 1 findings, whatever N is. The best k gaps include both runs of the chain and settle N + 1 + 2(k − 2), for N ≥ 2. For k = 2 and N = 50 that is 3 findings against 51. The reason is that gaps complement each other: signing the training run settles nothing until the run before it is signed, so the gain is not submodular, and the usual guarantee for greedy does not apply. Greedy can also find nothing, when no gap settles anything alone, as in a chain of two unsigned runs without the exports.

**How often it matters.** Greedy was compared with the best combination, found by trying every set of at most k gaps, and with pair lookahead, where each step adds the one or two gaps with the most further findings per gap. Neither of the two is in the tool. The ratio is the findings greedy settles over the most that k gaps can settle.

| Graphs, with more than k gaps | k | Cases | Greedy is best | Mean ratio | 5th percentile | Worst | Findings missed | Pairs are best |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Random, 2 to 13 artifacts | 2 | 2,591 | 98.5% | 0.991 | 1.00 | 0 of 2 | 46 of 6,836 | 99.8% |
| | 3 | 2,127 | 98.2% | 0.990 | 1.00 | 0 of 4 | 52 of 7,090 | 99.9% |
| | 4 | 1,721 | 98.0% | 0.992 | 1.00 | 0 of 2 | 49 of 6,735 | 99.9% |
| Pipelines, 10 to 60 artifacts | 2 | 1,273 | 94.6% | 0.986 | 0.90 | 3 of 9 | 132 of 10,436 | 98.7% |
| | 3 | 1,199 | 90.6% | 0.981 | 0.85 | 1 of 3 | 218 of 12,555 | 97.7% |
| | 4 | 1,127 | 88.5% | 0.980 | 0.85 | 1 of 3 | 264 of 13,899 | 97.2% |

- With k = 1 greedy was the best in every case, as it must be.
- On the pipelines with k = 3, greedy missed the best in 113 cases: in 4 no further gap gained anything alone, so it stopped early, and in 109 it chose other gaps.
- Pair lookahead has no bound either. Its worst pipeline case with k = 3 was 4 findings of 10, and in the counterexample with a chain of three runs it settles 5 of 52, like greedy.
- With at most k gaps, greedy can still miss: it settled less than the best in 1 of 170 pipelines for k = 3. Since this measurement, the suggestion compares greedy with filling all the gaps in that case, and takes the larger result, without the gaps that add nothing. On the measured graphs this is then always the best, except where import refuses all the fills together. It is a comparison, not a rule, because filling more can settle less (above). The table gives greedy alone.
- On the repository's examples greedy was always the best, but only 4 cases have more than 3 gaps.
- A search for bad cases for k = 2, among graphs of 12 artifacts and at most 8 runs, reached 2 findings of 10.

*Measured again on 2026-12-24*, at `dc8baf1` (for v0.27.0). The rows of the pipelines are the same: these pipelines have no run that names two versions of a dataset. The random graphs now include runs that name two versions of a dataset, and 105 of the 6,000 have more than 20 gaps and were left out (71 before):

| Random, 2 to 13 artifacts, k | Cases | Greedy is best | Mean ratio | 5th percentile | Worst | Findings missed | Pairs are best |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 2,800 | 98.2% | 0.988 | 1.00 | 0 of 2 | 63 of 7,322 | 99.8% |
| 3 | 2,340 | 97.4% | 0.985 | 1.00 | 0 of 2 | 87 of 7,623 | 99.8% |
| 4 | 1,956 | 96.2% | 0.980 | 1.00 | 0 of 2 | 118 of 7,340 | 99.8% |

*Measured again on 2026-12-27*, at `fa29e21` (for v0.27.1). The rows of the pipelines are the same. The random graphs can have cycles once a gap is filled, and a gap whose fill would make import leave an edge out is no longer ranked, so a few cases drop out:

| Random, 2 to 13 artifacts, k | Cases | Greedy is best | Mean ratio | 5th percentile | Worst | Findings missed | Pairs are best |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 2,798 | 98.2% | 0.988 | 1.00 | 0 of 2 | 63 of 7,318 | 99.7% |
| 3 | 2,336 | 97.5% | 0.985 | 1.00 | 0 of 2 | 86 of 7,614 | 99.8% |
| 4 | 1,953 | 96.2% | 0.980 | 1.00 | 0 of 2 | 116 of 7,327 | 99.8% |

*Measured again on 2026-12-29*, at `30ace15` (for v0.27.2). The rows of the pipelines are the same. On the random graphs influence gaps next to a measurement that keeps the edge from clearing are no longer ranked, and 75 of the 6,000 have more than 20 gaps and were left out (105 before):

| Random, 2 to 13 artifacts, k | Cases | Greedy is best | Mean ratio | 5th percentile | Worst | Findings missed | Pairs are best |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 2,790 | 98.1% | 0.987 | 1.00 | 0 of 2 | 66 of 7,277 | 99.7% |
| 3 | 2,317 | 97.1% | 0.983 | 1.00 | 0 of 2 | 95 of 7,522 | 99.7% |
| 4 | 1,943 | 95.9% | 0.979 | 1.00 | 0 of 2 | 121 of 7,246 | 99.9% |

*Measured again on 2027-01-01*, at `f9f45fc` (for v0.27.3). The rows of the pipelines are the same. On the random graphs, 1,641 of the 6,000 have no `needs_review` finding, 1,702 before, and a few more have more gaps than k; as before, 75 of the 6,000 have more than 20 gaps and were left out:

| Random, 2 to 13 artifacts, k | Cases | Greedy is best | Mean ratio | 5th percentile | Worst | Findings missed | Pairs are best |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 2,795 | 98.0% | 0.987 | 1.00 | 0 of 2 | 67 of 7,284 | 99.7% |
| 3 | 2,326 | 97.0% | 0.982 | 1.00 | 0 of 2 | 97 of 7,534 | 99.7% |
| 4 | 1,955 | 95.8% | 0.979 | 1.00 | 0 of 2 | 123 of 7,266 | 99.9% |

The counts on the 3,274 random graphs above (*Filling more can settle less*, *Fills that import refuses together*) are those of v0.26.0's generator, and were not counted again.

**What was not measured.** Graphs with more than 20 gaps were left out: 610 of the 2,000 pipelines, and 71 of the 6,000 random graphs. The pipelines are generated, and how often real ones look like the counterexample is not known. All fills were analysed, without the limit of `-gaps-exact`.

**Time.** One run in WSL (2 CPUs, 3.8 GiB, go1.27.5), before the correction, on pipelines with 20 gaps, k = 3. The two alternatives analyse one set at a time, while greedy analyses 64 gaps per pass, so their times are those of a plain implementation. All three settled the same number of findings on these four graphs.

| Artifacts | Greedy | Pair lookahead (418 sets) | Every set (1,350 sets) |
|---:|---:|---:|---:|
| 100 | 0.4 ms | 8 ms | 20 ms |
| 1,001 | 0.3 ms | 9 ms | 32 ms |
| 10,001 | 2 ms | 69 ms | 222 ms |
| 100,002 | 36 ms | 2.0 s | 6.9 s |

The number of sets grows with the gaps, not the graph: 1,350 for 20 gaps and k = 3, and 166,750 for 100 gaps. A limit of 1,000 sets would cover 1,278 of the 1,369 measured pipelines for k = 3; above such a limit another method is still needed.

To measure again: `go test ./pkg/impact -run '^TestGreedyMeasure$' -v -count=1 -greedy-full`, and the same with `TestGreedyTiming`. CI runs a sample, and `TestGreedyTrap` pins the counterexamples.
