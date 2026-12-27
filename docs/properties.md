# Five properties of impact analysis, and why they hold

This page argues five properties of `impact` from the code in `pkg/impact/impact.go` (`verdict`, `decide`, `propagateFixed`, `propagatePass`), and names the tests that check each. The arguments are sketches over the code, not machine-checked proofs. The tests are property tests on random cases and can miss one. Each property gives its conditions, the argument, what fails when a condition is dropped, and its tests.

## Notation

An event names a source. Every event except `key_revoked` (a dataset or derived right withdrawn, an artifact withdrawn) is analysed under one policy at a time; `artifact_revoked` uses a built-in policy with the use trigger. Key revocation is computed by another function and is outside this page. The edges in `edges` are acyclic (`lineage.Build` rejects a cycle). The recorded edges are those and the ones in `left_out_edges`, which close cycles.

`verdict(e)` is the state an edge gives under the policy, one of `cleared < needs_review < affected`. In ancestry mode it is always `affected`. `propagatePass` visits artifacts in topological order. A source is `affected`; an artifact `v` with at least one in-edge from an artifact with a state gets

    state(v) = max over in-edges (u, v) with a state of  min(state(u), verdict(u, v)),

and an artifact with no such in-edge gets no state: it is *not reached* and is not listed.

With `left_out_edges`, whose verdict is at most `needs_review` in evidence mode, there is no topological order. `propagateCyclic` then works out the three states from the strongest down, each breadth first over all recorded edges, and gives the same maximum (`TestPropertyLeftOutStatuses` compares it with the formula, iterated until nothing changes).

Table scope ([events on one version of a table](propagation.md#events-on-one-version-of-a-table)) raises to `needs_review` an artifact derived from a table whose version was reached and not cleared, or from the unversioned table of the event's version. It never lowers a state and never gives `cleared`. `propagateFixed` repeats `propagatePass`, with the tables found so far, until a pass finds no new one.

## 1. *Not reached* is exact with respect to the records

**Statement.** If an artifact is not listed for an event, no chain of recorded edges, those in `left_out_edges` included, leads from the event's source to it. Equivalently, every artifact with a recorded path from the source has a state.

**Conditions.** The graph that was loaded; any policy; evidence mode or ancestry mode.

**Argument.** Induction on the topological order. Let `s = x0, x1, …, xk = v` be a recorded path. `x0` is a source and has the state `affected`. If `x(i-1)` has a state, the edge `(x(i-1), x(i))` is an in-edge of `x(i)` from an artifact with a state. `verdict` returns one of the three states on every path through it, including the caps for inputs named without a digest, for runs that did not complete and for runs that name two versions of one dataset, and the out-of-scope blocker of [RFC 0004](rfc/0004-identity-scopes.md#2-a-new-verification-result). All three are above *unreached*, so the maximum is taken over a non-empty set, and `x(i)` gets a state. Table scope only adds states. Hence `v` has a state. With `left_out_edges` the induction is on the length of the path: the last of the three breadth-first searches follows every recorded edge out of an artifact with a state.

**Without the condition.** The statement is about the records, not the world. When a true edge was never recorded, an artifact the dataset did reach can be *not reached*. In the [benchmark](benchmark.md) with 5% of the true edges unrecorded (`p_missing_edge` 0.05), under the `bottleneck` ground truth, 347 truly affected artifacts are not reached, and ancestry misses them too (`docs/bench/results.csv`). The converse, "listed implies a recorded edge path", needs a condition as well: through table scope an artifact can be listed as `needs_review` from a table whose version was reached, without an edge path from the source.

**Tests.** `TestPropertyRecordedPathIsListed` (`pkg/impact/notreached_test.go`) checks the direction stated here. `TestPropertyAncestryCoversEvidence` (`pkg/impact/property_test.go`: every artifact flagged in evidence mode is affected in ancestry mode) checks the other inclusion.

## 2. An input named without a digest gives at most `needs_review`

**Statement.** In evidence mode, if an edge carries a record that names its input without a digest (`by_name`), and no counted record of a completed run binds that input by digest, the edge's verdict is `needs_review`: never `affected`, never `cleared`. An artifact whose every recorded path crosses such an edge is at most `needs_review`.

**Conditions.**

- Evidence mode. In ancestry mode every edge is `affected`.
- The `by_name` record is kept, that is, its signature did not fail. An invalid `by_name` record still prevents `cleared` (see below).
- The lifting record must be counted by the policy: valid for the edge, of an accepted type, and, under `require_verified`, verified. A record whose verification is `out_of_scope`, or anything else but `valid`, is not counted there. It must also be an `execution` or `integrity` record, not be `by_name` itself, and come from a run that completed.

**Argument.** In `verdict`, `onlyByName(kept, counted)` is true under these conditions. The verdict is then set to `needs_review` whatever `decide` returned. The only later rule, for runs that did not complete, sets `needs_review` again or leaves it. So `verdict(e) = needs_review`. For an artifact, every term of the maximum is a minimum over a path that contains such an edge, hence at most `needs_review`. Table scope gives `needs_review` too. An invalid `by_name` record (`invalidByName`) only turns `cleared` into `needs_review` and never blocks `affected`.

**Without the condition.** Add a counted, completed `execution` or `integrity` record that binds the input by digest: the cap is lifted and the edge is `affected` again (`TestByNameCapIgnoresRelation`). Remove the `by_name` records from an edge whose only other evidence is a measurement below the threshold: the measurement then clears the edge (`TestRemovingByNameRecordMayClear`). This is why property 4 excludes `by_name` records.

**Tests.** `TestByNameNeedsReviewAtMost`, `TestByNameCapIgnoresRelation`, `TestRemovingByNameRecordMayClear` (`pkg/impact/byname_test.go`); `TestReverifyKeepsByNameCap` (`cmd/origin-trace/byname_test.go`).

## 3. The order of import does not change the graph

**Statement.** For a set of import steps, all orders of the steps that import write the same `graph.json`, byte for byte.

**Conditions.** The same records, the same flags and the same trust root; origin-trace v0.27.1 or later, and a graph that no earlier release wrote. All events of a run are in one step, or [#136](https://github.com/Vdtry-06/origin-trace/issues/136) applies. No attestation file names one edge of the final graph more than once, by two dependencies or subjects, or in two statements, that are one artifact there. No two attestation files that name one edge of the final graph, copies of one file included, have the same `ref`, which is the path given to import, cleaned: not `att.json` from two directories, nor `./att.json` and `att.json`, nor one path whose file changed in between. For influence reports ([#162](https://github.com/Vdtry-06/origin-trace/issues/162)): no two results measure one edge of the final graph with the same `ref`, whatever their `method`, other than one report file imported again; what each result gives for an end, a full digest, an ID or a name, means one and the same artifact in the final graph and in every graph before it where it means any; and each gives `relation` when more than one edge of the final graph joins its ends. The statement is about the graph; how a name in an event resolves to an artifact is a separate rule.

**Argument.** Importers write fragments, and one pass joins all fragments over digests, versions and places ([importing](importing.md)). An artifact's ID comes from a digest, a version or a place, never from the record that came first, so the clusters do not depend on the order (`TestPropertyAssembleOrderFree`, `TestPropertyReassembleOrderFree`). Evidence on an edge is a union of records, one copy of each, which under the conditions does not depend on the order either. The verification an import records, `out_of_scope` included, is computed from the record and the trust root alone, not from what was imported before. An uncertain edge on a cycle is not dropped but kept in `left_out_edges`; each import starts from all recorded edges and leaves out every uncertain edge whose ends are in one strongly connected component, a function of that set (`TestPropertyLeftOutOrderFree`). Every write puts the graph in one canonical order ([graph format](graph-format.md)), so equal graphs give equal bytes. Since `impact` reads only the graph (and the trust root with `-trust`), its result does not depend on the order of import either.

**An order can be refused.** A cycle of sure edges is an error, and nothing is written. When a record says that two artifacts on such a cycle are one, the edge between them is dropped and the cycle can end, so the orders that import that record first succeed, and those that meet the cycle first are refused (`TestOrderRefusedBeforeJoin`). An influence report is refused when the edge it measures is not in the graph yet, one without a `relation` when two edges join the same ends by then, one that uses a name two artifacts have by then, unless it is the ID of one (then that one is meant), one that uses an ID that a join has changed by then (an ID made from a digest changes when a record adds a digest of a preferred algorithm), one that uses a full digest that is also the ID or a name of an artifact with other content, one that measures an edge whose two ends are one artifact by then, and one that gives two results with one `method` and `ref` on edges that are one by then. Under the conditions above, no order that imports writes another graph.

**Without the conditions.** When an attestation file names one edge more than once, its records have one `ref`; if they were on two edges that a later import makes one, one record can replace the other, and which one stays depends on the order. Two attestation files can have one `ref` too: on an edge both name, the `execution` record of the last one imported stays, and so does its `integrity` record when the digests are the same, except that one that is not `valid` never replaces a `valid` one, and that when the two were on two edges that a later import makes one, the one that stays is not always the one imported last. Of two influence results with the same `method` and `ref` on one edge, the last one imported stays, also when they differ only in `measured_at` or in the file they come from, except that one that is not `valid` never replaces a `valid` one. When an import makes two edges one, a result on one of them replaces one with the same `ref` on the other, whatever the `method`, and the one that stays is not always the one imported last. A result that names an end by an ID or name that can mean two artifacts, or gives no `relation` where two edges join the ends, goes on the artifact or edge that is there when it is imported. In each case two orders can both import and write different graphs, and `impact` can then differ too. From v0.20.0 to v0.27.0, an uncertain edge on a cycle was dropped, and the graph could depend on the order. Before graph format v1, an OpenLineage dataset joined to an in-toto artifact kept the ID it had first ([importing](importing.md)). Outside the graph, an event that names a joined dataset by its OpenLineage name is refused when in-toto was imported first ([#60](https://github.com/Vdtry-06/origin-trace/issues/60), open).

**Tests.** `TestPropertyLeftOutOrderFree`, `TestOrderRefusedBeforeJoin` (`internal/tracebug/leftout_property_test.go`), `TestLeftOutEdgesAnyOrder` (`cmd/origin-trace/leftout_test.go`), `TestPropertyImportOrderFreeV1` (300 seeds, `internal/tracebug/formatv1_property_test.go`), `TestImportOrderGivesSameGraph`, `TestInfluenceOrderConditions` (`cmd/origin-trace/determinism_test.go`), `TestPropertyAssembleOrderFree`, `TestPropertyReassembleOrderFree` (`pkg/lineage`).

## 4. Removing evidence never adds a `cleared` artifact

**Statement.** Removing one piece of evidence that is neither an influence measurement nor a `by_name` record, or removing all the evidence of one edge, never increases the number of `cleared` artifacts.

**Conditions.** As stated: the removed evidence is not an influence measurement and not `by_name`, or the whole edge is emptied. The policy and the trust root stay the same. An edge in `left_out_edges` keeps at least one record that is not an influence measurement: a graph where it has none is refused.

**Argument.** First, the set `C` of edges whose verdict is `cleared` can only shrink.

- `decide` returns `cleared` only under an influence trigger, with at least one accepted measurement, the highest below the threshold, every score plus margin below it, and no out-of-scope measurement that reaches the threshold under `require_verified` (the blocker). All of that depends only on the influence measurements, which the removal leaves as they are. They also keep the accepted set non-empty.
- The caps of `verdict` can then only lower the state. The `by_name` cap and its invalid-signature variant depend on whether some kept record is `by_name` (unchanged, since the removed one is not) and on whether a counted lifting record exists (it can only disappear). The rule for runs that did not complete never gives `cleared`. The cap for a run that names two versions of one dataset (property 5) never gives `cleared` and never blocks it, so whether it applies does not change whether an edge is `cleared`. It is the one cap that is not local: it depends on the run's records on other edges, so the removal can end a conflict and lift it on an edge it did not touch. That turns `needs_review` into `affected` at most.
- Emptying an edge makes `decide` return `needs_review` ("no valid evidence").

So an edge that is `cleared` after the removal was `cleared` before. Other verdicts can move either way (removing the only accepted record of a `use` trigger turns `affected` into `needs_review`), but none becomes `cleared`.

Second, the removal deletes no edge, so the same artifacts are reached. By the formula, a reached artifact is `cleared` exactly when every in-edge from a reached artifact is in `C` or comes from a `cleared` artifact, and table scope did not raise it. By induction on the topological order, with `C` no larger, an artifact that was not `cleared` before is not `cleared` after, as long as table scope raises at least the artifacts it raised before. It does: the tables it starts from are those reached and not `cleared`, a set that by the same induction can only grow, pass after pass. So no artifact becomes `cleared`.

With `left_out_edges` there is no topological order, and the second step is over paths. A reached artifact is not `cleared` exactly when table scope raised it, or a recorded path leads to it from a source or from an artifact table scope raised, with no edge in `C`. A left-out edge is in `C` only when its evidence clears it, since its own cap never gives `cleared`. With `C` no larger, every such path is still there, and table scope starts from at least the same tables.

**Without the condition.** Removing the highest of two influence measurements lets the lower one decide, and the edge becomes `cleared` (`TestRemovingHighestMeasurementMayClear`). Removing the last `by_name` record lifts the cap, and a measurement below the threshold clears the edge (`TestRemovingByNameRecordMayClear`). A graph with fewer records is not always a more cautious one.

**Tests.** `TestPropertyRemoveNonInfluenceEvidenceNeverAddsCleared`, `TestPropertyRemoveAllEvidenceOfEdgeNeverAddsCleared`, and the two counterexamples above (`pkg/impact/property_test.go`, `pkg/impact/byname_test.go`), 400 random graphs of 2 to 13 artifacts per property by default (`-cases` sets more). `TestPropertyRemoveEvidenceLeftOutNeverAddsCleared` (`pkg/impact/leftout_test.go`) does the same on graphs with `left_out_edges`. `TestPropertyRemoveEvidenceTwoVersionsNeverAddsCleared` (`pkg/impact/twoversions_test.go`) does the same on graphs where up to a third of the cases have a run that names two or three versions of one dataset, and removes one of that run's records in 1,849 of 20,000 cases.

## 5. A run that names two versions of one dataset gives at most `needs_review`

**Statement.** In evidence mode, take an edge with a kept OpenLineage record of run R, where R's records name two or more versions of dataset D on one side (as output, or as input), and the edge's end on that side is one of them, named as D. If no counted `execution` or `integrity` record of a completed run that is not itself such a record is on the edge, the edge is never `affected`. It is `needs_review`, or `cleared` when `decide` clears it. An artifact whose every recorded path crosses such an edge is at most `needs_review`, unless one of those edges is `cleared`.

**Conditions.**

- Evidence mode. In ancestry mode every edge is `affected`.
- The record is an OpenLineage record: `execution`, `unsigned`, with no source file. Attestations and influence reports never set the cap. The record is kept: its signature did not fail.
- Which dataset R named the end as comes from `to_datasets` or `from_datasets` ([graph format](graph-format.md#evidence)). Without the field (a graph written before v0.27.0), an end that is a version of several datasets counts as named as each, so no conflict is missed.
- The lifting record must be counted by the policy, as in property 2. It must be an `execution` or `integrity` record of a completed run (no `outcome`), and not a record of a run that names two versions of a dataset at that end. Examples are a signed attestation of R that lists the version, and the event of another completed run of the same job, on the same edge.

**Argument.** In `verdict`, `runTwoVersions` returns the conflicts under these conditions, read from `lineage.RunTwoVersions` over every recorded edge (once per index). The verdict is then set to `needs_review` unless it is `cleared`, and no later rule raises it. For an artifact, the argument of property 2 applies.

**Why it never blocks `cleared`.** R writes one version of an output and reads one version of an input. So one of its records is wrong, or it wrote or read several (it appends, say), and the records do not say which. The cap says the edge may not be real. A measurement below the threshold on the edge still holds: if the edge is real, the influence was measured low, and if it is not, there was none. The cap for runs that did not complete does the same, for the same reason.

**The cap is not local.** Whether an edge is capped depends on R's records on other edges, the edges of its other versions. Adding a record of another version caps an edge that did not change, and removing one can lift the cap. Property 4 still holds (see there). The gap model checks this: a fill that copies a run's record to a version is analysed on a copy of the graph when it makes the run name a second version.

**Without the condition.** With one version, R's record counts as usual and the edge is `affected` (`TestTwoVersionsNeedsReviewAtMost`). A signed attestation, or the event of another completed run on the edge, lifts the cap. A run that did not complete, `declared` evidence, a record with an invalid signature, a record the policy does not count, and another run that names the same two versions do not lift it (`TestTwoVersionsCapLifted`). When R named the end as another dataset (`to_datasets`), there is no conflict (`TestTwoVersionsSideAndDataset`).

**Tests.** `TestTwoVersionsNeedsReviewAtMost`, `TestTwoVersionsCapNeverBlocksCleared`, `TestTwoVersionsCapLifted`, `TestTwoVersionsSideAndDataset`, `TestPropertyTwoVersionsCap` (`pkg/impact/twoversions_test.go`), `TestRunTwoVersionsCap` (`cmd/origin-trace/twoversions_test.go`, through import and the gap report). The property test checks the statement against `lineage.RunTwoVersions` directly, on 400 random graphs by default. With `-cases 20000` it checked 14,367 capped edges.

## Related

[Propagation](propagation.md) states the rules these properties are about; [limits](limits.md) says what the tool does not claim; the [ablation](bench/ablation.md) measures what signatures and the third state change on the benchmark.
