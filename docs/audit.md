# Audit report

`origin-trace audit` writes one report for an auditor. It runs the analyses the tool already has and joins them; it adds no analysis of its own:

- **verify** (with `-trust`): re-reads each evidence's source record and checks its signature. See [verification](verification.md#re-verifying-recorded-evidence).
- **coverage**: lists what the graph does not back with evidence. See [coverage](coverage.md).
- **impact**: what the event reaches, under which policy, and why. See [propagation](propagation.md).

```sh
origin-trace audit -g graph.json -e <event_type>:<target> \
  [-trust trust.json [-reverify] [-base dir]] \
  [-mode evidence|ancestry] [-policy ID] [-import-report report.json]... \
  [-gaps-k N] [-gaps-exact N] [-format md|html|json] [-o file]
```

| Flag | Meaning |
|---|---|
| `-g`, `-e` | The graph and the event, as for `impact`. |
| `-trust` | Run verify against this trust root. Without it, the report says that signatures were **not re-checked** and that verification statuses are as recorded in the graph. |
| `-reverify` | Analyse with the re-verified statuses instead of the recorded ones (needs `-trust`), as `impact -reverify` does. |
| `-base` | The only directory verify may read source records from (needs `-trust`); default: the graph's directory. |
| `-mode`, `-policy` | As for `impact`. |
| `-import-report` | A report that `import -report` wrote ([import reports](importing.md#import-reports)), or `migrate -report` or `origin-trace-keyless verify -write -report`; repeat for each write that built the graph, in any order. The audit checks that they lead to the graph ([below](#import-reports-and-the-graph)), adds up those that do, and lists what the imports left out, by reason. Without it, the report says that whether an import left out records is not known. A report that is not valid is an error (exit 1). |
| `-gaps-k` | How many gaps the suggestion in [Gaps to fill first](#gaps-to-fill-first) may combine (default 3; 0 or 1: no suggestion). Negative is a usage error (exit 2). |
| `-gaps-exact` | How many gaps whose fill must be analysed on a copy of the graph the ranking analyses at most (default: from the graph's size, [below](#cost); 0: none). A value set here always wins. The others are not ranked, as too costly ([below](#cost)). Negative is a usage error (exit 2). |
| `-format` | `md` (default), `html` or `json`. |
| `-o` | Write the report to this file, atomically; default: standard output. |

Changed in v0.21.0: `-o` was the format and `-out` the file. `impact` and `coverage` changed the same way (`-format text|json`, `-o file`). For one minor release the old form still works and prints a warning: `-o md`, `-o html` or `-o json` without `-format` is read as the format, and `-out` as `-o`. With `-format` given, `-o` is always a file name.

The example [`examples/openlineage`](../examples/openlineage/README.md#audit-report) audits the withdrawal of a Postgres table that feeds a signed in-toto build of a model: [audit.md](../examples/openlineage/audit.md), [audit.html](../examples/openlineage/audit.html).

## Contents

Markdown and HTML follow this order; JSON has the same content.

1. **Inputs.** The graph and trust root, each with its path **exactly as given** on the command line and the sha256 of the bytes that were analysed. The report never prints an absolute path the user did not type. Also the event, the settings, the tool version and the time. When the event's target is a dataset series (an OpenLineage table name), an **Applies to** row lists every version the event covers.
2. **Conclusion.** Per policy, how many artifacts are `affected`, `needs_review` and `cleared`; whether verify ran and what it found; when verify met evidence from keyless Sigstore records that only `origin-trace-keyless` can check (`needs_keyless`), how many, and how many of them lie on the event's paths (in JSON, `summary.needs_keyless` and `summary.needs_keyless_on_paths`, 0 when verify did not run); how many coverage gaps lie on the event's paths. Notes from impact follow, among them, when something is cleared, that clearances rest on influence measurements, which are experimental. In Markdown and HTML a cleared finding reads *CLEARED (influence, experimental)*; JSON keeps the status `cleared` and adds `"basis": "influence"` to the finding (other findings have no `basis`). A cleared finding that rests on a measurement with **no margin** (the policy sets no `clear_margin` and the measurement has no `stderr`, or `stderr` 0) is marked *Cleared with no margin* in Markdown and HTML and gets `"no_clear_margin": true` in JSON, and a note counts them ([clearing with no margin](propagation.md#clearing-with-no-margin)).
3. **Gaps to fill first.** Only when a policy has `needs_review` findings: the records the graph lacks behind them, ranked by how many findings each would settle, with the action that fills each ([below](#gaps-to-fill-first)).
4. **Findings.** Per policy, a table of the reached artifacts (with the **version** of each dataset version, and the dataset it belongs to), then for each artifact its digest, any caveat, and its path hop by hop. Each hop lists every evidence on the edge: its type, the verification **recorded** in the graph, verify's result for it (and the actual status if it differs), the signer, and the source record. Evidence that `origin-trace-keyless` checked also shows its separate checks (for example *signature valid, identity revoked*, or why a keyless signature could not be checked) and its verified signing time ([keyless signatures](verification.md#three-separate-answers)). A path that continues another artifact's path prints only its own hops, after a line naming its length, its source and the artifact whose section holds the hops before (*Path: 3 hops from D. Hops 1–2 are the path of M2.*, a link to that section), so the report grows with the graph, not with the square of its depth. Sections are anchored by position (`p1-f2`: policy 1, finding 2), never by ID. Changed after v0.13.0 ([#35](https://github.com/Vdtry-06/origin-trace/issues/35)): earlier reports printed every path in full. The JSON report keeps every path in full, unchanged.
5. **Coverage.** First the gaps that lie on the event's paths (edges between reached artifacts, and the reached artifacts themselves; since v0.14.0 also the table-level artifact a path starts from when the event is on one version, and since v0.20.0 the table or version a path starts from when a path reaches the other side, see [propagation](propagation.md#events-on-one-version-of-a-table)), then the whole graph's metrics, then, when there are any, the [provenance conflicts](coverage.md#provenance-conflicts) and the provenance not compared because the output is known by name only. Each row and section appears only when it is not empty; the JSON report always has them.
6. **Imports.** With `-import-report`: how many reports, records read, records or parts of records left out (with a table by reason code), and failed imports, counting only the reports on the graph's chain; and whether the chain is complete. Without it: that no import report was given. In JSON, `imports` is always there; `reports: 0` means not known, not that nothing was left out.
7. **Verify.** The counts, and every result other than `ok` and `skipped`; discrepancies are marked.
8. **Limitations.** Fixed statements, plus statements that depend on how the report was produced:
   - `cleared` holds only within the lineage the graph records;
   - without import reports, that whether an import left out records is not known, and to pass them with `-import-report`; with them, how many records or parts of records the imports left out, by reason code ([issue codes](importing.md#issue-codes)), which imports failed, whether the reports lead to this graph, and how many reports are not on its chain and were not counted;
   - influence evidence does not compose over several steps ([case study](case-study.md), [RFC 0001 results](rfc/0001-dev-results.md));
   - when a path crosses an artifact that a record names by URI alone, that naming a location does not say which content was there (the finding itself says *Named by URI alone (a name, not a digest)*);
   - when a path crosses a warehouse table that a build names without a version, that it may have used any version, so such artifacts are needs review for an event on one version;
   - when a path crosses a table the graph holds both without a version and with versions (`tables_with_and_without_version`), that what derives from either side may concern the other, so it is needs review at least;
   - when the graph holds artifacts known by a digest in another algorithm than the rest (`digest_algorithm_unmatched`), on the event's paths or not, that a record naming content by another algorithm is not joined, so lineage may stop there;
   - when a path crosses a Postgres table that the graph also holds under another namespace (`datasets_same_name_different_namespace`), that lineage recorded under the other namespace is not followed if both name one server;
   - when the graph holds artifacts with names, versions or joins carried over from a graph in format v0 (`artifacts_from_graph_v0`), on the event's paths or not, that format v0's rules made them and importing the source records again may give other statuses;
   - when the graph holds OpenLineage runs that name two or more versions of one dataset (`runs_with_two_versions`), on the event's paths or not, that one of the run's records is wrong or the run wrote or read several versions, and that every version keeps its edges ([importing](importing.md#dataset-versions)); and how many of those runs name a version whose dataset is not recorded (a graph written before v0.27.0), which may be no conflict at all;
   - when the graph has provenance conflicts, that not mentioned is not denied and origin-trace does not decide which record is right;
   - `unsigned` and `unverified` evidence records what a system reported, not what a key holder signed;
   - when verify did not run, recorded statuses are not proof; when it ran without `-reverify`, the analysis used the recorded statuses;
   - when verify met evidence from keyless Sigstore bundles (`needs_keyless`), that only `origin-trace-keyless` can check it and verify did not, and with `-reverify` that the analysis counted it as unverified;
   - in `ancestry` mode, every descendant is reported affected.

## Gaps to fill first

Since v0.25.0, when a policy has `needs_review` findings, the report says which missing records would settle them: give them a certain verdict. Each gap is one record the graph does not have, of one of these kinds, with the action the report gives for it:

| Gap | What is missing | Action |
|---|---|---|
| `by_name` | a run names an input by name only, and the policy counts nothing else on that edge | two records, both needed: list the input's digest, with its uri, in that run's record; and add the `originTrace_digest` facet with that digest to the input in the event of the run that wrote it, and import it again. Not raised when the input has one version in the graph whose `version_unknown` gap copies both records the fill needs, the run's read and the writer's write: one question, and the `version_unknown` action asks for every record the `by_name` fill needed. That gap's `settles_either_way` can be smaller than the `by_name` gap's was, since it asks about every run that read or wrote the table |
| `incomplete_run` | the only records are of a run that did not complete | import the record of a completed run of the step |
| `unverified` | the policy requires verified evidence, and the records are not signed by a key in the trust root, or are signed by one whose [scope](verification.md#scopes) does not cover them (`out_of_scope`) | sign an attestation of the run (or the influence report) with a key the trust root trusts for it and import it with `-trust`; for `out_of_scope` records, the action says so and gives the scope; for an output that is a place, the attestation names its version |
| `not_accepted` | the edge has records, none of a type the policy accepts | record the edge with evidence the policy accepts; into a place, record the edge into its version |
| `two_versions` | an OpenLineage run names two or more versions of one dataset as output (or input), so its records of each are needs review at most ([propagation](propagation.md#runs-that-name-two-versions-of-one-dataset)) | if the run wrote (read) that version, sign an attestation of the run that lists it, with its inputs (its output) by digest, with a key in the trust root, and import it with `-trust`. A version of several datasets the run names two versions of is one gap, whose action names them all. Not ranked when the version has no digest, or when no input (output) of the run there has one: an attestation names both ends by digest, and only a counted record of another completed run on the edge would lift the cap, or a record of another run that wrote the version, on an edge of its own, would settle the version (on the input side, a record of another run that read it and wrote the same output would settle that output) |
| `version_unknown` | a table is in the graph without a version, so which version a run wrote or read is not known | record the version: the `originTrace_digest` facet or a dataset version facet on that output or input, and import the event again |
| `influence_missing` | under an influence trigger, no measurement the policy counts | measure the influence of the input on the output and import the report |
| `influence_close` | the measurement is below the threshold, but within the margin | measure it again with a smaller error, and import it with the same method and ref as the measurement it replaces; signed, if that one is |
| `invalid_by_name` | a record with an invalid signature names an input by name, which keeps a measurement from clearing the edge | not ranked: no import refutes it today |

For each gap, three numbers:

- **settles if confirmed**: how many findings get a certain verdict once the record is imported and says what the action asks (the run did read X, the influence is above the threshold): affected, or, under an influence trigger, cleared when the record lets a measurement below the threshold count.
- **settles either way**: the findings that depend on this gap alone. Confirmed, they are settled; and every path to them passes the gap, so a record showing the path does not go through it would leave them unreached. Not given for the influence kinds, whose measurement can be inconclusive.
- **settles if refuted**: how many findings a record showing the opposite would settle. **Today an import can only confirm**, except for influence measurements. Import adds a record next to the existing ones and never replaces one: a signed record of run R that does not list input X leaves the unsigned one that does, and the edge as it is. This holds for `version_unknown` too: an event that names another version of the table adds that version, while the run's earlier record still names the table, so what derives from it stays `needs_review`. So the number is `n/a` except for `influence_missing` and `influence_close` (a measurement below the threshold clears the edge).

What import really does sets three of the actions:

- **`by_name` takes two records.** An attestation that lists the input's digest does not change the edge from the input, a place or table: it adds the content as a version of it, and an edge from that version. Nothing records which run wrote that version, so the version is reached only through the table. The event of the run that wrote the input, imported again with the digest facet on that output, records it. Either record alone settles nothing; the action names both, and the report gives the writing run (`at.written_by`).
- **`influence_close` replaces a measurement.** A new report with another ref is added next to the old measurement, which still keeps the edge from clearing. A report with the same method and ref replaces it, so the action lists them. An unsigned report, or one with an invalid signature, does not replace a measurement with a valid signature: the action then asks for a signed report.
- **`invalid_by_name` is not ranked.** A valid record that binds the input by digest adds an edge from a new version of the input, and the record with the invalid signature stays on the edge from the input and keeps it from clearing; the two records of `by_name` do not change that.

**Gaps not ranked.** A gap whose fill no import gives today, or whose fill cannot be named, gets no numbers. The report counts these gaps under *Not ranked*, by kind and reason, and JSON lists each in `not_ranked` with the reason: `invalid_by_name`; `by_name` gaps where the input is not a place or table, has several versions in the graph, no run in the graph wrote it, by name or as a version (the source itself), runs wrote only versions of it (which version was read is then a `version_unknown` question), several runs wrote it, or the run that wrote it has no run ID; `version_unknown` gaps of a version without a digest that an attestation read, since an attestation names its inputs by digest only and it takes two records (the event that wrote the version again, with the digest facet, and the attestation again, listing that digest); gaps whose records would close a cycle; `unverified` and `not_accepted` gaps whose edges all end at a place that has no version in the graph, or several; and gaps too costly to predict exactly ([cost](#cost)), which keep their action.

Gaps are ranked by *either way*, then *if confirmed*, then *if refuted*. Gaps that settle nothing on their own are counted (`no_leverage`), not listed, unless the suggestion includes them. Then a **suggestion**: up to `-gaps-k` gaps chosen together, and how many findings filling all of them would make affected. That number is counted by `impact` on a copy of the graph with every record the chosen gaps ask for, each as its action describes, so it is what importing them all gives. Two gaps can concern the same run, such as `incomplete_run` and `version_unknown` of a run that did not complete and wrote a table without its version, or a `by_name` gap and a gap of the run that wrote the input: their records are separate imports, and what they settle together is not the sum of what each settles. While choosing, such gaps are evaluated together. It takes at most one `version_unknown` gap of a table among those that copy the same record: which version that record wrote or read has one answer, though import accepts records naming two. It is greedy and labelled so: at each step it adds the gap that settles the most further findings. It can be far from the best combination when gaps help only together, such as two runs in series, and there may be no suggestion although a combination would settle findings. Choosing the best k gaps is NP-hard. On generated pipelines with more than 3 gaps, the suggestion of 3 was the best in 91% of cases, and there is no lower bound ([measurement](rfc/0002-gap-leverage.md#greedy-measured)). With at most `-gaps-k` gaps to fill, the suggestion also compares filling all of them, without the gaps that add nothing, and takes it when it settles more. Where some gaps are alternatives, there are several ways to fill them all, one answer to each question: it compares every way, and takes the one that settles most. With more than 16 ways, or a way of more than `-gaps-k` gaps, it claims nothing and keeps greedy's choice. The report then says that the suggestion settles as much as filling every gap, and JSON has `method: "all_gaps"` instead of `"greedy"`. When import would refuse all those records together, because they close a cycle, greedy's choice stays.

**Filling more gaps can settle fewer findings.** A record of a run that did not complete keeps an edge at `needs_review` unless accepted evidence includes a run that did; declared or influence evidence does not lift that. For example, the policy accepts declared evidence, and a declared edge from a version of a table to a model makes the model `affected`. A failed run also read the table, version unknown, and wrote the model. Recording that it read that version puts the failed run on the same edge, and the model goes back to `needs_review`. This was rare: 1 of 3,878 generated graphs. The numbers of the suggestion are for its gaps filled together, and take this into account; the numbers of single gaps cannot be added up.

**Records import would refuse are never asked for.** Import writes nothing when the record of a completed run closes a cycle, for instance when a run would be recorded as writing a version of a table that its own input derives from. The action leaves such a run out. When no run is left, the gap is not ranked, with the reason "the records would close a cycle, which import refuses". Two gaps can also be fillable one at a time but not together, when two versions of one table derive from it and each could be the version the other's run read. The suggestion then takes at most one of them; both stay in the ranking, so fill one, then run the audit again.

- **Edges into a place.** An attestation names its output by digest, so no signed record ends at a place, an output without a digest; into a place, import adds only an OpenLineage event (not signed) or an influence report. So `unverified` and `not_accepted` do not count the edges of a run into a place. When the place has one version in the graph, the action names it: the attestation reaches that version, and what derives from it is counted; the place itself stays a finding, since the run's earlier record names it. When no edge of the gap can be filled, the gap is not ranked, and the reason says to record the version of the output (the `originTrace_digest` facet) so that a signed record can reach the content.

The numbers are exact, not estimates: tests compare them, on generated graphs, with the verdicts of `impact` on the graph with the records added. Other tests check the model of a fill against import itself: for each kind, they import the record the action asks for with `origin-trace import`, run `impact` again, and compare. On 1,000 generated pipelines, every one of 5,349 gaps settled what was predicted: 1,965 ranked ones and 3,384 counted as settling nothing; so did each of the 542 suggestions of more than one gap. (Up to v0.25.0 only ranked gaps were compared, and some gaps were wrong: [correction](rfc/0002-gap-leverage.md#11-implementation-notes).) The numbers predict what the next `impact` run says after the fill; that run decides.

After filling a `version_unknown` gap the table itself stays a finding: the run's earlier record still names it, so it keeps its edges, and what derives from the version now does too. That is expected, not an error. In [`examples/uri-join`](../examples/uri-join/README.md) the export run's event without a digest leaves both models `needs_review`; the report names that run and the facet to add ([audit.md](../examples/uri-join/audit.md)). Importing the event again with the facet makes both models affected.

Markdown and HTML list up to 20 gaps per policy and name the rest; JSON lists every ranked gap.

### Cost

On a graph of 100,000 nodes where every edge is a gap, ranking takes about 3 to 4 times as long as `impact`, and about 8 to 9 times under an influence trigger with no measurement; about one `impact` of that, per policy, counts the suggestion on a copy of the graph ([notes](perf/notes.md#gap-ranking-at-100k)).

Some fills cannot be counted that way: one that lowers an edge (it copies records into an edge that exists, a record of a failed run among them), or one that raises a cleared edge into an artifact the event does not reach, or into any artifact when the same fill also clears an edge (else a finding the raised edge keeps `needs_review` would count as cleared, [#140](https://github.com/Vdtry-06/origin-trace/issues/140)). Each such gap is analysed by running `impact` on a copy of the graph with its records added, five times (once for its own numbers, once more, and once per step of the suggestion), about 10 times the cost of `impact` in all. Every suggestion is also counted once more on a copy, whatever its gaps. `-gaps-exact N` analyses at most N such gaps per policy. By default N depends on the graph's size only: the largest N up to 8 with N × (artifacts + edges) at most 1,250,000, so 8 up to 156,250 artifacts and edges, 4 for a generated graph of 100,000 nodes (250,218 with its edges), 1 up to 1,250,000, and 0 above. The same graph gets the same N on any machine; the report says which N was used and whether it is the default for the graph's size or set by the flag (`exact_limit_source` in JSON: `graph_size` or `flag`). The gaps analysed are those that can settle the most, by an upper bound (the needs_review findings reachable from their edges, counted by paths), then by key. The others are listed under *Not ranked* as "too costly to predict exactly (raise -gaps-exact)", with the action that fills each (Markdown and HTML show 20; JSON lists all in `not_ranked`, and gives the limit as `exact_limit`), and are not in the suggestion. `-gaps-exact 0` analyses none. On a 4-CPU GitHub runner, with 40 such gaps, the section took 14.5 s at 100,000 nodes with the default (N=4) against 121 s without a limit, 29.9 s at 500,000 (N=1) against 883 s, and 11.3 s at 1,000,000 (N=0) against 1,685 s ([notes](perf/notes.md#gap-ranking-the-worst-case)). With N at 0 the ranking's own passes still grow with the graph, like `impact`.

## Import reports and the graph

Every report written by `import -report`, `migrate -report` or `origin-trace-keyless verify -write -report` holds the sha256 of the graph file before and after the write ([import reports](importing.md#import-reports)). The reports of every write to a graph form a chain: the first starts from no graph, each next one where the one before ended, and the last ends at the graph as it is. The audit walks that chain back from the sha256 of the graph it reads (the `graph.sha256` of the report), and forward from no graph, whatever the order the reports are given in. `imports.chain.status` is:

| Status | Meaning |
|---|---|
| `complete` | The reports lead from no graph to this one: every write to it has a report here. |
| `stale` | No report ends at this graph: it was written after the last of them, by a write without `-report` or by hand, or the reports are of another graph. |
| `broken` | Reports end at this graph but do not lead back to its start: an earlier write has no report here. |
| `unknown` | No report was given, or one holds no digest (written by a release before v0.24.0). |

A report that changed nothing (the same digest before and after) is on the chain where its state is; a failed import is when it started from a state on the chain. A report not on the chain is **stray**: it is of another graph, it was given twice, or it lies between two writes that have no report, where it cannot be placed. Stray reports are not counted (`imports.chain.stray`); when the status is `unknown` every report is counted, as before v0.24.0. `imports.chain.gaps` is 0 when the chain is complete and 1 otherwise.

The reports are not signed: a complete chain shows that the reports fit the graph, not who wrote them. The GitHub Action, with `keyless: true` and `import-report`, passes the report of its own `-write` on its copy of the graph to the audit, so the chain reaches that copy.

## Exit codes

| Code | Meaning | Report written |
|---|---|---|
| 0 | Nothing is affected or needs review, and verify (if it ran) found no discrepancy | yes |
| 1 | Error: unreadable or invalid graph or trust root, unknown event, invalid `SOURCE_DATE_EPOCH`, write failure | no |
| 2 | Usage error | no |
| 3 | Something is `affected` or `needs_review` | yes |
| 4 | Verify found a discrepancy: the graph claims more than its records support | yes |

Precedence is 2 > 1 > 4 > 3 > 0: a discrepancy outranks impact, because the impact rests on the records that verify rejected. **Coverage gaps never change the exit code**; they are information for the auditor.

## Time and reproducibility

The report's time is taken from [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) when it is set, and is the current UTC time otherwise. With the same inputs, flags and `SOURCE_DATE_EPOCH`, the report is byte-for-byte the same. CI uses this to regenerate the example reports and compare them with the committed ones. The tool version is part of the report, so a report from a release build differs from one made by a development build in that line.

## HTML

The HTML report is one self-contained file, so it can be archived, attached or printed:

- inline CSS only; **no JavaScript**, no fonts, images or other external resources;
- a `Content-Security-Policy` meta tag, `default-src 'none'; style-src 'unsafe-inline'`: if a value ever slipped through escaping, the browser would still refuse to run a script or load a resource. It does not protect a file someone has edited, since they can remove the tag; the sha256 of the inputs is what ties a report to its data;
- rendered with Go's `html/template`, which escapes every value;
- statuses are written as words, not only as colours, and a print stylesheet keeps tables and findings from breaking across pages.

## Untrusted text in reports

Artifact IDs, names, notes and paths come from imported records. Both renderers make every character visible: control characters become escapes such as `\n`, `\t` or `\x07`; invisible formatting characters that can reorder or hide text (bidi controls such as U+202E, zero-width characters) become `\u{…}`; a backslash is doubled so the escapes cannot be forged. Markdown also escapes `|`, backticks, emphasis, link and heading characters, and turns `<`, `>` and `&` into entities, so an ID cannot break a table row or inject markup. JSON carries the values unchanged.

## JSON

The JSON report starts with `schema: "origin-trace/audit-report/v1"`, described by [`docs/schemas/audit-report-v1.json`](schemas/audit-report-v1.json) (since v0.21.0), and keeps `version: "origin-trace/audit-report/v0"`, the name its layout had before, unchanged in every report. A release may add fields under the same schema name; a change that is not compatible gets a new name. Its other top-level fields are `tool_version`, `generated_at`, `graph` and `trust` (`path`, `sha256`), `settings`, `event`, `summary`, `notes`, `policies` (each with its findings and their paths and evidence, and `gaps` when it has `needs_review` findings: `findings_needs_review`; `ranked`, each gap with `gap` (its kind), `at` (run, step, input, edge, artifact, version, as they apply), `action`, `settles_if_confirmed`, `settles_either_way` and `settles_if_refuted` (`null` where not given), `findings` and `findings_if_refuted` (at most 20 each); `no_leverage`; `suggestion` (`k`, `gaps` as indices into `ranked`, `settles`, `method`: `"greedy"` or `"all_gaps"`) when there is one; `limits`), `coverage` (`on_paths` and the full `graph` coverage report), `verify` (absent when verify did not run) and `limitations`. Statuses are written as names (`affected`, `needs_review`, `cleared`).
