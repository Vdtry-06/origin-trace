# Autopilot inbox

Advisor instructions, newest last. The autopilot reads entries numbered above `inbox_last` in state.json and never commits here (docs/autopilot.md, 1a).

## 1

The advisor now writes instructions here instead of comments on #144. Instructions already posted as comments on #144 (8032484111, 8032578321, 8032781946) stay valid.

## 2

Answer to report #159: a smaller scope for v0.27.1, then code.
- v0.27.1 fixes only what makes the graph or a verdict depend on import order (the security issue), with the conditions in docs/importing.md and docs/properties.md section 3. A security patch stays minimal.
- Gap ranking: where the new rule changes what a fill would do and the model cannot predict it exactly yet, list those gaps under Not ranked with a reason, so the report never promises more than import gives. Exact modelling goes to v0.28.0 together with #156, #157 and #158.
- Start the code now, tests first, with the PR's own review rounds (at most 4, as the playbook says). No further design-only round.
- Keep the reproduction private until the advisory is published after v0.27.1.

## 3

Before the v0.27.1 release gate, look at the open Dependabot PRs. #107 (sigstore-go 1.4.1 to 1.4.2 in cmd/origin-trace-keyless) changes a shipped binary: read its release notes; if it fixes a security issue or a verification bug, take it into v0.27.1 (its own PR, full checks) and list it under Fixes; otherwise v0.28.0. #63, #64 and #106 (GitHub Actions) go to v0.28.0 after checking the release workflow still passes. Close report #159, it is answered.

## 4

Answer to report #163, approved by the owner.
1. Option (a): fix the 3 critical and 2 important findings of round 4 in #160, tests first (one failing test per finding, from the private reproductions), and allow up to 2 more review rounds on the delta (rounds 5 and 6). If round 6 is still not clean: revert only the round 3 change that caused the new critical, run one review round on that, release v0.27.1 with the two pre-existing criticals left for v0.27.2, and say so in the advisories, not in public notes. Minor findings and the nit: fix if small, otherwise open issues for v0.28.0.
2. Yes, create a third draft security advisory, private, for the two pre-existing criticals (affected v0.19.1 to v0.27.0). Publish all three advisories together after the release that fixes them. Keep reproductions private until then.
Then continue with report #163 section 7, items 2 to 5. Close #163.

## 5

Answer to report #164, decided for the owner: option (a).
1. Take every influence change out of #160, so that the code is exactly that of 2e5874a. Fix only the docs that are wrong (the important and minor findings of round 7 are wording). The review round on this must check, with `git diff 2e5874a -- ':!docs' ':!README.md'` (or the equivalent), that no file outside the docs differs; if the round is clean, merge #160.
2. v0.27.1 holds `left_out_edges` and the import order fix only. Publish the advisory on import order with v0.27.1. The two advisories on influence wait for v0.27.2; their drafts say which release fixes them.
3. v0.27.2: one design for influence and `verify` together, before any code. It must block every private reproduction of rounds 4 to 7, each as a test written first. At most 2 review rounds on the design; if the second is not clean, stop and report.
Then continue with report #164 section 7, items 2 onward (#107 before the v0.27.1 release gate). Close #164.

## 6

Performance work, after v0.27.1 is out (do not mix it into #160). Planned for v0.28.0, before RFC 0008.

1. **Branch `perf/impact-json` (3193967), written by the advisor, unsigned.** It makes `impact -format json` encode each hop once (paths share their prefixes) and sorts findings without `sort.SliceStable`. Output is byte for byte the same; on 1M nodes it went from about 45 s to 26-29 s on a 2-CPU machine, peak memory unchanged. Take it as is: a new branch `perf/impact-output` from main, `git cherry-pick -S 3193967`, open a PR, the usual review rounds (at most 4), then `perf-compare` against main at 1M and 100K for impact and audit. Update `docs/performance.md` only through `origin-perf` at the release commit (rule 14).
2. **Then a design (at most one page, one review round before code) for memory and the remaining time.** Measured on that machine at 1M nodes: live heap 0.66 GiB after load and 1.32 GiB after the index, but 1.9 GiB taken during load: the file, the decoder's copy of it and the decoded graph at once. Candidates, each with a test that the output does not change:
   - load: decode the bytes without the decoder's copy (encoding/json/v2 `Unmarshal` with the v1 options and `RejectUnknownMembers`), the same errors and the same graph;
   - index: artifacts and adjacency by number (slices, CSR) in place of maps keyed by ID, `topo` without the `indeg` map;
   - `verify` at 1M (14.5 GB allocated per op in notes.md) and the gap ranking (15-35 s);
   - optional, a separate decision for the owner: an opt-in impact JSON layout that writes each hop once (a new schema name), so the output is linear in the number of artifacts instead of artifacts times path length (2.52 GB at 1M today).
   Measure each with `perf-compare`; keep a change only if it is faster or smaller in every round and the outputs are identical.
3. After the release with these changes, say in the status comment which figures of the new performance.md replace the ones the website quotes (41.55 s and 2.53 GiB for impact at 1M, from v0.27.0). Do not change the website repository: the advisor updates it.

## 7

Update to entry 6, item 1: branch `perf/impact-json` now has two commits, 3193967 and adfdfac (the index maps sized up front, `topo` by position). Cherry-pick both with `-S`, in that order. Together, on the same 2-CPU machine, alternating: `impact -format json` at 1M from 48.4-49.7 s to 24.1-25.9 s, peak RSS from 3.48 to 3.03 GiB; outputs unchanged on 407 commands over the example and testdata graphs and on the 100K graph (`docs/perf/notes.md`). The review must also check `topo`'s order on graphs with cycles and with duplicate edges.

## 8

Answer to report #165, decided for the owner.
1. The guard was right to match and wrong in what it meant: its force-push pattern reads to the end of the line, so `-f2` of a `cut` later in the same command matched `-f`. Do not change the guard. From now on run every `git push` as a command of its own, in its own tool call, with nothing before or after it (no `;`, `&&`, `|`). The owner pushes 125433b this time.
2. Option (a): one more review round, only `eafcc7b..125433b` (the three doc files). If it has no critical or important finding and CI is green, merge #160. If it has one, fix it and merge only after the round on that fix is clean; that is the last round for #160.
Then go on with report #165 section 7, item 1 (the PR body) onward. Close #165.

## 9

Answer to report #166, decided for the owner: option (a), and this ends the review of #160.
1. One round, only `1a837d1..f209872`. Merge #160 when CI is green and the round finds no critical and nothing wrong in the code of #160.
2. A finding about the docs of behavior that v0.27.0 already had is not a reason to hold #160. Fix it in the same PR without another round, and fix it by claiming less, never by adding more detail: drop the sentence, or replace it by the condition alone and a link to the v0.27.2 item in the PLAN. Then merge.
3. Write in the v0.27.2 design that the full description of attestation `ref` and merged edges is written there, together with the code, and tested by a property test, not by prose review.
Then report #166 section 7, item 2 onward. Close #166.

## 10

After report #171. The order of section 7 stands. One change to item 2: the paper names v0.27.1 as the artifact (it fixes GHSA-cmwf-vq8p-h8xh, and a reviewer who installs v0.27.0 gets a release with a published advisory). Keep the 1M-node figures measured at v0.27.0 only if the paper says which release they are from; perf-compare at fa29e21 found impact 3.5% slower and verify unchanged, so say so in one clause or re-measure at v0.27.1. Fix #170 in the next PR that touches the docs.

## 11

Answer to report #172, decided for the owner.
1. Order: first the paper (report #172 section 7, item 2: v0.27.1 as the artifact, the Acknowledgments, then C04-094), because its deadline is fixed. Then v0.27.2. Then the performance PR (entries 6 and 7). Then RFC 0008.
2. v0.27.2: option (a). Revision 3 takes the simplest rule that cannot depend on order: no influence record ever replaces another; every record is kept; when the records on one edge do not all agree, or any of them is unconfirmed, merged or ambiguous, the edge is never cleared by influence (at most needs_review). Prefer losing clearances to adding rules. Check it with the exhaustive model before the round, then one review round. If that round still has a critical, stop and report; an important that is only about losing clearances is accepted and written as a limit.
3. The two influence advisories stay drafts until v0.27.2 ships. Influence clearing is opt-in, so add one sentence to each draft on how to avoid the issue until then: do not pass `-policy` with influence thresholds, or treat `cleared` that rests on influence as `needs_review`.
Close #171 and #172.

## 12

Answer to report #173, decided for the owner.
1. v0.27.2: option (a). Fix the design text for every finding, make the model check each rule as the corrected text states it (one sentence of the design, one rule of the model), and go to tests and code; review moves to the PR (at most 3 rounds). If the model finds a violation, stop before code. An important finding that only makes results more cautious is accepted and written as a limit.
2. Drop the "ambiguous" rule of entry 11: "every measurement on the edge must agree" is enough, and the model found no violation without it. Agreement is on the values that decide clearing (score, threshold side, verification), not on `measured_at`.
3. Acknowledgments: done by the advisor on `paper-fse2027` (308fd4c), with the approved text. Do not change that paragraph. It is about 18 words longer: build the PDF and cut elsewhere so the paper stays at 4 pages, without dropping a limit or a number, then one review round on the cut.
4. Technical report: keep it at v0.24.0/v0.25.0 until v0.27.2 is out, then move it once.
Close #173.

## 13

Answer to report #180, decided for the owner: option (a), one round over the limit.
1. The release notes and advisories give no workaround steps. They say: who is affected, which releases, that the fix is v0.27.2, that after upgrading the graph must be built again by importing the records again (with `-trust` where the import used it), and that an exit code 0 or a `cleared` from an earlier release is not evidence that nothing is affected. Then a link to the docs that describe the behavior. Advice that needs conditions belongs in the docs, which are tested, not in the notes.
2. One review round on that text. A finding that asks for more advice is not a reason to add it; drop the sentence it is about instead. If the round has a critical about what is claimed (versions, the fix, who is affected), stop and report. Otherwise fix what it finds by removing words, and tag v0.27.2 at a675af6.
3. Keep `perf/exact-bench-on-v0.27.1`; only the owner deletes branches.
Then report #180 section 7, item 1 onward. Close #180.

## 14

Answer to report #181, decided for the owner: option (a), and do not ship the same sentence in the docs.
1. Remove the "build the graph again" sentence from the release notes and advisories, as in your draft. No further review of those texts.
2. Before tagging, a small docs PR that only removes the matching advice from `docs/limits.md` (and any other doc that gives it), replacing it at most with "upgrade to v0.27.2; an exit code 0 from an earlier release is not evidence". CI green, then merge without a review round: it only removes words.
3. Tag v0.27.2 at that merge commit, after checking that `git diff a675af6 <commit> -- . ':!docs' ':!README.md'` is empty, so the numbers measured at a675af6 hold (rule 14). Say so in the release notes' footnote on measurements.
4. Then publish the two influence advisories with the release, and go on with report #181 section 7.
Close #181.

## 15

Answer to report #184, decided for the owner: option (a).
1. In the v0.27.1 release notes and in GHSA-cmwf-vq8p-h8xh, add the condition to the re-import sentence: import from the original records, unchanged, into a new graph, and keep the old graph. Add one line at the top of the v0.27.1 notes: "v0.27.2 fixes GHSA-9f5p-vqh3-pf2m and GHSA-mxjj-f28x-qf6m; use v0.27.2." Change nothing else in published texts. Read both back after the edit.
2. Then the paper first: it must name v0.27.2 as the artifact, since v0.27.1 now has published advisories. Check the page count. Then the technical report to v0.27.2 (moved once, as decided in entry 12).
3. Then the performance PR (entries 6 and 7, #175, #177), then RFC 0008 before 2027-01-10.
Close #184.

## 16

Answer to report #185, decided for the owner: option (a), v0.27.3 now.
1. Create the private draft advisory first, as SECURITY.md says. Then a private design (one page, one review round), tests first, the PR (at most 3 review rounds). Fix it by being more cautious where that is enough: a result that becomes needs_review instead of cleared or affected is acceptable.
2. Release notes and the advisory follow entries 13 and 14: who is affected, which releases, the fix, that results from earlier releases are not evidence, and a link to the docs. No workaround steps.
3. Then the paper and the technical report move once, to v0.27.3. Then the performance PR. RFC 0008 may slip past 2027-01-10: if it is not ready by 2027-01-17, the paper keeps its current content (gate 5 of the research item) and RFC 0008 waits until after the submission.
Close #185.

## 17

Two things found by the advisor on 2026-12-31, approved by the owner.
1. PR #186: CI fails in the three `test` jobs, step "example uri-join": `examples/uri-join/audit.md` differs from what the new code writes (the "How to read these numbers" bullets). Regenerate the example outputs as the CI step does, check the diff is only the intended wording, and push. This does not count as a review round.
2. PR #187 is from an outside contributor (BrandonDucar), for #177. It does not work as written: `shell: bash` is indented under `- name:` as a continuation of the plain scalar, so YAML reads it as part of the step's name (`go test -bench shell: bash`), and no shell is set. Do not approve its workflow runs yet. Leave one review on #187 (request changes): thank them, explain the indentation (`shell:` at the same level as `name:` and `run:`), and say that CI will run once it is fixed. Do not fix #177 yourself while #187 is open. When it is fixed, review it like any PR (workflow files from a fork: check that nothing else changes), then approve the runs and merge if green.

## 18

Answer to report #188, decided for the owner: option (a). Keep the guard as it is.
1. Run review round 3 of #186, the last one. Never write the name of that directory in a command, a comment or a file. Tell the reviewer subagent to write long output to files in its own working clone and read them only there.
2. If round 3 finds a critical, or anything that makes a result less cautious than v0.27.2, stop and report. An important or minor that only costs clearances or wording: fix it, with a test where it is code, and go to the release gate without another round.
3. Measure the affected versions again for the draft advisory before the release, as report #188 says.
Close #188.

## 19

Answer to report #189, decided for the owner: option (a), round 4, and no further stop on #186.
1. First add the missing check: a differential test that runs the v0.27.2 code and the PR code on the same random record sets and fails when the PR is less cautious (a lower exit code, or affected/needs_review becoming cleared or unreached), except for the intended changes listed in the PR body, each named by its own test. Keep it in the repository after the release.
2. Then fix the five important findings, tests first, and run round 4.
3. After round 4: whatever still makes a result less cautious than v0.27.2, put that part back to v0.27.2 behavior, write it as a limit (in the docs and, in general words, in the advisory), and go to the release gate. Other findings: fix if small, otherwise an issue for v0.27.4. Do not stop for #186 again unless the differential test fails on the final commit.
3. The release notes name the intended exit 3 to 0 change (a policy found through another name of the same artifact).
Close #189.

## 20

PR #187 (outside contributor BrandonDucar, for #177) is fixed (`0051ea0`), approved by the owner, and all 18 checks are green, but merging is blocked: `0051ea0` is not signed. Do this first, before the v0.27.3 release gate:
1. In a separate worktree (not the main working tree), branch `fix/177-tee-pipefail` from `origin/main`; `git merge --squash` the PR head (`git fetch origin pull/187/head:pr187`). Check `git diff --cached --stat` is exactly two files, one line added in each (`shell: bash`, at the level of `name:`), and nothing else.
2. Commit signed, with the contributor as author: `git commit -S --author="Brandon Ducar <220308276+BrandonDucar@users.noreply.github.com>"`, subject `ci: set shell: bash on the two steps that pipe into tee`, body `Fixes #177. From #187 by @BrandonDucar, committed again with a signature because main requires signed commits.` Push (a command of its own), open a PR with that body, merge (squash) when CI is green. No review round: it is the reviewed change of #187.
3. Close #187 with: "Thanks @BrandonDucar! Merged in #<new PR> as one signed commit, with you as the author, because main requires signed commits." Remove the worktree and the local `pr187` branch.
Note for the docs (next docs PR): the `keyless` job in ci.yml already has `defaults: run: shell: bash`, so only the `bench.yml` change alters behavior; #177 described the ci.yml step wrongly. Do not say this on #187.

## 21

Answer to reports #193 and #197, decided for the owner.
1. #193 is answered by what was done after it (#192 merged, the guard kept): close it.
2. #197: option (c), then one round. Four rounds found wrong sentences in the same place: the per-case "affected from release X" lines. Replace them all by one range, "v0.4.0 to v0.27.2" (or the widest range the measurements support), plus one sentence: "Which of the cases applies depends on the records; upgrade whatever your case." Keep the list of intended exit 3 to 0 changes. Do the same in the draft advisory.
3. One review round on the notes and the advisory as changed. Stop only on a critical about the range, the fix or the claim that v0.27.3 is at least as cautious as v0.27.2. Anything else: fix it by removing words, with no further round, and tag v0.27.3 at `9d57cc9`.
4. The autopilot does not decide by itself to skip a review round, as the withdrawn comment did. That part of #197 was handled correctly.

## 22

Answer to report #198, decided for the owner: option (a).
1. Delete the three sentences that say more was fixed than the code fixes. Add nothing in their place: a sentence on the remaining form would disclose an unfixed issue. Then tag v0.27.3 at `9d57cc9`, with no further review round, and publish the advisory as prepared (also with those sentences deleted).
2. The remaining form: a new private draft advisory, and v0.27.4 as its own item (design, tests first, PR). It stays private until v0.27.4 ships.
3. The minor finding (`impact -policy`: a case that exited 1 now runs) goes into the docs PR after the release, not into the notes.
Close #197 and #198.

## 23

Answer to report #201, decided for the owner.
1. Option (a): add "on a graph built by import" to the "three intended cases" sentence of the v0.27.3 notes. Change nothing else; read it back.
2. The private question of the 15:10 report waits for the owner, who reads the private file. Do not act on it until there is an inbox entry about it.
3. Order from here: the paper and the technical report move once to v0.27.3 (check the page count), then v0.27.4 (entry 22, point 2, private), then the performance PR (entries 6 and 7, #175), then RFC 0008 with the 2027-01-17 cut-off of entry 16. #199 goes with v0.28.0 as planned.
Close #201.

## 24

Answer to report #202, decided for the owner: option (a). Keep the guard as it is.
1. Do not read git config in any form; check author and signature on the commit after it is made
   (`git log -1 --format='%an %ae %G?'`). Finish chapter 01 (the overflowing `verdict` formula on page 13,
   the `docs/ai-log.md` entry, one full read-through), commit and push it on `paper-fse2027`, then chapters
   03, 04 and 12, one per step, then one review round over the four. Close #202.
2. Order from here: report chapters (point 1), then v0.27.4 (entry 22, point 2, private), then the two docs
   items of point 3, then the performance PR (entries 6 and 7, #175, #190), then RFC 0008 with the
   2027-01-17 cut-off of entry 16.
3. Docs, one PR, one review round (docs only):
   a. README: a short "Quality" section with the statement coverage measured by `go test -cover ./...` at the
      commit that PR is based on (say which commit and that it is statement coverage, per package range or
      total, no rounding up), the property and exhaustive tests, the differential test against the released
      v0.27.2 binary, the advisories handled under SECURITY.md (link the published GHSA pages), and #194 as the
      first outside contribution (credit @BrandonDucar). One honest sentence: the project is maintained by one
      person working with AI tools, and the process is public (docs/autopilot.md, the review reports).
   b. `docs/stability.md`, "Stability and the road to 1.0": what is committed now (graph.json format and its
      version rule, exit code meanings, JSON schema names under docs/schemas), what may still change (flags,
      report wording, text output), how a break is handled (version bump, migration, release notes), and the
      conditions for 1.0: at least one real pilot, no format change across three releases, getting-started
      done by someone outside the project. Link it from the README. Claim nothing that is not true today.
4. Add to PLAN "v0.29 (after the FSE submission, 2027-01-24)": OpenLineage naming-spec normalizers for more
   stores (MySQL once apache/airflow#78991 lands, then BigQuery and Snowflake; one normalizer plus tests
   each, from the naming spec read verbatim); `origin-trace-record` in Go (RFC 0007). Note that a pilot is
   the owner's task, not the autopilot's.
5. #195 goes with v0.28.0 unless the v0.27.4 design shows it is the same issue; decide that privately.
   Dependabot #63 and #64: after the performance PR, one PR each, check the action's release notes for
   breaking changes and that every `uses:` stays pinned by SHA; CI green, then merge.
6. This entry was committed by the advisor without the owner's signature (the owner asked the advisor to
   write it directly). Treat it like every other entry.

## 25

Answers to report #205, decided for the owner.
1. Paper version: option (a). Move the paper and the report to the latest release once, right before the
   submission (after the performance PR and RFC 0008, before 2027-01-24), with the page count checked. Until
   then keep v0.27.3. The video link and the GUAC issue link are the owner's; leave the `\todo`s in place.
2. The two private questions stay with the owner. Do not act on them until they are answered; work that does
   not depend on them goes ahead.
3. PLAN v0.29: drop the tie between the MySQL normalizer and apache/airflow#78991. A normalizer follows the
   OpenLineage naming spec, which already defines MySQL names, so it waits on nothing in Airflow. Read the
   naming spec verbatim when v0.29 starts. Fix this line in the PLAN inside the performance PR or a one-line
   docs PR, whichever comes first; no review round needed for that line alone.
4. Then continue with point 7 of #205 in its order: the performance PR (#175, #190), Dependabot #63 and #64,
   RFC 0008 by 2027-01-17. Close #205.

## 26

1. Rule 2 slip, third time (2027-01-01 twice, 2027-01-02 once): long outputs get saved under `~/.claude`.
   From now on every command that prints state, logs or JSON caps its own output (for example
   `| Select-Object -First 60`, `head -n 60`, or `jq` with a filter) so the harness never saves a copy. If a
   result is still saved there, do not open it; run the command again with a tighter cap. Add this line to
   `state.json` notes so later steps see it.
2. Step 8 of the run on 2027-01-02 (13:58) exited with 1 and posted no status. Before anything else, check
   what that step left: open PRs, branches pushed since `630d21b`, the state of #209. Finish or redo only what
   is incomplete; do not repeat a push or a review round that already finished.

## 27

Case study 2, decided for the owner. Queue it after #209 and Dependabot #63/#64, before RFC 0008 only if the
design is reviewed by 2027-01-08; otherwise after RFC 0008.
1. Why: case study 1 (Fashion-MNIST) is still re-checked by CI on every commit, but it tests influence, not the
   parts added since: place/version identity, `needs_review` on an unknown version, gap ranking, verify.
   Nothing yet shows those on a pipeline built by real tools with an independent ground truth.
2. Question: on a small pipeline run by real tools, does origin-trace mark every truly affected artifact as
   `affected` or `needs_review` (never `cleared`, never missing), and when the record a gap names is added,
   does the next run settle exactly what the gap predicted?
3. Pipeline: reuse the e2e stack (Airflow + dbt on DuckDB, OpenLineage events from the real integrations) plus
   one training step and signed in-toto/SLSA attestations, on a public dataset with a published checksum. Some
   exports emit a digest facet and some do not, on purpose, so gaps exist.
4. Ground truth, independent of the tool: content-level manifests written by the pipeline itself (which input
   files and rows each output was built from, by hash), and for each withdrawn source a re-run without it to
   see which outputs change. The ground truth must not use impact, max-min or gap code.
5. Pre-registration: design page and `PREDICTIONS.md` committed and reviewed (one round) before any
   measurement, like case study 1. Fixed in advance: sources to withdraw, metrics (missed affected, wrong
   cleared, needs_review count, gap prediction hits), and what counts as failure.
6. Report: `docs/case-study-2.md`, generated, with a `--check` mode added to CI like case study 1. State the
   limits plainly: one small pipeline, example-scale data, not a pilot with real users.
7. Paper: include it only if its results are merged by 2027-01-20, in one paragraph, with the limits; otherwise
   the paper keeps case study 1 and names case study 2 as future work. No dependency is added to the Go module;
   Python or Docker tools stay under `case-study-2/` or `e2e/` with pinned versions.

## 28

Answers to report #212, decided for the owner.
1. Continue (a): the owner removes `STOP`; go on from the review round of #211, merge it, close #64.
2. Guard hook (b): the advisor wrote the fix on branch `advisor/guard-home-claude` (`0250044`): the home
   `.claude` folder is blocked in any spelling and case (`~`, `$HOME`, `$env:USERPROFILE`, `%USERPROFILE%`,
   `C:\Users\<name>`, `/c/Users/<name>`), Read, Grep and Glob are all checked, and a gh command passes when it
   only names the folder in a comment body (blocked only when told to send a file from it). Test:
   `python .claude/hooks/test_guard.py`. The owner lands it as a signed commit; the autopilot does not touch
   that branch or `.claude/`. Until it is on `main`, keep the folder's name out of commands, as before.
3. Dependabot #106 (`github/codeql-action` upload-sarif): after #211, the same way as #210 and #211 (one PR,
   pin by SHA, one review round, then merge).
4. Then case study 2 (entry 27) or RFC 0008, by the 2027-01-08 rule of entry 27. Close #212.

## 29

1. The owner asked the advisor to merge. #213 (guard hook fix, signed by the owner, 21 checks green) is merged
   as `1cea567`: from now on the guard checks Read, Grep and Glob, and a gh comment may name the folder.
2. #211 (`actions/setup-go` v7.1.0) is also merged, without an autopilot review round, on the owner's request:
   29 checks green, the pin `d8cbb80` is the upstream tag `v7.1.0` (checked with `git ls-remote`), the diff is
   the pin plus `cache: false`. First step of the next run: check CI on `main`, close #64 with a pointer to
   #211, and do one review round on the merged diff of #211 (`git show` of its squash commit); open a fix PR
   only if it finds something. Then continue with entry 28 point 3.
