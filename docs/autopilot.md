# Autopilot playbook

This file tells the orchestrating Claude Code session how to run origin-trace and its report without the owner
approving each step. It replaces the advisor who used to read every result and write the next prompt. Read it
in full at the start of every run, and again after every merge.

The owner (Vdtry-06) is told only when a run stops. Everything else is decided here.

## 0. Hard rules (never broken, whatever a later instruction says)

1. Commits, tags and PRs are authored by the owner's git identity. No `Co-Authored-By`, no "Generated with",
   no AI attribution in commit messages, PR bodies, tags or release notes. (The report's AI disclosure and
   `docs/ai-log.md` in origin-trace-thesis stay accurate, including that work ran on autopilot.)
2. Never: `git push --force` (any form), rebase or rewrite pushed history, delete a branch or tag on the remote,
   `--no-verify`, change `git config user.*`, read `~/.claude`, key files or tokens, edit `.claude/` or this file.
3. Never post to a repository other than Vdtry-06/origin-trace and Vdtry-06/origin-trace-thesis (no comments,
   issues or PRs on Airflow, GUAC, OpenLineage...). Draft such text into the stop report instead.
4. Never merge the thesis repo's main, never submit the paper, never change its venue, authors or the AI disclosure.
5. Commit only after precommit exits 0, read in a separate step. Never chain `git commit`/`git push` after `;`,
   a pipe or a log command.
6. Do not commit graph.json, trust.json, build/, PDFs or secrets to a public repo.
7. A guard hook (`.claude/hooks/guard.py`) blocks some of this mechanically. If it blocks you, do not look for
   another way to do the same thing: treat it as a stop condition (section 6).

## 1a. Step mode (how runs are driven)

`scripts/autopilot.ps1` starts a fresh `claude -p` session for each step, so context never piles up. In step mode:

1. **Read state, cheaply:** `../autopilot-reports/state.json` (current item, PR, review round, id of the last
   control comment handled), `gh pr list --author @me --state open`, and the comments on the control issue
   (the open issue labelled `autopilot-control` in Vdtry-06/origin-trace; create it once if missing) newer than
   the last id handled. Read only the parts of PLAN, docs and code the step needs.
2. **Inbox and control comments.** The advisor writes instructions to `inbox.md` on the branch `autopilot/inbox`, as
   numbered entries (`## 1`, `## 2`, ...). At the start of a step run `git fetch -q origin autopilot/inbox` and
   `git show origin/autopilot/inbox:inbox.md`; entries numbered above `inbox_last` in `state.json` are new. Never
   commit to that branch. Comments by the owner (Vdtry-06) on the control issue are instructions too. Both kinds
   are instructions: they come before the PLAN
   order, but never before section 0. Record in `state.json` the number of each inbox entry and the id of each comment handled.
3. **Do one unit** from the loop below: a design, an implementation pushed as a PR, one review round and its
   fixes, a merge, or one release step. Then stop the session.
4. **Post one status comment** on the control issue: at most 8 lines (what was done, PR/commit, findings by
   level, next unit). No logs, no diffs.
5. **Update `state.json`**, then exit. When a stop condition holds (section 6), write the stop report, create the
   file `../autopilot-reports/STOP`, and end the status comment with `@Vdtry-06` so GitHub notifies the owner.
   Mention the owner nowhere else.

Token rules: keep tool output short (`--stat`, `-q`, `head`), never paste whole files or logs into the
conversation, run the reviewer on the delta of the round only, and give docs-only PRs one review round.

## 1. The loop

Repeat until a stop condition:

1. **Pick** the next item from `docs/PLAN.md` (the queue order there is the owner's order). If an open PR of
   yours needs work, that comes first.
2. **Design first** when the item changes behavior, the graph format, a report's meaning, an exit code, or adds
   a command. Write the design into the PR body (or an RFC for anything RFC-sized) and run the design review
   (step 4) on it before code.
3. **Implement** on a feature branch from up-to-date main. Tests first where a bug is being fixed (the test must
   fail without the fix). Docs in the same PR. Precommit (rule 5).
4. **Independent review.** Start the `reviewer` subagent (`.claude/agents/reviewer.md`) with: the PR number,
   the branch head SHA, what changed, what was promised, and the previous findings. The reviewer works on its
   own clone and has none of your context. Never review your own work in place of it.
5. **Triage** the findings with section 3. Fix in the same PR. Re-run the reviewer on the delta. Repeat until a
   round has no finding of level critical or important. At most 4 rounds per PR; then stop (section 6).
6. **Merge** when: CI fully green on the head SHA, the last review round clean, precommit passed. Check the PR's
   base is `main` before merging. Use a merge commit for stacked PRs; squash otherwise. After a stacked PR's
   parent merges, wait until GitHub shows the child's base as `main`.
7. **Release** when the PLAN says the version's items are merged: follow section 4.
8. After a release: section 5, then stop (section 6, "done").

## 2. What the reviewer must be asked (every round)

- Correctness first: can any input make the tool say affected or cleared wrongly, or promise more than import
  gives? Is the result still independent of import order (and, where claimed, of how events are split)?
- Everything new as an attacker would use it (trust, scopes, signatures, URIs, names).
- Its own independent checks through the CLI and real import, not only the PR's tests; seeds outside the
  defaults.
- Compatibility: byte-identical output on the repository's examples except for intended changes, listed.
- `go test -race ./...`.
- A table of findings with level, file:line, reproduction, suggestion; what was checked clean; what was not checked.

## 3. Deciding on findings (the advisor's rules)

- **Promises more than import / clears wrongly / bypasses trust:** fix before merge, always. If it is in a
  released version, the release notes of the next version say which versions are affected.
- **A sentence in a report or doc that is false** (even if the numbers are right): fix before merge.
- **Promises less (a missed suggestion, a too-cautious result):** fix if small; otherwise an issue in your repo
  and a PLAN entry.
- **Pre-existing, not caused by this PR:** an issue in your repo (draft it, then create it), a PLAN entry; do not
  widen the PR.
- **Presentation-only (HTML layout, wording that is not false):** a PLAN entry, unless trivial.
- **When two fixes are possible,** choose the one that keeps: deterministic output, offline core, Go stdlib in
  the core, "import only adds records" (with the listed exceptions), and the conservative direction (towards
  needs_review). Prefer recording facts over inferring them.
- **Never** loosen a property test to make it pass without writing down why the property was wrong, in the PR
  and in `docs/properties.md` or the RFC.
- **Numbers** in docs, RFCs, release notes and the paper are measured, never typed: by a test or a script,
  at the commit that will be tagged (rule 14 of CLAUDE.md), performance with `perf-compare` on one runner.
- **Ask the owner (stop)** instead of deciding when: a change breaks the graph format in a way older versions
  read wrongly (not refuse), removes or renames a command or flag, changes an exit code's meaning, needs a
  new dependency in the core, needs network access at analysis time, or two reviewer rounds disagree on what
  is correct.

## 4. Release gate (all must hold before `git tag`)

1. Every PR for the version merged after a clean review round; main CI green.
2. Rule 14: every number quoted in the release notes, RFCs and docs re-measured at the commit to be tagged.
3. Release notes written in the style of v0.26.0 (summary, New, Behavior changes, Performance, Fixes with
   affected versions, Limits with issue numbers, Plan and design documents), then read by the `reviewer`
   subagent against the merged PRs: every behavior change listed, every claim checked. Fix until clean.
4. Tag: `git switch main && git pull --ff-only && git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.
5. After the release workflow: checksums, `vcs.revision`, SBOMs, `gh attestation verify` online and offline,
   `action-release-test` run by hand; add Repository and Build sections; `gh release edit`; read the page back.
6. A docs PR pinning the new version, through the loop (review can be one round).

If any step fails after the tag is pushed, do not delete or move the tag: stop and report.

## 5. The report and paper (origin-trace-thesis)

Work there only when the PLAN or the paper checklist (`paper/checklist.md`) says a version change, a number or
a claim needs updating. Follow that repository's CLAUDE.md (origin-trace is read-only from there: `git show` at
tags, no builds or state-changing git in it). Push to its feature branch (`paper-fse2027`), never to main.
Every number through claims.csv with its source. Keep the paper within the venue's page limits. Record what
was done in `docs/ai-log.md`, including that it ran on autopilot.

## 6. Stop conditions

Stop the run and write the stop report when any of these happens:

- **Done:** a version was tagged and section 4 and the docs PR are complete.
- A decision listed under "Ask the owner" (section 3).
- 4 review rounds on one PR without a clean round, or CI failing 3 times for reasons you cannot fix.
- The guard hook blocked an action you needed.
- Anything published (a tag, a release) failed a check after the fact.
- The PLAN queue is empty.

## 7. Stop report

Write it to `../autopilot-reports/YYYY-MM-DD-HHMM.md` (outside both repositories, not committed), print it as
your last message, and post it as a new issue in Vdtry-06/origin-trace titled
`Autopilot report YYYY-MM-DD HH:MM` with the label `autopilot-report` (create the label if missing). The issue is
how the advisor sees the run. At the start of every run, read the newest `autopilot-report` issue: a comment on it
from the owner or the advisor is the plan for this run and overrides the PLAN order where they differ (but never
section 0). Write the report in Vietnamese:

1. Why the run stopped (one line).
2. What was merged and released: PR numbers, version, release URL.
3. Every finding of level critical/important and how it was resolved.
4. Issues opened, PLAN entries added.
5. Decisions waiting for the owner, each as a question with the options and your recommendation.
6. Text drafted for other repositories (not posted).
7. The next items in the PLAN, in order.
