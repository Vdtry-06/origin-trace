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
