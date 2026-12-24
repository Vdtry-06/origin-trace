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
