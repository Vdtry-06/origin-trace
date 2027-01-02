# GitHub Action

The action downloads origin-trace, checks that the binary is the one the release workflow built, and runs `audit` on a graph in your repository. The report goes to the job summary and, as an artifact, in Markdown, HTML and JSON. The step fails or passes according to `fail-on`.

```yaml
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: Vdtry-06/origin-trace@1282ca69f625b8acd301be19c23d5f4827cc2d95 # v0.27.4
        with:
          version: v0.27.4
          graph: lineage/graph.json
          event: dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads
          trust: lineage/trust.json
          reverify: true
          fail-on: discrepancy
```

**Pin the action to a commit SHA, with the tag as a comment, and always set `version`.** A tag can be moved; a commit SHA cannot. The commit of a release tag is the `^{}` line of the following, or its only line when the tag has no annotation:

```sh
git ls-remote https://github.com/Vdtry-06/origin-trace 'refs/tags/v0.27.4*'
```

`version` picks the binaries; set it to the same release as the action. It is required unless `binary-path` is set, and must be v0.18.0 or later.

## What the action checks

For each binary it downloads (`origin-trace`, and `origin-trace-keyless` with `keyless: true`):

1. the file's line in the release's `checksums.txt` must exist once and match;
2. `gh attestation verify` must accept its provenance, from the bundle attached to the release, as built by `.github/workflows/release.yml` of `Vdtry-06/origin-trace`, at `refs/tags/<version>`, on a GitHub-hosted runner.

If either check fails, the step fails and nothing runs. The provenance is checked offline against the attached bundle (`--bundle`), so no token is needed for it; `gh` fetches Sigstore's public trusted root. See [verifying a release binary](verification.md#verifying-a-release-binary).

**Requirements.** The runner needs `bash`, `curl` and the GitHub CLI (`gh`). GitHub-hosted runners (Linux, macOS, Windows; x64 and arm64) have all three. Without `gh` the action stops with an error: it never skips the provenance check. On a self-hosted runner, install `gh` first. A self-hosted runner must also be Actions Runner v2.327.1 or newer: `actions/checkout` in the workflow examples here and the action's own upload step run on Node.js 24.

`binary-path` uses a binary you provide instead, and checks nothing about it.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `version` | | Release to download, `vMAJOR.MINOR.PATCH`, v0.18.0 or later. Required unless `binary-path` is set |
| `graph` | | Path to `graph.json`. Required |
| `event` | | The event, `<type>:<target>`, as for `audit -e`. Required |
| `trust` | | Trust root. With it, the audit also re-verifies recorded evidence against its source records, and exits 4 on a discrepancy |
| `reverify` | `false` | Analyse with the re-verified statuses (`audit -reverify`). Needs `trust`; not with `keyless` |
| `base` | | The only directory source records may be read from (`-base`); default the graph's directory |
| `keyless` | `false` | Also download `origin-trace-keyless` and check keyless Sigstore signatures before the audit. Needs `trust` with [identities](verification.md#trusted-identities) |
| `trusted-root` | | With `keyless`: a Sigstore trusted root file (`-trusted-root`). Default: the public-good one, fetched over TUF (`-tuf`). Attestations of private repositories need `gh attestation trusted-root` output; see [trusted roots](verification.md#trusted-roots) |
| `import-report` | | Import reports that `origin-trace import -report` wrote, one path per line. The audit lists what the imports left out, by reason ([audit](audit.md)); without them it says that is not known. Needs v0.23.0 or later: with an older `version`, or a `binary-path` binary that reports an older release, the step stops with a message that says so. A path that is not a file stops the step too. The audit checks that the reports lead to the graph ([chain of reports](audit.md#import-reports-and-the-graph)); with `keyless: true`, the action's own `-write` on its copy of the graph writes a report too (`import-keyless.json` in the report directory, needs v0.24.0 or later) and passes it after yours, so the chain reaches the copy the audit reads |
| `fail-on` | `discrepancy` | When the step fails; see below |
| `upload-artifact` | `true` | Upload the reports as a workflow artifact |
| `artifact-name` | `origin-trace-audit` | Name of that artifact: letters, digits, `.`, `_`, `-`. Must be unique in the workflow run, so set it when you use the action more than once |
| `binary-path` | | Use this `origin-trace` binary; nothing is downloaded or checked |
| `keyless-binary-path` | | With `binary-path` and `keyless`, the `origin-trace-keyless` binary to use |

Inputs reach the action's script as environment variables, never inside the script's text.

## Exit codes and `fail-on`

| `fail-on` | exit 0 | exit 3 (affected or needs review) | exit 4 (discrepancy) | exit 1 or 2 (error) |
|---|---|---|---|---|
| `discrepancy` (default) | passes | passes | fails | fails |
| `affected` | passes | fails | fails | fails |
| `never` | passes | passes | passes | fails |

The [exit codes](audit.md) are those of `audit`; with `keyless`, a discrepancy found by `origin-trace-keyless verify` is exit 4 too.

## Outputs

| Output | Meaning |
|---|---|
| `exit-code` | `0`, `1`, `2`, `3` or `4` |
| `report-dir` | Directory holding `audit.json`, `audit.md` and `audit.html` |
| `binary` | Path of the `origin-trace` binary used, to run other commands with it |
| `keyless-binary` | With `keyless`, path of the `origin-trace-keyless` binary used |

The Markdown report is also written to the job summary. GitHub refuses a step summary over 1 MiB; a longer report is cut there, with a note, and stays whole in the artifact.

## Keyless signatures

GitHub artifact attestations are signed keyless, and `origin-trace` alone records them as `unverified`. With `keyless: true`:

1. `origin-trace-keyless verify` checks every record against the trust root's identities (exit 4 if the graph claims more than its records support);
2. the results are written into a copy of the graph, next to it, as `-write` does;
3. `audit` runs on that copy with `trust`, without `-reverify`: under `-reverify`, `origin-trace` counts every keyless record as `unverified`, because only `origin-trace-keyless` can check it. That is why `keyless` and `reverify` cannot be used together.

The copy is saved as `graph.keyless.json` in the report directory, and your `graph.json` is left as it was. See [keyless signatures](verification.md#keyless-signatures).

```yaml
      - uses: Vdtry-06/origin-trace@1282ca69f625b8acd301be19c23d5f4827cc2d95 # v0.27.4
        with:
          version: v0.27.4
          graph: lineage/graph.json
          event: key_revoked:release-workflow
          trust: lineage/trust.json
          keyless: true
```

## How the action is tested

- `action/run_test.sh`, offline: input checks, platform names, checksums, the table above, the summary limit.
- [`action-test.yml`](../.github/workflows/action-test.yml), on every pull request: binaries built from the pull request, each `fail-on` against exits 0, 1, 2, 3 and 4, and `keyless` on a real keyless attestation.
- [`action-release-test.yml`](../.github/workflows/action-release-test.yml), run by hand after each release, on Linux, macOS and Windows: the real download and checks, `keyless` on the release's own provenance, and three cases that must fail: a version that does not exist, a file that does not match `checksums.txt`, and provenance checked against another workflow or tag.
