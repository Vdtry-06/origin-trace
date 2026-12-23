# Running a pilot

A pilot is one team trying origin-trace on one real case for about a week: a dataset that must be withdrawn, and the models that used it. The team keeps its graph and its audit reports. What it sends back is a short form and two kinds of files that hold counts only: [import reports](#import-reports-and-stats) and the output of `stats`.

## Before you start

- **A case.** A dataset (a warehouse table, a file set) that feeds one or more models, with lineage you can import: OpenLineage events from the pipeline, SLSA provenance from the training build, or both. [Getting started](getting-started.md) shows both on Airflow and GitHub Actions.
- **origin-trace v0.24.0 or later** on the machine where you import ([install](getting-started.md#part-a-a-verified-binary-and-a-first-audit-report)). `import -report` and `stats` are not in releases before v0.19.0, `audit -import-report` and the action's `import-report` input not before v0.23.0, and import reports with the graph's digests not before v0.24.0 (earlier releases refuse them). If your builds are signed with `actions/attest`, also `origin-trace-keyless`, from the same release ([below](#signed-with-actionsattest-keyless)).
- **The GitHub Action**, pinned to the v0.26.1 commit, with `version: v0.26.1` ([GitHub Action](github-action.md)).
- **Someone to run the audit who is not an author of origin-trace.** The pilot tests whether a team can use the tool without its authors' help. Whether that person helped build the pipeline or the graph is up to you; the form asks.

**Keep `graph.json` and `trust.json` private.** `graph.json` names your tables, files, models, jobs and hosts; `trust.json` names your repositories, workflows and keys. The action reads both from the repository its workflow runs in. If that repository is public, do not commit them there: run the pilot's workflow in a private repository instead.

### The trust root

Imports and the audit check signatures against a trust root, `trust.json`. What goes in it depends on how your builds are signed; a file may hold both kinds.

- **Signed with your own key** (a DSSE envelope signed with an ECDSA P-256 or Ed25519 key): list the public key under `keys`. `import intoto -trust trust.json` then checks each signature ([trust root with keys](verification.md#verifying-signatures)).
- **Signed with `actions/attest`** (GitHub artifact attestations): there is no long-lived key. List the workflow that signs under `identities` ([trusted identities](verification.md#trusted-identities)):

  ```json
  {
    "identities": [
      {
        "id": "train-workflow",
        "issuer": "https://token.actions.githubusercontent.com",
        "source_repository": "https://github.com/my-org/my-repo",
        "source_repository_id": "<repository ID>",
        "source_repository_owner_id": "<owner ID>",
        "signer_workflow": "my-org/my-repo/.github/workflows/train.yml",
        "ref": "refs/heads/main",
        "deny_self_hosted_runners": true,
        "status": "trusted"
      }
    ]
  }
  ```

  `gh api repos/my-org/my-repo -q '.id, .owner.id'` prints the two IDs. `ref` is a regular expression the whole ref must match.

### Signed with `actions/attest` (keyless)

`origin-trace` imports keyless attestations but cannot check their certificates: it records them as `unverified`. `origin-trace-keyless` checks them and writes the result into the graph. It is in every release, as `origin-trace-keyless_<tag>_<os>_<arch>` (`.exe` on Windows), listed in the same `checksums.txt` and checked the same way ([the keyless verifier](verification.md#the-keyless-verifier)). After each `import intoto`, run:

```sh
origin-trace-keyless verify -g graph.json -trust trust.json -tuf -write
```

`-tuf` fetches Sigstore's public trusted root, which covers attestations of public repositories. For a private repository, use `gh attestation trusted-root > trusted_root.jsonl` and `-trusted-root trusted_root.jsonl` instead ([trusted roots](verification.md#trusted-roots)). In Windows PowerShell 5.1, `>` writes UTF-16, which is refused; write the file with `gh attestation trusted-root | Out-File -Encoding utf8 trusted_root.jsonl` instead. Releases before v0.19.1 also refuse the byte order mark that `Out-File` adds; with them, use `cmd /c "gh attestation trusted-root > trusted_root.jsonl"` ([file encoding](importing.md#file-encoding)). The import report keeps the status at import time, `unverified`; `stats` counts the graph as it is after `-write`. In the action, set `keyless: true` instead of `reverify: true` (Day 2).

### Not tried yet

Two paths have not been through a trial like the one this page was checked with:

- [Getting started](getting-started.md) Part B, on a real Airflow and real GitHub Actions;
- the keyless path with attestations of a **private** repository (`-trusted-root` with `gh attestation trusted-root`).

If your pilot takes either, please say in the form what worked and what did not.

## The week

**Day 1. Write down what you expect, before any audit.** For the dataset you withdraw, list every model you know used it, from documentation, training configs, or by asking the people who trained them. For each, note how sure you are: **sure**, **likely** or **unsure**, and where you learned it. Do this before anyone runs an audit, so the report cannot shape the list.

**Day 1. Import, with reports.** Import your records, adding `-report` to each import, and keep the reports. Start from no `graph.json` (move an old one aside): a report counts what its import added to the graph it was given, so importing into a graph that already holds the same records reports `created: 0`.

```sh
origin-trace import openlineage events.jsonl -into graph.json -report import-openlineage.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model -report import-intoto.json
```

With `actions/attest`, run `origin-trace-keyless verify … -write` after the second import ([above](#signed-with-actionsattest-keyless)).

**Day 1–2. Look at the gaps.** Run `coverage -g graph.json`. It lists what the graph does not back with evidence: missing digests, datasets without versions, joins by name only. Fix what you can at the source (for example the OpenLineage version facet), then import again, from no `graph.json`. Note what you could not fix; that is useful feedback.

**Day 2. Run the audit in CI.** Add a workflow, with `fail-on: discrepancy`, in a repository that holds `lineage/graph.json` and `lineage/trust.json` (keep it private; see [above](#before-you-start)). With your own keys:

```yaml
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: Vdtry-06/origin-trace@556c640eb7d7c50573e8911f25d1c71fcc20bb5c # v0.26.1
        with:
          version: v0.26.1
          graph: lineage/graph.json
          event: dataset_right_revoked:<dataset ID>
          trust: lineage/trust.json
          reverify: true
          import-report: |
            lineage/import-openlineage.json
            lineage/import-intoto.json
          fail-on: discrepancy
```

`import-report` lists the reports your imports wrote with `-report`, one per line, committed next to the graph; the audit lists what the imports left out.

With `actions/attest`, replace `reverify: true` with `keyless: true`; the two cannot be used together ([why](github-action.md#keyless-signatures)).

`<dataset ID>` is the dataset's ID in `graph.json`. A dataset from OpenLineage has the ID `<namespace>/<name>`, as its events name it, for example `postgres://db.example.com:5432/shop.public.orders`. `jq -r '.artifacts[] | select(.kind == "dataset") | .id' graph.json` lists them.

**Day 3–4. Audit and review.** Run the audit for the withdrawal, then review its result by hand. Time the review. The report of the Day 2 workflow, in its job summary and artifact, will do as well.

```sh
origin-trace audit -g graph.json -e dataset_right_revoked:<dataset ID> -trust trust.json -reverify -import-report import-openlineage.json -import-report import-intoto.json -format md -o audit.md
```

`-import-report` takes the reports your imports wrote with `-report` (one per import): the audit then lists what the imports left out, by reason; without them it says that is not known. With `-reverify`, the audit first reads the source records again and uses what they show, as the action does with `reverify: true`. With `actions/attest`, leave out `-reverify`: after `origin-trace-keyless verify -write`, the graph holds the checked results, and `-reverify` would count every keyless record as `unverified`, because only `origin-trace-keyless` can check it.

For each model on your list or in the report, decide whether it really used the dataset, and count:

- a **false positive**: the report says affected or needs review, and the review finds it did not use the dataset;
- a **miss**: the model used the dataset, and the report does not say affected or needs review. Count misses from your list from Day 1, and from anything else the review finds;
- the **manual review time**, in minutes, from opening the report to the last decision.

**Day 5. Counts and the form.** Run `stats` with the import reports, fill in the form below, read every file you will send, and send it. Send `stats.json` only: the import reports stay with your team ([why](#import-reports-and-stats)).

```sh
origin-trace stats -g graph.json -trust trust.json -import-report import-openlineage.json -import-report import-intoto.json > stats.json
```

In Windows PowerShell 5.1, `>` writes UTF-16. Use `| Out-File -Encoding utf8 stats.json` instead of `> stats.json`, here and in the example below. PowerShell 7 writes UTF-8 with `>`.

### Try it on the example first

The commands below run the whole week on [`examples/warehouse-join`](../examples/warehouse-join/README.md), in a new directory that holds the example's three input files and no `graph.json`. CI runs them on Linux, macOS and Windows. `audit` exits 3 here: the event affects the model.

<!-- doc-test: linux macos -->
```sh
git clone --depth 1 https://github.com/Vdtry-06/origin-trace
mkdir pilot-try
cp origin-trace/examples/warehouse-join/events.jsonl origin-trace/examples/warehouse-join/train.intoto.jsonl origin-trace/examples/warehouse-join/trust.json pilot-try/
cd pilot-try
```

In PowerShell:

<!-- doc-test: windows -->
```powershell
git clone --depth 1 https://github.com/Vdtry-06/origin-trace
New-Item -ItemType Directory pilot-try | Out-Null
Copy-Item origin-trace/examples/warehouse-join/events.jsonl, origin-trace/examples/warehouse-join/train.intoto.jsonl, origin-trace/examples/warehouse-join/trust.json pilot-try/
cd pilot-try
```

Then, on Linux and macOS:

<!-- doc-test: linux macos -->
<!-- pilot-check:begin -->
```sh
origin-trace import openlineage events.jsonl -into graph.json -report import-openlineage.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model -report import-intoto.json
origin-trace coverage -g graph.json
origin-trace audit -g graph.json -e dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders -trust trust.json -reverify -import-report import-openlineage.json -import-report import-intoto.json -format md -o audit.md
origin-trace stats -g graph.json -trust trust.json -import-report import-openlineage.json -import-report import-intoto.json > stats.json
```
<!-- pilot-check:end -->

In PowerShell, the same commands, with `Out-File` for `stats.json` (Windows PowerShell 5.1 writes UTF-16 with `>`):

<!-- doc-test: windows -->
```powershell
origin-trace import openlineage events.jsonl -into graph.json -report import-openlineage.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model -report import-intoto.json
origin-trace coverage -g graph.json
origin-trace audit -g graph.json -e dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders -trust trust.json -reverify -import-report import-openlineage.json -import-report import-intoto.json -format md -o audit.md
origin-trace stats -g graph.json -trust trust.json -import-report import-openlineage.json -import-report import-intoto.json | Out-File -Encoding utf8 stats.json
```

The second import warns that the build names the table without a version, and that the graph now holds the table both without a version and with versions. `audit.md` lists the model as needs review (the build names the table, not its content), that the two import reports given left out no record, and that they lead from no graph to this one; `stats.json` sums the two reports: 5 records read, 2 warnings.

## The feedback form

Copy this, fill it in, and leave out anything you do not want to share. Name models by a label of your own (M1, M2…), not by their real names.

```markdown
## origin-trace pilot

- Team label (your choice):
- Dates:
- origin-trace version (`origin-trace version`):
- Ran the audit with the GitHub Action: yes / no
- Builds signed with: own key / actions/attest / not signed
- The person who ran the audit is not an author of origin-trace: yes
- That person helped build the pipeline or the graph (optional): yes / no
- Event type (for example dataset_right_revoked):

| Model | On the Day 1 list | How sure (sure / likely / unsure) | Audit status | Review verdict (used / not used) | False positive | Miss |
|---|---|---|---|---|---|---|
| M1 | | | | | | |

- False positives:
- Misses:
- Manual review time (minutes):
- What did not work, or was unclear:
- Attached: stats.json
```

## Import reports and stats

`import ... -report <file>` writes, for one import, how many records it read, what it added to the graph, and what it left out and why, as a count per reason. `stats` counts what the graph holds: artifacts by kind, edges, evidence by type and status, joins by name, the coverage figures, and the sum of the import reports you give it. Without `-import-report`, its `import` field is `null`: the graph alone does not say what an import left out.

Both are JSON with a fixed schema ([import report](schemas/import-report-v2.json), [stats](schemas/stats-v1.json)). Every string in them is a field name or a value from a list that origin-trace defines, or, in an import report only, a digest; the rest are numbers. The schemas accept any lowercase code, metric, verification status or, in `stats`, import format (letters, digits, `_`), so that output from a newer release still validates; to check that a file holds nothing else, compare its codes with [Issue codes](importing.md#issue-codes) and its metrics with [coverage](coverage.md). They hold no ID, name, URI, namespace, kind, relation, signer, file path or error message. A test imports random inputs and checks that no input string appears in either.

An import report also holds the sha256 of the graph file before and after the import, so that `audit` can tell whether the reports given lead to the graph it audits. A digest does not hold the graph, but whoever has it can check a guess of the graph's exact bytes, and can tell that two reports belong to the same graph. So **send `stats.json` only, and keep the import reports with your team**. `stats` copies no digest: a test checks that its output holds none, neither from the reports nor of the graph. (Before v0.24.0 reports held no digest, and the form asked for them too.)

**This is not anonymization.** Counts still say how large your pipeline is and how it is built: how many runs, tables, models and joins it has, how many failed. Read both files before you send them, and leave out what you do not want to share.

What does hold your names:

- the console output of `import` (its warnings name artifacts and files);
- `graph.json`, the audit reports, and the artifact the action uploads to your own workflow run.

Do not send those.

**origin-trace sends nothing over the network.** `import`, `stats` and `audit` read and write local files only. The GitHub Action downloads the origin-trace release you name, and uploads the audit report as an artifact of your own workflow run; nothing goes to the authors.

## Sending feedback

Send the form and the files **privately, by email**, to tunhoipro0306@gmail.com (the [contact address](../SECURITY.md#contact)). Open a public issue (the integration request form) only if your team agrees to it.

If the pilot shows that a graph, an attestation, an event or a report can make `verify`, `coverage` or `audit` give a wrong result, report it through [private vulnerability reporting](../SECURITY.md#reporting-a-vulnerability), not by email and not in a public issue.
