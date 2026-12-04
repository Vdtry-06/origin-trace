# Running a pilot

A pilot is one team trying origin-trace on one real case for about a week: a dataset that must be withdrawn, and the models that used it. The team keeps its graph and its audit reports. What it sends back is a short form and two kinds of files that hold counts only: [import reports](#import-reports-and-stats) and the output of `stats`.

## Before you start

- **A case.** A dataset (a warehouse table, a file set) that feeds one or more models, with lineage you can import: OpenLineage events from the pipeline, SLSA provenance from the training build, or both. [Getting started](getting-started.md) shows both on Airflow and GitHub Actions.
- **origin-trace v0.19.0 or later** on the machine where you import. `import -report` and `stats` are not in earlier releases.
- **The GitHub Action**, pinned to the v0.18.0 commit. It accepts any release from v0.18.0 on in `version`, so it can run v0.19.0 ([GitHub Action](github-action.md)).
- **Someone to run the audit who is not an author of origin-trace.** The pilot tests whether a team can use the tool without its authors' help. Whether that person helped build the pipeline or the graph is up to you; the form asks.

## The week

**Day 1. Import, with reports.** Import your records as usual, adding `-report` to each import, and keep the reports:

```sh
origin-trace import openlineage events.jsonl -into graph.json -report import-openlineage.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model -report import-intoto.json
```

**Day 1–2. Look at the gaps.** Run `coverage`. It lists what the graph does not back with evidence: missing digests, datasets without versions, joins by name only. Fix what you can at the source (for example the OpenLineage version facet), then import again. Note what you could not fix; that is useful feedback.

**Day 2. Run the audit in CI.** Add the action to a workflow, with `fail-on: discrepancy`:

```yaml
- uses: Vdtry-06/origin-trace@f5a7a549db0be0beb3f571764c5d35a2a81e5784 # v0.18.0
  with:
    version: v0.19.0
    graph: lineage/graph.json
    event: dataset_right_revoked:<your dataset>
    trust: lineage/trust.json
    reverify: true
    fail-on: discrepancy
```

**Day 3. Write down what you expect, before you look.** For the dataset you withdraw, list every model you know used it, from documentation, training configs, or by asking the people who trained them. For each, note how sure you are: **sure**, **likely** or **unsure**, and where you learned it. Do this before you read the audit report, so the report cannot shape the list.

**Day 3–4. Audit and review.** Run the audit for the withdrawal, then review its result by hand. Time the review.

```sh
origin-trace audit -g graph.json -e dataset_right_revoked:<your dataset> -trust trust.json -o md -out audit.md
```

For each model on your list or in the report, decide whether it really used the dataset, and count:

- a **false positive**: the report says affected or needs review, and the review finds it did not use the dataset;
- a **miss**: the model used the dataset, and the report does not say affected or needs review. Count misses from your list from Day 3, and from anything else the review finds;
- the **manual review time**, in minutes, from opening the report to the last decision.

**Day 5. Counts and the form.** Run `stats` with the import reports, fill in the form below, read every file you will send, and send it.

```sh
origin-trace stats -g graph.json -trust trust.json -import-report import-openlineage.json -import-report import-intoto.json > stats.json
```

### Try it on the example first

The commands below run the whole week on [`examples/warehouse-join`](../examples/warehouse-join/README.md), from a copy of that directory without `graph.json`. CI runs them. `audit` exits 3 here: the event affects the model.

<!-- pilot-check:begin -->
```sh
origin-trace import openlineage events.jsonl -into graph.json -report import-openlineage.json
origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model -report import-intoto.json
origin-trace coverage -g graph.json
origin-trace audit -g graph.json -e dataset_right_revoked:postgres://db.example.com:5432/shop.public.orders -trust trust.json -o md -out audit.md
origin-trace stats -g graph.json -trust trust.json -import-report import-openlineage.json -import-report import-intoto.json > stats.json
```
<!-- pilot-check:end -->

## The feedback form

Copy this, fill it in, and leave out anything you do not want to share. Name models by a label of your own (M1, M2…), not by their real names.

```markdown
## origin-trace pilot

- Team label (your choice):
- Dates:
- origin-trace version (`origin-trace version`):
- Ran the audit with the GitHub Action: yes / no
- The person who ran the audit is not an author of origin-trace: yes
- That person helped build the pipeline or the graph (optional): yes / no
- Event type (for example dataset_right_revoked):

| Model | On the Day 3 list | How sure (sure / likely / unsure) | Audit status | Review verdict (used / not used) | False positive | Miss |
|---|---|---|---|---|---|---|
| M1 | | | | | | |

- False positives:
- Misses:
- Manual review time (minutes):
- What did not work, or was unclear:
- Attached: stats.json, import reports (number):
```

## Import reports and stats

`import ... -report <file>` writes, for one import, how many records it read, what it added to the graph, and what it left out and why, as a count per reason. `stats` counts what the graph holds: artifacts by kind, edges, evidence by type and status, joins by name, the coverage figures, and the sum of the import reports you give it. Without `-import-report`, its `import` field is `null`: the graph alone does not say what an import left out.

Both are JSON with a fixed schema ([import report](schemas/import-report-v1.json), [stats](schemas/stats-v1.json)). Every string in them is a field name or a value from a fixed list; the rest are numbers. They hold no ID, name, URI, namespace, kind, relation, signer, file path or error message. A test imports random inputs and checks that no input string appears in either.

**This is not anonymization.** Counts still say how large your pipeline is and how it is built: how many runs, tables, models and joins it has, how many failed. Read both files before you send them, and leave out what you do not want to share.

What does hold your names:

- the console output of `import` (its warnings name artifacts and files);
- `graph.json`, the audit reports, and the artifact the action uploads to your own workflow run.

Do not send those.

**origin-trace sends nothing over the network.** `import`, `stats` and `audit` read and write local files only. The GitHub Action downloads the origin-trace release you name, and uploads the audit report as an artifact of your own workflow run; nothing goes to the authors.

## Sending feedback

Send the form and the files **privately, by email**, to tunhoipro0306@gmail.com (the [contact address](../SECURITY.md#contact)). Open a public issue (the integration request form) only if your team agrees to it.

If the pilot shows that a graph, an attestation, an event or a report can make `verify`, `coverage` or `audit` give a wrong result, report it through [private vulnerability reporting](../SECURITY.md#reporting-a-vulnerability), not by email and not in a public issue.
