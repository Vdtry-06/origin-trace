# Audit report: dataset\_right\_revoked iceberg://lake.example.com/sales.orders

## Inputs

| | |
|---|---|
| Graph | graph.json (sha256 3a6e0592d7690d142ba3ca67b5bb3b9b75d19f5cf6eafbd008517f1600196bfb) |
| Trust root | none: signatures not re-checked |
| Event | dataset\_right\_revoked iceberg://lake.example.com/sales.orders |
| Applies to | 4 artifacts of the dataset: iceberg://lake.example.com/sales.orders, iceberg://lake.example.com/sales.orders@101, iceberg://lake.example.com/sales.orders@102, iceberg://lake.example.com/sales.orders@103 |
| Settings | mode evidence, reverify false |
| Tool | origin-trace dev, report format origin-trace/audit-report/v0 |
| Generated | 2026-12-01T00:00:00Z |

## Conclusion

- Under policy builtin:default-use (trigger use): 2 affected, 0 needs review, 0 cleared.
- Signatures were not re-checked: no trust root was given, so verification statuses are as recorded in the graph.
- 14 coverage gaps lie on the paths of this event (see Coverage).
- Note: iceberg://lake.example.com/sales.orders names a dataset; the event applies to its 4 artifacts: iceberg://lake.example.com/sales.orders, iceberg://lake.example.com/sales.orders@101, iceberg://lake.example.com/sales.orders@102, iceberg://lake.example.com/sales.orders@103
- Note: no policy attached to iceberg://lake.example.com/sales.orders; defaulting to use trigger

## Findings

### Policy builtin:default-use

trigger use, source iceberg://lake.example.com/sales.orders. Affected 2, needs review 0, cleared 0.

| Status | Artifact | Name | Kind | Version | Reason |
|---|---|---|---|---|---|
| **AFFECTED** | s3://models/churn/v7 |  | dataset |  | use trigger; backed by \[execution\] |
| **AFFECTED** | s3://reports/weekly/2026-w48.parquet |  | dataset |  | use trigger; backed by \[execution\] |

#### AFFECTED: s3://models/churn/v7 <a id="p1-f1"></a>

1. iceberg://lake.example.com/sales.orders@102 -\[airflow://scheduler.example.com/ml.train\_churn\]-&gt; s3://models/churn/v7 **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; ref 0193b2d0-6a1f-7c40-8e00-000000000004

#### AFFECTED: s3://reports/weekly/2026-w48.parquet <a id="p1-f2"></a>

1. iceberg://lake.example.com/sales.orders -\[airflow://scheduler.example.com/bi.weekly\_report\]-&gt; s3://reports/weekly/2026-w48.parquet **\[affected\]**: use trigger; backed by \[execution\]
   - execution; recorded verification: unsigned; ref 0193b2d0-6a1f-7c40-8e00-000000000005

## Coverage

Valid means: stored, not re-verified.

### On the paths of this event

| Gap | Item |
|---|---|
| edges\_without\_valid\_signed\_evidence | iceberg://lake.example.com/sales.orders -\[airflow://scheduler.example.com/bi.weekly\_report\]-&gt; s3://reports/weekly/2026-w48.parquet |
| edges\_without\_valid\_signed\_evidence | iceberg://lake.example.com/sales.orders@101 -\[airflow://scheduler.example.com/orders.daily\_merge\]-&gt; iceberg://lake.example.com/sales.orders@102 |
| edges\_without\_valid\_signed\_evidence | iceberg://lake.example.com/sales.orders@102 -\[airflow://scheduler.example.com/ml.train\_churn\]-&gt; s3://models/churn/v7 |
| edges\_without\_valid\_signed\_evidence | iceberg://lake.example.com/sales.orders@102 -\[airflow://scheduler.example.com/orders.daily\_merge\]-&gt; iceberg://lake.example.com/sales.orders@103 |
| artifacts\_without\_digest | iceberg://lake.example.com/sales.orders |
| artifacts\_without\_digest | iceberg://lake.example.com/sales.orders@101 |
| artifacts\_without\_digest | iceberg://lake.example.com/sales.orders@102 |
| artifacts\_without\_digest | iceberg://lake.example.com/sales.orders@103 |
| artifacts\_without\_digest | s3://models/churn/v7 |
| artifacts\_without\_digest | s3://reports/weekly/2026-w48.parquet |
| datasets\_without\_version | iceberg://lake.example.com/sales.orders |
| datasets\_without\_version | s3://models/churn/v7 |
| datasets\_without\_version | s3://reports/weekly/2026-w48.parquet |
| tables\_with\_and\_without\_version | iceberg://lake.example.com/sales.orders |

### Whole graph

9 artifacts (0 models, 9 datasets), 7 edges.

| Gap | Count | Meaning |
|---|---|---|
| declared\_only\_edges | 0/7 (0.0%) | edges with only declared evidence, or none |
| edges\_without\_valid\_signed\_evidence | 7/7 (100.0%) | edges with no evidence whose verification is valid |
| artifacts\_without\_digest | 9/9 (100.0%) | artifacts with no digest |
| datasets\_without\_version | 6/9 (66.7%) | datasets with neither a digest nor a recorded version |
| models\_without\_inputs | 0/0 | models with no incoming edge: their inputs are not recorded |
| models\_without\_signed\_provenance | 0/0 | models with inputs, none backed by signed provenance (execution evidence that is valid) |
| artifacts\_joined\_by\_name | 0/9 (0.0%) | artifacts a record names by URI alone (a name, not a digest) |
| tables\_with\_and\_without\_version | 1/9 (11.1%) | datasets (tables, file locations) in the graph both without a version and with versions: what derives from the dataset without a version may have used any version, so impact marks it needs\_review at least when an event reaches the dataset or a version |

## Imports

No import report was given: whether an import left out records is not known.

## Verify

Did not run: no trust root was given.

## Limitations

- `cleared` holds only within the lineage this graph records. Lineage that is missing from the graph cannot be seen, so coverage gaps weaken every clearance.
- Whether an import left out records is not known: no import report was given. Pass the reports `import -report` wrote with `-import-report`.
- Influence evidence does not compose over several steps: a per-edge score says whether one step depends on its input, not whether a distant artifact depends on a source (docs/case-study.md, docs/rfc/0001-dev-results.md).
- Evidence marked `unsigned` or `unverified` (for example OpenLineage events) records what a system reported, not what a key holder signed.
- Verify did not run. Recorded verification statuses are stored results, not proof: whoever can edit the graph can edit them.
- Some paths cross a dataset (a table, a file location) that the graph holds both without a version and with versions. Lineage recorded on the dataset and lineage recorded on a version do not meet: what derives from the dataset may have used any version, so it is marked needs\_review at least; neither affected nor cleared can be decided from the records.
