# Example: joining OpenLineage to SLSA by URI

The same pipeline as the [OpenLineage example](../openlineage/README.md): an Airflow task exports photo uploads from Postgres to S3, and that export is the raw input of the signed [slsa-build](../slsa-build) attestations. Here, the OpenLineage events carry **no `originTrace_digest` facet**, as is the case with Airflow's OpenLineage provider out of the box. Nothing ties the two sides by content.

They are joined by **URI**: the export run's output is `namespace` `s3://example-raw` plus `name` `photos-2026-10/`, and the preprocessing attestation names its input `s3://example-raw/photos-2026-10/`. Both normalize to `s3://example-raw/photos-2026-10` ([normalization rules](../../docs/importing.md#joining-by-uri)), so the export run's edge lands on the attested artifact:

```
postgres …/app.public.photo_uploads ─[OpenLineage run]─▶ sha256:840bef319f51  (joined by URI, not digest)
                                                          ─[in-toto]─▶ photos-clean-v1.tar ─[in-toto]─▶ vit-ft-photos.safetensors
```

`events.jsonl` is the OpenLineage example's events with the digest facet removed.

## Rebuild `graph.json`

From this directory:

```sh
rm graph.json
origin-trace import intoto ../slsa-build/preprocess.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind dataset
origin-trace import intoto ../slsa-build/train.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind model
origin-trace import openlineage events.jsonl -into graph.json
# warning: … s3://example-raw/photos-2026-10/ joined to sha256:840bef319f51 by uri s3://example-raw/photos-2026-10 only (a name, not a digest)
```

The attested artifact records the join in `name_joins`. CI runs these commands and fails if the result differs from the committed `graph.json`.

## With and without the join

```console
$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
policy builtin:default-use (trigger=use)  affected=3 needs_review=0 cleared=0
  AFFECTED  sha256:2329964a2db7  …     # the cleaned dataset
  AFFECTED  sha256:840bef319f51  …     # the export, joined by URI
  AFFECTED  sha256:a3bc7702f692  …     # the model
```

Imported with `-join-by-uri=false`, the export is a separate artifact, `s3://example-raw/photos-2026-10/`. The same event then reaches only that artifact: the model trained from the export is not found.

## Audit report

[`audit.md`](audit.md) and [`audit.html`](audit.html):

```sh
SOURCE_DATE_EPOCH=1796083200 origin-trace audit -g graph.json \
  -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" \
  -trust ../slsa-build/trust.json -reverify -base .. -format md -o audit.md      # exit 3
```

The report marks the weak link in three places:

- the finding for the export says *Joined by URI (name), not digest*;
- the coverage gaps on the event's paths include `artifacts_joined_by_name`;
- a limitation says that two records naming one location do not prove they describe the same content.

Emitting `originTrace_digest` from the producer turns this into a join by digest, as in the [OpenLineage example](../openlineage/README.md).
