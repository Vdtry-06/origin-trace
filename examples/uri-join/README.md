# Example: OpenLineage and SLSA meeting at a place

The same pipeline as the [OpenLineage example](../openlineage/README.md): an Airflow task exports photo uploads from Postgres to S3, and that export is the raw input of the signed [slsa-build](../slsa-build) attestations. Here, the OpenLineage events carry **no `originTrace_digest` facet**, as is the case with Airflow's OpenLineage provider out of the box. Nothing ties the two sides by content.

They meet at a **place**: the export run's output is `namespace` `s3://example-raw` plus `name` `photos-2026-10/`, and the preprocessing attestation names its input `s3://example-raw/photos-2026-10/` with a digest. Both normalize to `s3://example-raw/photos-2026-10` ([places and uris](../../docs/importing.md#places-and-uris)). The OpenLineage dataset, without a digest, is that place; the content the attestation names there, `sha256:840bef319f51`, is a version of it:

```
postgres …/app.public.photo_uploads ─[OpenLineage run]─▶ s3://example-raw/photos-2026-10   (the place)
                                                           └ version: sha256:840bef319f51 ─[in-toto]─▶ photos-clean-v1.tar ─[in-toto]─▶ vit-ft-photos.safetensors
```

`events.jsonl` is the OpenLineage example's events with the digest facet removed.

The digest of the S3 export is a placeholder; [slsa-build](../slsa-build/README.md#what-the-digests-are-computed-over) says what it would be computed over with real data.

## Rebuild `graph.json`

From this directory:

```sh
rm graph.json
origin-trace import intoto ../slsa-build/preprocess.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind dataset
origin-trace import intoto ../slsa-build/train.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind model
origin-trace import openlineage events.jsonl -into graph.json
# warning: graph: s3://example-raw/photos-2026-10 is now in the graph both without a version and with versions; …
```

The content records the place in `series`. CI runs these commands and fails if the result differs from the committed `graph.json`. The order of the imports does not matter: any order gives the same file.

## What an event on the source reaches

```console
$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
policy builtin:default-use (trigger=use)  affected=1 needs_review=2 cleared=0
  AFFECTED      s3://example-raw/photos-2026-10  …   # the export, as OpenLineage names it
  NEEDS_REVIEW  sha256:2329964a2db7              …   # the cleaned dataset
  NEEDS_REVIEW  sha256:a3bc7702f692              …   # the model
```

The run wrote the export location; it does not say which content was there when the preprocessing read it. The attested content is one version of that location, so what derives from it is **needs review**, with the reason on the first hop: `sha256:840bef319f51 is a version of s3://example-raw/photos-2026-10, which the event reaches without a version`. Before v0.22.0 the two were joined into one artifact by URI, and the model was `affected`; a graph from that release, migrated, still says so ([format v0](../../docs/graph-format.md#format-v0)).

## Audit report

[`audit.md`](audit.md) and [`audit.html`](audit.html):

```sh
SOURCE_DATE_EPOCH=1796083200 origin-trace audit -g graph.json \
  -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads" \
  -trust ../slsa-build/trust.json -reverify -base .. -format md -o audit.md      # exit 3
```

The report shows the weak link:

- the findings for the cleaned dataset and the model give the reason on the hop out of the export's content;
- the coverage gaps on the event's paths include `tables_with_and_without_version` (the export is in the graph as a place and with a version);
- a limitation says that what derives from either side may concern the other;
- *Gaps to fill first* names the one record that would settle both: which version of the export location run `0193a1c0-…-aa02` wrote. Filling it makes the cleaned dataset and the model `affected`; the export location itself stays a finding, since the run's earlier record still names it ([gaps to fill first](../../docs/audit.md#gaps-to-fill-first)).

Emitting `originTrace_digest` from the producer makes the export that content, and the model `affected`, as in the [OpenLineage example](../openlineage/README.md).
