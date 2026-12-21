# Example: OpenLineage joined to in-toto

An Airflow task exports photo uploads from Postgres to S3. That S3 export is the raw input of the signed [slsa-build](../slsa-build) example. The export dataset carries an `originTrace_digest` facet, so it matches the in-toto artifact by digest, and the two sources form one graph:

```
postgres …/app.public.photo_uploads ─┐
postgres …/app.public.consents ──────┴─[OpenLineage run]─▶ s3://example-raw/photos-2026-10/ (sha256:840bef319f51)
                                                             ─[in-toto]─▶ photos-clean-v1.tar ─[in-toto]─▶ vit-ft-photos.safetensors
```

`events.jsonl` holds four events from two runs:

- The first run **failed**, so it creates no edges.
- In the second run, `START` lists the inputs and `COMPLETE` lists only the output. The edges still exist, because events of one run are merged.

The digest of the S3 export is a placeholder; [slsa-build](../slsa-build/README.md#what-the-digests-are-computed-over) says what it would be computed over with real data.

## Rebuild `graph.json`

From this directory:

```sh
rm graph.json
origin-trace import intoto ../slsa-build/preprocess.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind dataset
origin-trace import intoto ../slsa-build/train.intoto.jsonl -into graph.json -trust ../slsa-build/trust.json -subject-kind model
origin-trace import openlineage events.jsonl -into graph.json
```

CI runs these commands and fails if the result differs from the committed `graph.json`.

## Audit report

[`audit.md`](audit.md) and [`audit.html`](audit.html) are the audit report for withdrawing the right to use `photo_uploads`:

```sh
SOURCE_DATE_EPOCH=1796083200 origin-trace audit -g graph.json   -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"   -trust ../slsa-build/trust.json -reverify -base .. -format md -o audit.md      # exit 3: affected
```

It shows what an auditor needs in one place:

- **Conclusion:** three artifacts affected (the S3 export, the cleaned dataset, the model); verify re-read the 10 signed records with no discrepancy.
- **Each path, hop by hop:** the Postgres → S3 edge rests only on an `unsigned` OpenLineage event, while the two in-toto edges are signed and re-verified.
- **Coverage gaps on these paths:** that unsigned edge, and the Postgres table has no digest, so no version identifies the data that was withdrawn.
- **What coverage cannot judge:** the whole-graph line counts 3 artifacts of kind `artifact` (code and other in-toto dependencies). The S3 export is an in-toto dependency too, but OpenLineage records it, so it is an assumed `dataset` and coverage evaluates it.

`SOURCE_DATE_EPOCH` fixes the report's time so that CI can regenerate both files and compare. `-base ..` lets verify read `../slsa-build`.

## Try it

```console
$ origin-trace impact -g graph.json -e "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
policy builtin:default-use (trigger=use)  affected=3 needs_review=0 cleared=0
  AFFECTED  sha256:2329964a2db7  …
  AFFECTED  sha256:840bef319f51  use trigger; backed by [execution]
  AFFECTED  sha256:a3bc7702f692  …
```

The OpenLineage edge carries `execution` evidence with `verification: unsigned`: OpenLineage has no signatures. Under a policy with `require_verified`, that edge would be `needs_review`, while the signed in-toto edges would still count.
