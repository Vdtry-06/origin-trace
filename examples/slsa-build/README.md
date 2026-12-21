# Example: SLSA build lineage

Two signed in-toto attestations with SLSA Provenance v1:

1. preprocessing: raw photos + preprocessing code → `photos-clean-v1.tar`, signed with ECDSA P-256 (DER) by `ci-runner-2026`;
2. training: dataset + base model + training code → `vit-ft-photos.safetensors`, signed with Ed25519 by `gpu-runner-2026`.

| File | Contents |
|---|---|
| `preprocess.intoto.jsonl` | the preprocessing DSSE envelope (its subject is a dataset) |
| `train.intoto.jsonl` | the training DSSE envelope (its subject is a model) |
| `trust.json` | the public keys that verify them |
| `graph.json` | the graph produced by importing both files with `-trust` |
| `sign.go` | regenerates the two envelopes and `trust.json` |

The two attestations are in separate files so that each is imported with the right artifact kind: `-subject-kind dataset` for preprocessing, `-subject-kind model` for training. Dependencies keep the default kind `artifact`, because each statement mixes data, a model and code.

The private keys never existed on disk. `sign.go` generates them in memory, signs, writes only the public keys, and exits.

## What the digests are computed over

The digests in this example are placeholders: `sign.go` hashes a short name, not real data. The `sha256` of `s3://example-raw/photos-2026-10/` is the SHA-256 of the string `raw-photos`.

That input is a prefix with many objects, so with real data the producer must say what its digest covers. The convention this example assumes is the SHA-256 of a manifest:

- one line per object: the lowercase hex SHA-256 of its content, two spaces, its path relative to the prefix, and a newline;
- lines sorted by path, in byte order.

For a local copy on Linux, with no spaces, quotes or backslashes in the file names, run this inside the directory:

```sh
find . -type f | cut -c3- | LC_ALL=C sort | xargs -r sha256sum | sha256sum
```

Elsewhere, check the manifest first: `sha256sum` in Git Bash on Windows writes ` *` instead of two spaces, which gives another digest.

The manifest is the one that Go's [`dirhash.Hash1`](https://pkg.go.dev/golang.org/x/mod@v0.44.0/sumdb/dirhash#Hash1) builds. `Hash1` records its SHA-256 as `h1:` and base64. The in-toto [DigestSet](https://github.com/in-toto/attestation/blob/v1.1.0/spec/v1/digest_set.md#dirhash) specification defines `dirHash` as the same function, "omitting the "h1:" prefix and output in lowercase hexadecimal instead of base64". This example records that lowercase hex value as `sha256`, the digest of the manifest, because origin-trace does not accept `dirHash`.

origin-trace only compares digests. It does not read the objects or check the convention, so every producer that records the same data must use the same one.

## Regenerate

From the repository root:

```sh
go run examples/slsa-build/sign.go
cd examples/slsa-build
rm graph.json
go run ../../cmd/origin-trace import intoto preprocess.intoto.jsonl -into graph.json -trust trust.json -subject-kind dataset
go run ../../cmd/origin-trace import intoto train.intoto.jsonl -into graph.json -trust trust.json -subject-kind model
```

Every run creates new keys, so the old signatures stop verifying against the new `trust.json`. Commit all three files together. CI re-imports the bundle and fails if `graph.json` differs from the result.
