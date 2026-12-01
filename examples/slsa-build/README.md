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
