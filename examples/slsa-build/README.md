# Example: SLSA build lineage

Two signed in-toto attestations with SLSA Provenance v1:

1. preprocessing: raw photos + preprocessing code → `photos-clean-v1.tar`, signed with ECDSA P-256 (DER) by `ci-runner-2026`;
2. training: dataset + base model + training code → `vit-ft-photos.safetensors`, signed with Ed25519 by `gpu-runner-2026`.

| File | Contents |
|---|---|
| `provenance.intoto.jsonl` | the two DSSE envelopes (JSON Lines bundle) |
| `trust.json` | the public keys that verify them |
| `graph.json` | the graph produced by importing the bundle with `-trust` |
| `sign.go` | regenerates the bundle and `trust.json` |

The private keys never existed on disk. `sign.go` generates them in memory, signs, writes only the public keys, and exits.

## Regenerate

From the repository root:

```sh
go run examples/slsa-build/sign.go
cd examples/slsa-build
rm graph.json
go run ../../cmd/origin-trace import intoto provenance.intoto.jsonl -into graph.json -trust trust.json
```

Every run creates new keys, so the old signatures stop verifying against the new `trust.json`. Commit all three files together. CI re-imports the bundle and fails if `graph.json` differs from the result.
