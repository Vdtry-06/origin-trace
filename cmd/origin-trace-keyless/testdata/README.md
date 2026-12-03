# Test data

Both files are kept byte for byte as downloaded on 2026-12-03.

| File | sha256 | Source |
|---|---|---|
| `origin-trace_v0.12.0.intoto.jsonl` | `2d7ae76fe1fa6fa39d56b8bab0ddc2548c9bc44afee2668bc114c8a96332751e` | The attestation bundle attached to the origin-trace v0.12.0 release (`gh release download v0.12.0 -R Vdtry-06/origin-trace -p '*.intoto.jsonl'`). It is signed keyless by `.github/workflows/release.yml` at `refs/tags/v0.12.0`, with a certificate from the public-good Sigstore instance (`O=sigstore.dev`) and a Rekor `dsse` entry, integrated at 2026-12-02T03:16:30Z |
| `trusted_root.json` | `3c2cc7f357dc064ec527fdcd78da6e9245c21a381e1abaa0f2b62b186bcac1a1` | The public-good Sigstore trusted root: the first line printed by `gh attestation trusted-root` (gh 2.106.0), which fetches it over TUF from the Sigstore TUF repository and checks its signatures |

The tests verify the bundle offline against this trusted root. A trusted root
only grows (new keys get a `validFor` range; old ones stay), so the committed
copy keeps verifying a bundle from before it was fetched. To refresh it, run
`gh attestation trusted-root | head -n 1 > trusted_root.json` and update the
hash above.

Bundles signed with a key, with an RFC 3161 timestamp, are made by the tests
themselves with the virtual Sigstore instance of sigstore-go
(`pkg/testing/ca`); no key is committed.
