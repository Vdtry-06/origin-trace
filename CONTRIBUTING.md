# Contributing

## Build and test

Go is the only requirement. The module uses the standard library only; ask before adding a dependency.

```sh
make lint    # gofmt -l . must print nothing, then go vet ./...
make test    # go test -race -cover ./...
make demo    # run the examples
```

Without `make`, run the same commands directly:

```sh
test -z "$(gofmt -l .)" && go vet ./... && go test -race -cover ./...
```

Every change needs tests, including error cases. Fixtures go in the package's `testdata/`. Never commit private keys; generate keys in tests or in memory (see `examples/slsa-build/sign.go`).

### Fuzzing

Every parser of untrusted input has a native Go fuzz test, `FuzzParse`: the graph (`pkg/lineage`), trust roots (`pkg/trust`), in-toto / DSSE (`pkg/ingest/intoto`), OpenLineage (`pkg/ingest/openlineage`) and influence reports (`pkg/ingest/influence`). The seed corpus is the package's `testdata/` (for `pkg/lineage`, the example graphs). `go test ./...`, and so CI, runs only the seeds. To fuzz, one package at a time:

```sh
go test ./pkg/ingest/intoto -run '^$' -fuzz '^FuzzParse$' -fuzztime 3m
```

A crash is saved under the package's `testdata/fuzz/`. Commit that file with the fix, so the input stays in the corpus as a regression test.

## Branches and pull requests

- Work on a branch: `feat/<name>`, `fix/<name>` or `chore/<name>`, one per stage of [docs/PLAN.md](docs/PLAN.md).
- Do not push to `main` and do not force-push.
- Open a pull request. CI must pass.
- Merge with **Squash and merge**, so each pull request lands as one commit on `main`.
- Update the README and [docs/graph-format.md](docs/graph-format.md) in the same pull request as the change they describe.

## Commits

- Follow [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `ci:`, `chore:`. Write in English, with a first line of at most 72 characters.
- **Commits must be signed.** With an SSH key:

  ```sh
  git config --global gpg.format ssh
  git config --global user.signingkey ~/.ssh/id_ed25519.pub
  git config --global commit.gpgsign true
  ```

  Add the same public key to GitHub as a **signing key** (Settings → SSH and GPG keys) so commits show as *Verified*. See GitHub's guide to [signing commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits). GPG keys work too.

  Check a commit with `git cat-file commit HEAD`: it must contain a `BEGIN SSH SIGNATURE` (or PGP) block.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).
