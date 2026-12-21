# One example through Marquez, GUAC and origin-trace

`run.sh` puts [`examples/openlineage`](../../examples/openlineage/README.md) through Marquez 0.50.0, GUAC v1.1.0 and origin-trace v0.25.0, and records what each answers to the five questions in [docs/comparison.md](../../docs/comparison.md#five-questions-three-tools). It does not measure speed.

- [`results/`](results) holds the recorded commands, output and exit codes, one file per tool and question. `load.txt` is what each tool accepted and refused.
- `check.py` checks each fact the comparison states against the results. If a tool changes one, it fails.
- `prepare.py` makes the inputs, and says what differs from the example and why.
- `compose.yaml` starts Marquez and GUAC, pinned by digest.

In the results:

- `marquez <path>` is a GET on `http://127.0.0.1:15000/api/v1/<path>`;
- `gql <query>` is a POST to GUAC's GraphQL server;
- `guacone` is GUAC's command line, run from its image. Its log lines are shortened to level and message, without the per-type counters. It exits 0 even when it refuses a document, so read its last line.

IDs, times and the fingerprint of `adapted.json`'s key change with every run.

## Running it

It needs Docker with Compose, Go, `curl`, `python3`, `openssl`, and ports 15000 and 18080 on localhost. From the repository root:

```sh
bash e2e/compare/run.sh             # rewrites e2e/compare/results
bash e2e/compare/run.sh /tmp/out    # writes elsewhere
```

It takes about a minute once the images are there, and removes its containers at the end. The `compare` workflow runs it by hand, and on pull requests that change it. It is not part of the main CI.
