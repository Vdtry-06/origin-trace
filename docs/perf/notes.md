# Performance notes

Written by hand, next to the generated [`../performance.md`](../performance.md), which `origin-perf` rewrites on every run. Same machine as there: WSL2, 2 vCPUs, 3.8 GiB memory limit.

## Peak RSS varies between runs

Peak RSS of one command on one graph varies by about 40–90 MiB from run to run. **A difference in peak RSS under about 100 MiB between two rows of `performance.md` is not a measured difference.**

For example, `import openlineage` of the same 100,000-node, density-1.5 events (150,218 edges) was run with the binary at `main` (38120b6, before #34) and with the binary after #34, alternately, three times each. The two graphs were identical byte for byte. Peak RSS (`/usr/bin/time` `%M`):

| Run | Before #34 | After #34 |
|---|---:|---:|
| 1 | 387 MiB (105.7 s) | 429 MiB (2.41 s) |
| 2 | 423 MiB (89.2 s) | 340 MiB (2.27 s) |
| 3 | 403 MiB (88.6 s) | 376 MiB (2.31 s) |
| Median | 403 MiB | 376 MiB |

Each binary's spread is larger than the difference between them. The 395 MiB (before) and 430 MiB (after) for this level in `performance.md` are therefore not a measured increase.

## import intoto and import influence (#34)

`origin-perf` measures only `import openlineage`. The two other importers are measured with `go test -bench`, one run each (`-benchtime 1x`), with the importer after #34 (*now*) and with the copy of the code before #34 that its tests keep (`reference_test.go`):

```sh
go test -run '^$' -bench Import -benchtime 1x -benchmem ./pkg/ingest/intoto ./pkg/ingest/influence
```

- **intoto:** 5,000 or 50,000 provenance statements, each building one artifact from up to two earlier ones (about 10K or 100K `built_from` edges). They are imported with `-join-by-uri` into a graph with a dataset without digest at each subject's URI.
- **influence:** one report with a result for every edge of a graph of 5,000 or 50,000 artifacts (about 10K or 100K edges).

| Importer | Edges | Before #34 | After #34 | Memory allocated (before → after) |
|---|---:|---:|---:|---:|
| intoto | 9,996 | 364 ms | 62 ms | 26 → 28 MiB |
| intoto | 99,996 | 43.0 s | 0.58 s | 267 → 289 MiB |
| influence | 9,996 | 509 ms | 22 ms | 18 → 21 MiB |
| influence | 99,996 | 50.3 s | 0.27 s | 191 → 208 MiB |

From 10K to 100K edges, the time before #34 grows ×118 (intoto) and ×99 (influence), close to the square. After #34 it grows ×9.4 and ×12. The indexes add about 8–11% to the memory allocated.
