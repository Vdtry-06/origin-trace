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

## import openlineage, v0.19.1 and v0.20.0 (#78)

`import openlineage` of the 100,000-node events of `performance.md` (no evidence, seed 1) was run with three binaries, alternately, five rounds of A, B, C, one process per run (`origin-perf -sizes 100000 -reps 1`). A is v0.19.1; B is #78 before its edge-index change (58bfdb2); C is #78 with it (0ee84e7). All three were built from source with go1.27.4 before the runs, and nothing was built or run during them. Before every run, `free -m` showed 2.7–3.1 GiB free, 3.3–3.5 GiB available and no swap in use. Times in seconds, peak RSS in MiB.

Density 1.5 (150,218 edges):

| Round | A v0.19.1 | B 58bfdb2 | C 0ee84e7 | C / A | B / A |
|---|---:|---:|---:|---:|---:|
| 1 | 3.02 s, 553 MiB | 3.21 s, 434 MiB | 3.45 s, 434 MiB | 1.14 | 1.06 |
| 2 | 3.05 s, 450 MiB | 3.24 s, 471 MiB | 3.32 s, 549 MiB | 1.09 | 1.06 |
| 3 | 3.45 s, 490 MiB | 3.67 s, 453 MiB | 3.54 s, 476 MiB | 1.03 | 1.07 |
| 4 | 3.12 s, 560 MiB | 3.47 s, 455 MiB | 3.79 s, 512 MiB | 1.21 | 1.11 |
| 5 | 3.28 s, 408 MiB | 3.41 s, 495 MiB | 3.39 s, 523 MiB | 1.03 | 1.04 |
| Median | 3.12 s | 3.41 s | 3.45 s | | |

Density 5 (499,985 edges), time only; peak RSS was 1.04–1.33 GiB for all three:

| Round | A | B | C |
|---|---:|---:|---:|
| 1 | 6.19 s | 7.27 s | 7.24 s |
| 2 | 8.07 s | 8.79 s | 8.10 s |
| 3 | 24.10 s | 10.41 s | 6.92 s |
| 4 | 6.59 s | 6.43 s | 6.59 s |
| 5 | 6.43 s | 6.89 s | 6.71 s |
| Median | 6.59 s | 7.27 s | 6.92 s |

At density 1.5, v0.20.0 is slower than v0.19.1 in every round, by 3–21% (medians: about 10%). The cause was not measured. At density 5 the spread between runs is larger than that difference; the 24.10 s run of v0.19.1 is not explained. The edge-index change (B to C) shows no difference. An earlier single measurement the same day gave 6.5–7.1 s at density 1.5 for C; alternating runs did not reproduce it.
