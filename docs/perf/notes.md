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

## import openlineage and the canonical order (#82)

From #82, every write puts the graph in one canonical order (graph-format.md), so `import` sorts the graph before writing it. The same 100,000-node events (density 1.5, no evidence, seed 1) were imported into an empty graph with v0.20.0 and with #82, alternately, one process per run. All binaries were built from source with go1.27.4 before the runs, and nothing was built or run during them. `read + write graph.json` in `performance.md` does not include this sort: `origin-perf -roundtrip` writes the graph itself.

The first version of the sort (8275e70) took 3.2 times as long as v0.20.0: four rounds with `origin-perf -reps 1`, medians 3.18 s and 10.12 s, every round of #82 between 10.05 and 10.15 s. Its tie-break encoded both entries as JSON on every comparison, not only for equal keys. 531cdc9 encodes only on equal keys; ee1fe74 also uses an unstable sort and skips lists that are already in order. The runs below are the binaries run directly, timed with `/usr/bin/time`. Times in seconds, peak RSS in MiB.

531cdc9; before every run `free -m` showed 2.7–2.9 GiB free, 3.3–3.4 GiB available and no swap in use:

| Round | A v0.20.0 | B 531cdc9 | B / A |
|---|---:|---:|---:|
| 1 | 3.42 s, 505 MiB | 3.59 s, 459 MiB | 1.05 |
| 2 | 3.31 s, 475 MiB | 3.92 s, 433 MiB | 1.18 |
| 3 | 3.73 s, 518 MiB | 4.26 s, 442 MiB | 1.14 |
| 4 | 7.47 s, 484 MiB | 8.10 s, 489 MiB | 1.08 |
| 5 | 6.51 s, 474 MiB | 7.67 s, 446 MiB | 1.18 |
| Median | 3.73 s | 4.26 s | |

Rounds 4 and 5 took about twice as long for both binaries; the cause is not known.

ee1fe74; before every run `free -m` showed 2.9–3.0 GiB free, 3.4 GiB available and no swap in use:

| Round | A v0.20.0 | C ee1fe74 | C / A |
|---|---:|---:|---:|
| 1 | 3.44 s, 455 MiB | 3.51 s, 434 MiB | 1.02 |
| 2 | 3.28 s, 519 MiB | 3.54 s, 442 MiB | 1.08 |
| 3 | 3.29 s, 463 MiB | 3.87 s, 476 MiB | 1.17 |
| 4 | 3.69 s, 459 MiB | 3.60 s, 543 MiB | 0.98 |
| 5 | 2.75 s, 476 MiB | 3.58 s, 423 MiB | 1.30 |
| Median | 3.29 s | 3.58 s | |

With ee1fe74, import is about 9% slower than v0.20.0 at the medians (−2% to +30% by round); peak RSS does not differ beyond the usual spread. One CPU profile of each gave 3.49 s and 3.70 s of CPU; of the 0.21 s more, 0.12 s is the sort and 0.05 s the JSON encoding of the graph, and the rest is spread across functions by a few hundredths each, in both directions. Importing into a graph already in canonical order checks each list once and does not sort it.

`verify` of the signed 100,000-node graph was run once with each binary: 323 s with v0.20.0 and 480 s with 531cdc9, and earlier 5.1–8.8 min for the same binary across rounds. Verify does not sort or write the graph; nearly all its time is in re-checking each evidence record against the statements of its file, which has not changed since v0.20.0.

## import openlineage, v0.21.0 and graph format v1

From graph format v1, importers add fragments and one pass joins them over digests, versions and names, instead of joining each record as it comes. The 100,000-node events of `performance.md` (no evidence, seed 1, densities 1.5 and 5) were imported into an empty graph with v0.21.0 (A) and with the format v1 branch at 40ef996 (B), alternately, five rounds, one process per run, timed with `/usr/bin/time`. Both binaries were built from source with go1.27.4 before the runs, and nothing was built or run during them. Before every run `free -m` showed 435–573 MiB used, 3.3–3.5 GiB available. Times in seconds, peak RSS in MiB.

Density 1.5:

| Round | A v0.21.0 | B 40ef996 | B / A |
|---|---:|---:|---:|
| 1 | 4.08 s, 552 MiB | 4.51 s, 501 MiB | 1.11 |
| 2 | 3.04 s, 522 MiB | 3.68 s, 436 MiB | 1.21 |
| 3 | 8.29 s, 534 MiB | 8.69 s, 494 MiB | 1.05 |
| 4 | 3.23 s, 486 MiB | 4.25 s, 522 MiB | 1.32 |
| 5 | 4.72 s, 465 MiB | 4.65 s, 470 MiB | 0.99 |
| Median | 4.08 s | 4.51 s | |

Density 5:

| Round | A v0.21.0 | B 40ef996 | B / A |
|---|---:|---:|---:|
| 1 | 6.93 s, 1244 MiB | 7.40 s, 1301 MiB | 1.07 |
| 2 | 6.56 s, 1313 MiB | 17.58 s, 1165 MiB | 2.68 |
| 3 | 7.37 s, 1196 MiB | 7.07 s, 1226 MiB | 0.96 |
| 4 | 6.42 s, 1209 MiB | 9.09 s, 1140 MiB | 1.42 |
| 5 | 8.95 s, 1008 MiB | 30.80 s, 1107 MiB | 3.44 |
| Median | 6.93 s | 9.09 s | |

At the medians, B is about 11% slower at density 1.5 and about 31% slower at density 5. At density 5 the runs of B spread from 7.07 s to 30.80 s, while those of A stay within 6.42–8.95 s; the two slow runs of B are not explained, and these figures do not say whether they come from the program or from the machine. In round 3 at density 1.5 both binaries took about twice as long; the cause is not known. Peak RSS does not differ beyond the usual spread.

### After the import fixes (e78b0f2, 829e985)

The same runs again, with v0.21.1 (A, the code of v0.21.0 built with Go 1.27.5) and the branch at 23f91ae (B, with the two fixes and main merged), so that both binaries use go1.27.5. Before every run `free -m` showed 441–573 MiB used, 3.3–3.5 GiB available. Times in seconds, peak RSS in MiB.

Density 1.5:

| Round | A v0.21.1 | B 23f91ae | B / A |
|---|---:|---:|---:|
| 1 | 3.40 s, 429 MiB | 3.90 s, 504 MiB | 1.15 |
| 2 | 3.31 s, 485 MiB | 3.88 s, 475 MiB | 1.17 |
| 3 | 6.62 s, 453 MiB | 7.59 s, 472 MiB | 1.15 |
| 4 | 3.37 s, 450 MiB | 2.90 s, 488 MiB | 0.86 |
| 5 | 3.53 s, 448 MiB | 3.80 s, 433 MiB | 1.08 |
| Median | 3.40 s | 3.88 s | |

Density 5:

| Round | A v0.21.1 | B 23f91ae | B / A |
|---|---:|---:|---:|
| 1 | 7.06 s, 1159 MiB | 7.66 s, 1107 MiB | 1.08 |
| 2 | 7.47 s, 1199 MiB | 7.74 s, 952 MiB | 1.04 |
| 3 | 20.64 s, 1283 MiB | 7.36 s, 1113 MiB | 0.36 |
| 4 | 7.08 s, 1180 MiB | 8.10 s, 1222 MiB | 1.14 |
| 5 | 6.88 s, 1186 MiB | 6.51 s, 1118 MiB | 0.95 |
| Median | 7.08 s | 7.66 s | |

At the medians, B is about 14% slower at density 1.5 (3.88 s against 3.40 s) and about 8% slower at density 5 (7.66 s against 7.08 s); by round, from 0.86 to 1.17 times A, leaving out round 3 at density 5. In that round A, not B, took 20.64 s, about three times its other runs; with the two slow runs of B in the first measurement, this points to the machine rather than to either program, but the cause is not known. In round 3 at density 1.5 both binaries took about twice as long again. Peak RSS does not differ beyond the usual spread.

## import openlineage and graph digests in import reports

From the chain of import reports, `import` takes the sha256 of the graph file it reads and of the file it writes, for the report (audit.md). The 100,000-node events of `performance.md` (density 1.5, no evidence, seed 1) were imported into an empty graph with `-report`, with main at 857ce7a (A) and the branch at 1186baf (B), alternately, five rounds, one process per run, timed with `/usr/bin/time`. Both binaries were built from source with go1.27.5 before the runs, and nothing was built or run during them. Before every run `free -m` showed 444–488 MiB used, 3.4–3.5 GiB available. The graph is new, so `before` is `none` and B hashed one file, the 64 MB graph it wrote; an import into an existing graph also hashes the graph it reads, and was not measured. Times in seconds, peak RSS in MiB.

| Round | A 857ce7a | B 1186baf | B / A |
|---|---:|---:|---:|
| 1 | 3.99 s, 448 MiB | 3.93 s, 467 MiB | 0.98 |
| 2 | 3.79 s, 485 MiB | 3.97 s, 536 MiB | 1.05 |
| 3 | 3.85 s, 439 MiB | 5.92 s, 439 MiB | 1.54 |
| 4 | 8.81 s, 422 MiB | 13.99 s, 538 MiB | 1.59 |
| 5 | 8.47 s, 477 MiB | 4.70 s, 474 MiB | 0.55 |
| Median | 3.99 s | 4.70 s | |

The runs spread more than any difference between A and B: A took 8.47–8.81 s in rounds 4 and 5, against 3.79–3.99 s before; B took 13.99 s in round 4, and 3.93–5.92 s in its other rounds. The slow runs are not explained. In rounds 1 and 2, B was within 5% of A. These runs do not show what the two hashes cost. Peak RSS does not differ beyond the usual spread.

### The digest alone

So the hash was measured alone, with a Go benchmark (`BenchmarkGraphDigest` in `cmd/origin-trace`): it imports the same events (no evidence, seed 1) with `import openlineage`, untimed, and times `importreport.Digest` on the bytes of the graph that import wrote. One run of `go test -run '^$' -bench GraphDigest -count 5` in WSL, the test binary built from 25223d6 with go1.27.5 for linux/amd64; the CPU (AMD Ryzen 7 6800H) has SHA instructions (`sha_ni`). Before the run `free -m` showed 447 MiB used, 3.4 GiB available.

| Density | Graph file | ms per digest (5 runs) | Median |
|---|---:|---|---:|
| 1.5 | 64,477,681 bytes (61.5 MiB) | 33.55, 34.93, 32.53, 33.83, 33.23 | 33.55 ms |
| 5 | 188,994,733 bytes (180.2 MiB) | 98.26, 105.93, 98.75, 116.67, 104.58 | 104.58 ms |

That is 1.6–2.0 GB/s. An import into an existing graph takes two digests: of the graph it reads and of the graph it writes, taken here as both the size of the graph written (the graph read is smaller). Two digests against the median time of the import:

| Density | Two digests | Import median | Share |
|---|---:|---:|---:|
| 1.5 | 67.1 ms | 3.99 s (A above, 857ce7a) | 1.7% |
| 1.5 | 67.1 ms | 3.40 s (v0.21.1, the fastest median recorded) | 2.0% |
| 5 | 209.2 ms | 7.66 s (23f91ae, the last median recorded) | 2.7% |
| 5 | 209.2 ms | 7.08 s (v0.21.1) | 3.0% |

The import medians come from the runs above and in the section before; they were not taken again with the digests. The two digests are under 5% of an import at both densities, the share accepted for this change.

## verify and the record index

`verify` looked for each evidence's record by reading every record of its source file and comparing digests; with one attestation per node, that made it quadratic. From 5968358 each source file has an index from digest to its records, in file order. The signed 100,000-node graph of `performance.md` (density 1.5, seed 1: 150,218 edges, 300,436 evidence, a 121 MiB graph and an 87 MiB attestation file) was verified with main at 62c4c67 (A) and the branch at 5968358 (B), alternately, three rounds, one process per run, `origin-trace verify -g graph.json -trust trust.json -o report.json`, timed with `/usr/bin/time`. Both binaries were built from source with go1.27.5 before the runs. Before every run `free -m` showed 440–504 MiB used, 3.4–3.5 GiB available.

The session that ran the measurement ended during round 2, while A was running; that run left no result. Rounds 2 and 3 were then run again from the start of round 2, on the same graph with the same binaries, in a later session.

| Round | A 62c4c67 | B | B / A |
|---|---:|---:|---:|
| 1 | 564.27 s, 1112 MiB | 23.40 s, 964 MiB | 0.041 |
| 2 | 391.03 s, 1073 MiB | 23.93 s, 969 MiB | 0.061 |
| 3 | 405.33 s, 1079 MiB | 23.07 s, 951 MiB | 0.057 |
| Median | 405.33 s | 23.40 s | |

At the medians B takes about a seventeenth of the time of A. A spread from 391 to 564 s; the slow first round is not explained. Peak RSS of B is 104–148 MiB lower than A's in each round; the cause was not measured. The report of every run (86,603,982 bytes of JSON, and the text output `verified 300436 evidence: ok=300436`) is byte for byte the same in all six runs.

## verify: each record once, in parallel

From d52ee85 `verify` checks each record's signature and parses its provenance once, however many evidence come from it, and checks the evidence in parallel; 702cae0 parses the values of an attestation file in parallel, and e17a279 reads `graph.json` once instead of twice and checks value forms without regular expressions. The same signed 100,000-node graph was verified with 5968358 (B, the record index only) and e17a279 (C), alternately, three rounds, as above, on the same 2 CPUs. Before every run `free -m` showed 445–488 MiB used.

| Round | B 5968358 | C e17a279 | C / B |
|---|---:|---:|---:|
| 1 | 20.44 s, user 20.32 s, 1123 MiB | 6.12 s, user 9.73 s, 1020 MiB | 0.30 |
| 2 | 20.11 s, user 20.50 s, 911 MiB | 6.16 s, user 9.77 s, 960 MiB | 0.31 |
| 3 | 21.92 s, user 21.14 s, 1113 MiB | 6.92 s, user 9.84 s, 1309 MiB | 0.32 |
| Median | 20.44 s | 6.16 s | |

C takes about 0.3 of B's time, and about half its CPU time (user), which counts both CPUs. B's median here is 20.44 s; in the measurement above, in an earlier session, it was 23.40 s: the spread between sessions is recorded as is. Peak RSS spread from 911 to 1309 MiB over both and does not separate them. The report of all six runs is byte for byte the one from main at 62c4c67 above. On a graph of 3,000 nodes with changed evidence (8,996 evidence: ok, upgraded, content_mismatch, record_not_found, source_missing and outside_base), main, B and C wrote the same JSON report, text and warnings.

What is left, from a CPU profile of the same command at 100,000 nodes with 2 CPUs: Ed25519 signature checks are about half the CPU time, one per record, which is as few as the standard library allows (it has no batch verification). Reading `graph.json` and building its index (about 1.1 s) and writing the JSON report (about 0.3 s) run on one CPU.

## Go benchmarks at 1M after the verify changes

The bench workflow ran by hand on main at f0a1f38 (run 49469451320), after #97, on the same runner type as the run before it (run 49331700493 at c7834b6: 4 CPUs, Xeon 6975P-C, 15.3 GiB). Each operation ran once in each run, so neither shows its spread.

| Operation | before (c7834b6) | after (f0a1f38) |
|---|---:|---:|
| Load | 9.56 s | 8.15 s |
| Resolve | 4.4 µs | 3.5 µs |
| Impact | 4.88 s | 4.63 s |
| Coverage | 1.70 s | 1.49 s |
| Verify | 161.05 s, 20.15 GiB allocated | 32.84 s, 12.63 GiB allocated |

Verify takes about a fifth of the time it took. Load reads the graph once instead of twice since e17a279; Impact, Coverage and Resolve did not change between the two commits, so their differences (5–22%) are the spread between two single runs on shared runners, and Load's 15% cannot be told apart from it.

## Gap ranking: the worst case

Some fills the ranking cannot count in its bit-parallel passes. One that lowers an edge (records copied into an existing edge, a copied record of a failed run among them), or one that raises a cleared edge into an artifact the event does not reach, is analysed by `impact` itself on a copy of the graph with the records added (RFC 0002 §11). `audit -gaps-exact N` bounds how many gaps are analysed that way; the others are not ranked, as too costly. Its default depends on the graph's size only: the largest N up to 8 with N × (artifacts + edges) at most 1,250,000.

`BenchmarkRankGapsExact` (pkg/perf) builds the worst case on the generated graph of density 1.5, seed 1. It sets one policy, with trigger `influence` and `require_verified`, and adds *lifts* pairs of edges from the source: S → X_i, cleared by a valid measurement of 0.1 next to one of 0.9 whose key is unknown; and S → Z_i, with only that second report. Signing report i, an `unverified` gap, settles Z_i and raises S → X_i, so each of the *lifts* gaps is analysed on copies. *exact=all* analyses every one; *exact=8* was the default limit before f505220; *exact=default(N)* is the default from the graph's size since ffb7bf5, when it differs from 8.

Measured once at 6b0444a, in WSL (2 CPUs of a Ryzen 7 6800H, 3.8 GiB; `free -m` showed 949 MiB used before the run, load average 0.03), the laptop on its charger, nothing else running. One iteration each (`-benchtime 1x`); `BenchmarkImpact` in the same session for scale: 18.6 ms and 286 ms.

| Nodes | lifts=0 | lifts=1 | lifts=10 | lifts=100 | lifts=10, exact=8 | lifts=100, exact=8 |
|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 67 ms | 240 ms | 1.81 s | 17.1 s | 1.45 s | 1.41 s |
| 100,000 | 946 ms | 3.70 s | 27.2 s | 282 s | 22.6 s | 23.2 s |

Memory allocated at 100,000 nodes: 625 MB, 2.02 GB, 14.6 GB and 141 GB, and 11.8 GB with the limit.

- Each such gap costs five copies: one for its own count, one in the affected pass, and one per step of the greedy suggestion (`-gaps-k` 3). Counted with a temporary counter at 2,000 nodes: 5, 50 and 200 copies for 1, 10 and 40 lifts.
- Each gap costs about the same whatever their number: 0.17 s at 10,000 nodes and 2.6 to 2.8 s at 100,000, about 9 to 10 times `impact`. So the section takes about the ordinary ranking plus the number of such gaps times 10 `impact`, and with a limit of 8 at most about 8 × 10 = 80 times `impact` more: 23 s at 100,000 nodes, whatever the number of such gaps.

**On the bench runner, and the default from the graph's size.** With a fixed limit of 8 the section still grew with the graph: about 44 s per such gap at 1,000,000 nodes. So the default now depends on the graph's size only, the largest N up to 8 with N × (artifacts + edges) at most 1,250,000 (4 at 100,000 nodes, 1 at 500,000, 0 at 1,000,000), so that the worst case stays near 30 s on a 4-CPU runner and the same graph gets the same N on any machine. Measured once each on GitHub Actions runners `ubuntu-24.04` (4 CPUs, 15.6 GiB memory, Go 1.27.5): run 49533949285 at ffb7bf5 (100,000 and 500,000 nodes; AMD EPYC 7763) and run 49533946161 on the pull request's merge of ffb7bf5 (1,000,000 nodes; AMD EPYC 9V74), one iteration each; output in [gaps/actions-ubuntu-24.04-100k-500k.txt](gaps/actions-ubuntu-24.04-100k-500k.txt) and [gaps/actions-ubuntu-24.04-1m.txt](gaps/actions-ubuntu-24.04-1m.txt). The two runs had different CPUs, so compare sizes with care.

| Nodes (artifacts + edges) | Impact | lifts=0 | lifts=1 | lifts=10 | lifts=40 | lifts=10, exact=8 | lifts=40, exact=8 | lifts=10, default | lifts=40, default |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 100,000 (250,218) | 365 ms | 900 ms | 4.13 s | 32.2 s | 121 s | 27.0 s | 26.3 s | 15.1 s (N=4) | 14.5 s (N=4) |
| 500,000 | 2.52 s | 6.97 s | 32.2 s | 239 s | 883 s | 175 s | 184 s | 26.7 s (N=1) | 29.9 s (N=1) |
| 1,000,000 | 5.05 s | 11.3 s | 52.9 s | 434 s | 1,685 s | 344 s | 353 s | 10.9 s (N=0) | 11.3 s (N=0) |

lifts=1 at 1,000,000 nodes with the default (N=0) took 10.7 s. Each such gap, from the differences with lifts=0, cost 3.0 to 3.2 s at 100,000 nodes, 22 to 25 s at 500,000 and about 42 s at 1,000,000, 8 to 10 times `impact`: about 17 µs per artifact or edge at 1,000,000 nodes. The budget was set from the earlier run at 1,000,000 nodes (44 s per gap with exact=8), before these runs. The worst case of the default is where N is 1 and the graph is largest for it, here 500,000 nodes: 29.9 s. At 1,000,000 nodes the default analyses no such gap, and the section takes what the ranking's own passes take, about 11 s; those grow with the graph like `impact`, so on a larger graph the section takes more than 30 s even with N at 0. Memory allocated with the default: 6.2 GB at 100,000 nodes, 11.4 GB at 500,000 and 6.3 GB at 1,000,000; 661 GB for lifts=40 with no limit at 1,000,000.

**Since v0.27.2 the benchmark builds another graph.** The influence evidence above now keeps its edge from clearing whatever is added, so its gaps no longer need the exact count. `BenchmarkRankGapsExact` gives each lift a by-name copy that lowers an edge instead (`TestExactGraph` checks that each needs the exact count). The figures above are for the old graph and cannot be compared with these. Medians of 3 rounds at 100,000 nodes, A = main at v0.27.1 with the new benchmark, B = 327ce33 (the change to influence evidence), in turn on one runner (4 CPUs, AMD EPYC 7763; run 52270601132, output in [gaps/by-name-100k.md](gaps/by-name-100k.md)):

| Benchmark | A | B |
|---|---:|---:|
| Impact | 0.371 s | 0.351 s |
| lifts=0, exact=all | 1.841 s | 1.893 s |
| lifts=1, exact=all | 51.218 s | 47.974 s |
| lifts=10, exact=8 | 59.489 s | 54.577 s |
| lifts=10, exact=all | 58.556 s | 52.494 s |
| lifts=10, exact=default(4) | 59.620 s | 56.082 s |
| lifts=40, exact=8 | 60.298 s | 63.586 s |
| lifts=40, exact=all | 85.127 s | 94.155 s |
| lifts=40, exact=default(4) | 53.796 s | 53.119 s |

The two do not differ beyond the spread of the rounds (39 s to 52 s for one lift in B). In this graph the first lift costs about 46 s, before and after the change, and the default limit does not bound it: the time is in a pass over all gaps, not in the exact count ([#175](https://github.com/Vdtry-06/origin-trace/issues/175)). So with such a gap the section can take longer than the 30 s the default was chosen for. The default stays as it was set. The extra time grows at least with the square of the nodes (one run each on the development machine: 0.14 s at 10,000 nodes, 0.62 s at 20,000, 4.4 s at 40,000), so above 100,000 nodes the benchmark skipped the cases with lifts unless `OT_BENCH_LIFTS` was set. Fixed after v0.27.4, and the benchmark no longer skips them: [measured below](#main-after-v0274-against-faster-impact-and-gap-ranking).

**Before 6e6e4ba**, each copy went through JSON and was indexed again, and the analysis computed the caveats of every cleared finding, here the X_i. Measured once at a129855 in the same WSL, but on battery: `impact` took 45 ms and 477 ms there, so compare ratios. A gap cost about 18 times `impact` at 1 lift, and more as the lifts grew (0.81 s, 0.96 s and 3.0 s per gap at 10,000 nodes for 1, 10 and 100 lifts; 301 s in all for 100), since each copy had more cleared findings. At 2,000 nodes on the Windows host, 40 lifts took 10.7 s before and 1.23 s after.

The ordinary benchmark at 6b0444a, same session, one iteration: `BenchmarkRankGaps` trigger=use 26.6 ms and 430 ms (1.50 times `impact` at 100,000 nodes), trigger=influence 88.9 ms and 1.50 s (5.2 times). Allocations at 100,000 nodes: 193 MB and 818 MB, against 183 MB and 783 MB at 0c0c0ce (below). The ratios to `impact` are higher than at 0c0c0ce because this run's `impact` was faster (286 ms against 378 ms) while the ranking took about as long (430 ms against 450 ms; 1.50 s against 1.46 s); single iterations spread that much.

## Gap ranking at 100K

The audit's section *Gaps to fill first* runs `impact.RankGaps` after `impact`. `BenchmarkRankGaps` (pkg/perf) times it on the generated graphs of density 1.5, seed 1, which have no evidence: every edge needs review and is a gap of its own, as many gaps as edges, the most a graph of this size can have. *trigger=use* ranks the graph's one policy (trigger `use`); *trigger=influence* adds a policy with trigger `influence` and no measurement anywhere, so every edge also has an influence gap that can refute, and ranks both policies. At 10,000 nodes the use policy has 14,988 gaps and ranks 15; the influence policy has 14,988 and ranks 5,024.

Measured once at 0c0c0ce, in WSL (2 CPUs, 3.8 GiB, `free -m` showed 993 MiB used before the run), nothing else running; `BenchmarkImpact` in the same run for scale.

| Operation | 10,000 nodes | 100,000 nodes |
|---|---:|---:|
| Impact | 19.7 ms | 378 ms |
| RankGaps, trigger=use | 26.7 ms, 18.8 MB allocated | 450 ms, 183 MB allocated |
| RankGaps, trigger=influence (both policies) | 89.5 ms, 76.1 MB allocated | 1.46 s, 783 MB allocated |

From 10,000 to 100,000 nodes the ranking grows 16 to 17 times, `impact` 19 times. With trigger `use` the section takes 1.19 times what `impact` takes at 100,000 nodes; RFC 0002 §7 set the target at no more than `impact` itself, for up to 1,024 gaps, and this graph has about 150,000. With both policies it takes 3.85 times. One run on the Windows host just before (16 threads; the ranking runs on one) gave 344 ms for `impact`, 392 ms and 1.32 s at 100,000 nodes.

**Measured again, 2026-12-22,** after every suggestion became counted by `impact` on a copy of the graph with its records (RFC 0002, correction for gaps of one run). Once each, in WSL (2 CPUs, 3.8 GiB, `free -m` showed 463 MiB used before the run, load average 0.70), nothing else running; the commit before the change (4039f29) and the change (cb92b79) one after the other:

| Operation | 4039f29, 10,000 nodes | 4039f29, 100,000 nodes | cb92b79, 10,000 nodes | cb92b79, 100,000 nodes |
|---|---:|---:|---:|---:|
| Impact | 20.1 ms | 351 ms | 20.5 ms | 368 ms |
| RankGaps, trigger=use | 34.0 ms, 20.3 MB | 508 ms, 199 MB | 75.4 ms, 50.4 MB | 1.17 s, 493 MB |
| RankGaps, trigger=influence (both policies) | 121 ms, 80.2 MB | 1.65 s, 831 MB | 184 ms, 140 MB | 2.95 s, 1.42 GB |

The copy adds about one `impact` per policy with a suggestion: at 100,000 nodes the ranking now takes 3.2 times `impact` with trigger `use`, and 8.0 times with both policies.

**At 1,000,000 nodes, on the bench runner.** The bench workflow ran by hand on both commits, started the same minute on the same runner type (4 CPUs, AMD EPYC 7763, 15.6 GiB): run 51032406388 on 4039f29 and run 51032413561 on ab2eb12 ([before](suggestion-copy/before.txt), [after](suggestion-copy/after.txt)). Each operation ran once.

| Operation | 4039f29 | ab2eb12 |
|---|---:|---:|
| Impact | 5.44 s | 6.91 s |
| RankGaps, trigger=use | 6.50 s, 2.00 GB | 18.2 s, 5.42 GB |
| RankGaps, trigger=influence (both policies) | 20.6 s, 8.33 GB | 41.9 s, 15.2 GB |
| RankGapsExact, lifts=0 | 13.4 s | 24.4 s |
| RankGapsExact, lifts=40, default (N=0) | 13.4 s | 23.6 s |
| RankGapsExact, lifts=40, exact=all | 1,897 s | 1,936 s |

Impact's code is the same in both, so its 27% difference is the spread between two single runs on shared runners; the ratios below take each run's own Impact, and against the other run's they would be about a quarter higher or lower. The ranking takes 2.6 times Impact with trigger `use` (1.19 before) and 6.1 times with both policies (3.79 before); in seconds, 2.8 and 2.0 times what it took. The section with many gaps that change a verdict (`lifts=40, exact=all`) changes by 2%, within the spread: there the copies of each gap cost far more than the one for the suggestion.

**On the code of v0.26.0** (c9bbb8c, which also has the mark for clearances with no margin), once each, nothing else running. In WSL ([output](v0.26.0/wsl-100k.txt)) and on the bench runner, run 51143845539 (4 CPUs, AMD EPYC 7763, 15.6 GiB; [output](v0.26.0/actions-ubuntu-24.04-1m.txt)):

| Operation | WSL, 10,000 nodes | WSL, 100,000 nodes | Runner, 1,000,000 nodes |
|---|---:|---:|---:|
| Impact | 17.7 ms | 301 ms | 5.88 s |
| RankGaps, trigger=use | 64.4 ms, 50.4 MB | 1.10 s, 493 MB | 17.8 s, 5.42 GB |
| RankGaps, trigger=influence (both policies) | 170 ms, 141 MB | 2.65 s, 1.42 GB | 39.5 s, 15.2 GB |

The ranking takes 3.6 times Impact with trigger `use` and 8.8 times with both policies at 100,000 nodes, and 3.0 and 6.7 times at 1,000,000. Against cb92b79 in WSL and ab2eb12 on the runner, the ranking took 2 to 10% less time and Impact 15 to 18% less, so the ratios are higher; Impact alone differed by 27% between the two single runs at 1,000,000 nodes above, with the same code, so a ratio from one run moves by as much.

Before 0c0c0ce the passes visited the whole graph for every 64 gaps. On the Windows host, one iteration at 10,000 nodes took 959 ms (`impact`: 14.2 ms in the same run); 100,000 nodes was not run. Now a gap goes through the affected pass only if its fill opens an edge from an affected artifact, and the passes visit only what the fills reach. What is left is linear: building the support graph and the verdict of each edge under each fill.

## verify: the scope claim from the kept provenance

Since v0.26.0, verify built each statement's scope claim with `intoto.Claim`, which parsed the provenance predicate a second time; verify already parses it once and keeps it for its own checks. The claim now comes from the kept provenance, with the same values. Measured with the perf-compare workflow (`BenchmarkVerify`, 1,000,000 nodes, 4 CPUs, go1.27.5, A and B in turn, 3 rounds each; medians):

| Run | CPU | A | B | B / A | allocs/op A → B |
|---|---|---|---|---|---|
| [51367040907](https://github.com/Vdtry-06/origin-trace/actions/runs/51367040907) | AMD EPYC 9V45 | v0.25.0, 29.91 s | v0.26.0, 31.51 s | 1.054 | 67.6 M → 80.1 M |
| [51381859522](https://github.com/Vdtry-06/origin-trace/actions/runs/51381859522) | Intel Xeon Platinum 8370C | v0.26.1, 52.27 s | this change, 50.54 s | 0.967 | 80.1 M → 69.6 M |
| [51384635867](https://github.com/Vdtry-06/origin-trace/actions/runs/51384635867) | AMD EPYC 9V74 | v0.25.0, 52.35 s | this change, 52.80 s | 1.009 | 67.6 M → 69.6 M |

In the second run every round of the change was faster than every round of v0.26.1; in the third the rounds overlap (v0.25.0 52.31–52.77 s, the change 52.45–53.49 s). Times are not comparable between runs: on an EPYC 9V74, v0.25.0 took 39.5 s in the bench workflow (run 51278969547) and 52.35 s here. The 2.0 M allocations left over v0.25.0 are the claim's two slices per statement (its evidence types and subjects), built whether or not a key has a scope. In-process memory profiles at 100,000 nodes on Windows: 6.76 M allocations in v0.25.0, 8.01 M in v0.26.1, 6.96 M with the change.

## v0.26.1 against main before v0.27.0

Measured with the perf-compare workflow, v0.26.1 (A) and `dc8baf1` (B) in turn, 3 rounds each, 4 CPUs, go1.27.5; medians. The graphs have no run that names two versions of a dataset. Runs [51560138768](https://github.com/Vdtry-06/origin-trace/actions/runs/51560138768) (`pkg/perf`, 100,000 nodes, AMD EPYC 9V74) and [51559834252](https://github.com/Vdtry-06/origin-trace/actions/runs/51559834252) (import, AMD EPYC 9V45):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 105 ms | 97 ms | 0.925 | 109 MB → 116 MB |
| Impact | 307 ms | 310 ms | 1.010 | 73.7 MB → 73.7 MB |
| RankGaps, trigger=use | 982 ms | 1.023 s | 1.041 | 512 MB → 528 MB |
| RankGaps, trigger=influence (both policies) | 2.378 s | 2.552 s | 1.073 | 1.46 GB → 1.56 GB |
| Verify | 4.280 s | 4.123 s | 0.963 | 1.35 GB → 1.28 GB |
| ImportNotComplete (OpenLineage, 1,000 failed runs into 100,000 edges) | 545 ms | 566 ms | 1.038 | 483 MB → 527 MB |

With trigger `use` and in the import row every round of B was slower than every round of A (0.970–0.983 s against 1.007–1.051 s, and 540–557 ms against 558–576 ms); in the other rows the rounds overlap. On B the ranking takes 3.3 times `impact` with trigger `use` and 8.2 times with both policies.

At 1,000,000 nodes the same comparison ran in run [51559646222](https://github.com/Vdtry-06/origin-trace/actions/runs/51559646222) (Intel Xeon Platinum 8573C, 4 CPUs, 15.6 GiB, 3 rounds each); its times are not comparable with those above, which are from other CPUs:

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 1.483 s | 1.588 s | 1.071 | 1.10 GB → 1.20 GB |
| Impact | 5.103 s | 5.173 s | 1.014 | 807 MB → 807 MB |
| RankGaps, trigger=use | 14.81 s | 15.55 s | 1.050 | 5.61 GB → 5.77 GB |
| RankGaps, trigger=influence (both policies) | 34.13 s | 35.38 s | 1.037 | 15.6 GB → 16.6 GB |
| Verify | 42.86 s | 41.89 s | 0.977 | 14.5 GB → 13.8 GB |

Every round of B was faster than every round of A for Verify (41.04–42.08 s against 42.72–43.22 s), and slower for RankGaps with both policies (35.27–35.59 s against 33.47–34.57 s) and, by 4 ms at the closest, for Coverage (1.505–1.677 s against 1.450–1.501 s); in the other two rows the rounds overlap. On B the ranking takes 3.0 times `impact` with trigger `use` and 6.8 times with both policies.

## v0.27.0 against main before v0.27.1

Measured with the perf-compare workflow, v0.27.0 (A) and `fa29e21` (B) in turn, 3 rounds each, 4 CPUs, 15.6 GiB, go1.27.5; medians. The graphs have no uncertain edge on a cycle, so nothing is left out: this is the cost of the change for graphs it does not concern. At 1,000,000 nodes, run [52110858391](https://github.com/Vdtry-06/origin-trace/actions/runs/52110858391) (AMD EPYC 9V45):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 1.057 s | 1.064 s | 1.007 | 1.20 GB → 1.20 GB |
| Impact | 3.999 s | 4.137 s | 1.035 | 807 MB → 807 MB |
| RankGaps, trigger=use | 12.62 s | 12.83 s | 1.017 | 5.77 GB → 5.86 GB |
| RankGaps, trigger=influence (both policies) | 29.89 s | 29.96 s | 1.002 | 16.6 GB → 16.9 GB |
| Verify | 27.97 s | 27.86 s | 0.996 | 13.8 GB → 13.8 GB |

Every round of B was slower than every round of A for Impact (4.06–4.25 s against 3.95–4.01 s) and for RankGaps with trigger `use` (12.74–13.00 s against 12.43–12.67 s); in the other rows the rounds overlap.

At 100,000 nodes, run [52110854695](https://github.com/Vdtry-06/origin-trace/actions/runs/52110854695) (AMD EPYC 7763), and the import of 1,000 failed OpenLineage runs into 100,000 edges, run [52110861974](https://github.com/Vdtry-06/origin-trace/actions/runs/52110861974) (AMD EPYC 9V74):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 114 ms | 117 ms | 1.026 | 116 MB → 116 MB |
| Impact | 320 ms | 320 ms | 0.999 | 73.7 MB → 73.7 MB |
| RankGaps, trigger=use | 1.009 s | 1.040 s | 1.032 | 528 MB → 537 MB |
| RankGaps, trigger=influence (both policies) | 2.747 s | 2.662 s | 0.969 | 1.57 GB → 1.59 GB |
| Verify | 4.403 s | 4.415 s | 1.003 | 1.28 GB → 1.29 GB |
| ImportNotComplete | 701 ms | 669 ms | 0.954 | 527 MB → 548 MB |

Every round of B was slower than every round of A for Coverage, by 0.5 ms at the closest; in the other rows the rounds overlap. Times are not comparable between the runs, which are from different CPUs. Import and analysis of graphs that do have edges left out were not measured here.

## v0.27.1 against main before v0.27.2

Measured with the perf-compare workflow, v0.27.1 (A) and `30ace15` (B) in turn, 3 rounds each, 4 CPUs, go1.27.5; medians. The graphs of the analysis rows have no influence measurement and no `recheck`: this is the cost of the change for graphs it does not concern. At 1,000,000 nodes, run [52544013119](https://github.com/Vdtry-06/origin-trace/actions/runs/52544013119) (AMD EPYC 9V45):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 1.145 s | 1.106 s | 0.966 | 1.20 GB → 1.20 GB |
| Impact | 4.327 s | 4.415 s | 1.020 | 807 MB → 807 MB |
| RankGaps, trigger=use | 14.13 s | 13.93 s | 0.986 | 5.86 GB → 5.86 GB |
| RankGaps, trigger=influence (both policies) | 31.32 s | 33.08 s | 1.056 | 16.9 GB → 17.2 GB |
| Verify | 28.61 s | 27.57 s | 0.963 | 13.8 GB → 13.8 GB |

Every round of B was slower than every round of A for RankGaps with both policies (32.28–33.76 s against 31.24–31.83 s), and faster for Verify (27.01–28.14 s against 28.34–28.69 s); in the other rows the rounds overlap. Verify makes 19% more allocations (82.6 million against 69.6 million). On B the ranking takes 3.2 times `impact` with trigger `use` and 7.5 times with both policies.

At 100,000 nodes, run [52544019831](https://github.com/Vdtry-06/origin-trace/actions/runs/52544019831) (Intel Xeon 6975P-C); the import of influence reports, run [52544026655](https://github.com/Vdtry-06/origin-trace/actions/runs/52544026655) (AMD EPYC 7763), and of in-toto attestations, run [52544034528](https://github.com/Vdtry-06/origin-trace/actions/runs/52544034528) (AMD EPYC 9V74), both the benchmark's n=50,000; and the import of 1,000 failed OpenLineage runs into 100,000 edges, run [52544041996](https://github.com/Vdtry-06/origin-trace/actions/runs/52544041996) (AMD EPYC 9V45):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 96 ms | 95 ms | 0.991 | 116 MB → 116 MB |
| Impact | 226 ms | 229 ms | 1.015 | 73.7 MB → 73.7 MB |
| RankGaps, trigger=use | 819 ms | 808 ms | 0.986 | 538 MB → 538 MB |
| RankGaps, trigger=influence (both policies) | 2.060 s | 2.091 s | 1.015 | 1.59 GB → 1.62 GB |
| Verify | 3.001 s | 2.993 s | 0.997 | 1.29 GB → 1.31 GB |
| Import, influence reports | 320 ms | 327 ms | 1.022 | 217 MB → 218 MB |
| Import, in-toto attestations | 1.132 s | 1.144 s | 1.011 | 653 MB → 657 MB |
| ImportNotComplete | 683 ms | 683 ms | 1.000 | 548 MB → 552 MB |

In every row the rounds overlap. On B the ranking takes 3.5 times `impact` with trigger `use` and 9.1 times with both policies. Times are not comparable between the runs, which are from different CPUs. The analysis of graphs with measurements was not measured here.

## v0.27.2 against main before v0.27.3

Measured with the perf-compare workflow, v0.27.2 (A) and `f9f45fc` (B) in turn, 3 rounds each, 4 CPUs, go1.27.5; medians. The graphs of the analysis rows have no influence measurement and no artifact with several keys: this is the cost of the change for graphs it does not concern. At 1,000,000 nodes, run [53074160841](https://github.com/Vdtry-06/origin-trace/actions/runs/53074160841) (AMD EPYC 7763):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 1.439 s | 1.437 s | 0.998 | 1.20 GB → 1.20 GB |
| Impact | 5.858 s | 6.112 s | 1.043 | 807 MB → 807 MB |
| RankGaps, trigger=use | 18.63 s | 19.60 s | 1.052 | 5.86 GB → 6.10 GB |
| RankGaps, trigger=influence (both policies) | 43.16 s | 45.45 s | 1.053 | 17.2 GB → 17.7 GB |
| Verify | 48.25 s | 46.24 s | 0.958 | 13.8 GB → 13.8 GB |

Every round of B was slower than every round of A for RankGaps with both policies (45.15–45.45 s against 42.75–43.56 s), and faster for Verify (46.11–46.54 s against 48.16–48.79 s); in the other rows the rounds overlap. On B the ranking takes 3.2 times `impact` with trigger `use` and 7.4 times with both policies.

At 100,000 nodes, run [53074174627](https://github.com/Vdtry-06/origin-trace/actions/runs/53074174627) (AMD EPYC 9V74); the import of influence reports, run [53074186853](https://github.com/Vdtry-06/origin-trace/actions/runs/53074186853), and of in-toto attestations, run [53074198139](https://github.com/Vdtry-06/origin-trace/actions/runs/53074198139) (both Intel Xeon 6975P-C), both the benchmark's n=50,000; and the import of 1,000 failed OpenLineage runs into 100,000 edges, run [53074209481](https://github.com/Vdtry-06/origin-trace/actions/runs/53074209481) (AMD EPYC 9V45):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Coverage | 108 ms | 123 ms | 1.141 | 116 MB → 116 MB |
| Impact | 348 ms | 369 ms | 1.060 | 73.7 MB → 73.7 MB |
| RankGaps, trigger=use | 1.139 s | 1.225 s | 1.076 | 537 MB → 554 MB |
| RankGaps, trigger=influence (both policies) | 2.973 s | 3.150 s | 1.059 | 1.62 GB → 1.66 GB |
| Verify | 4.594 s | 4.623 s | 1.006 | 1.31 GB → 1.31 GB |
| Import, influence reports | 226 ms | 227 ms | 1.006 | 218 MB → 218 MB |
| Import, in-toto attestations | 983 ms | 983 ms | 1.000 | 657 MB → 657 MB |
| ImportNotComplete | 576 ms | 561 ms | 0.973 | 552 MB → 552 MB |

Every round of B was slower than every round of A for RankGaps with trigger `use` (1.215–1.231 s against 1.135–1.167 s) and for Coverage (119–124 ms against 103–116 ms); in the other rows the rounds overlap. The difference for Coverage did not repeat: with 10 rounds each, run [53076957854](https://github.com/Vdtry-06/origin-trace/actions/runs/53076957854) (Intel Xeon Platinum 8573C), it took 126 ms in A and 125 ms in B, and the rounds overlap. On B the ranking takes 3.3 times `impact` with trigger `use` and 8.5 times with both policies. Times are not comparable between the runs, most of which are from different CPUs. The analysis of graphs with measurements, or with artifacts that have several keys, was not measured here, nor was the exact count (`BenchmarkRankGapsExact`).

After these runs, [#192](https://github.com/Vdtry-06/origin-trace/pull/192) changed how `import influence` and `verify` find an artifact. Both were measured again, v0.27.2 (A) and `daffbfc` (B), 3 rounds each: `verify` in run [53085523015](https://github.com/Vdtry-06/origin-trace/actions/runs/53085523015) (AMD EPYC 9V45), the import of influence reports in run [53085520020](https://github.com/Vdtry-06/origin-trace/actions/runs/53085520020) (AMD EPYC 7763):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Verify, 1,000,000 nodes | 29.94 s | 29.94 s | 1.000 | 13.8 GB → 13.8 GB |
| Verify, 100,000 nodes | 2.647 s | 2.636 s | 0.996 | 1.31 GB → 1.31 GB |
| Import, influence reports, n=50,000 | 304 ms | 310 ms | 1.022 | 218 MB → 218 MB |
| Import, influence reports, n=5,000 | 29.9 ms | 29.1 ms | 0.974 | 22.2 MB → 22.2 MB |

For `verify` the rounds overlap at both sizes, so the faster `verify` of the first run at 1,000,000 nodes did not repeat. At n=50,000 every round of the import was slower in B (307–327 ms against 293–305 ms); at n=5,000 the rounds overlap. That difference does not show a cost of the change: in the same run the import as it was before #34, which the benchmark keeps as a copy, was also slower in every round of B (62.72–62.85 s against 60.67–61.00 s, 1.032). The reports name both ends by ID, so a search by version, earlier ID or short digest was not measured. The graphs of `verify` have no influence measurement, so the search for an artifact is not part of its time. The other rows above do not run the changed code and were not measured again.

## impact -format json: each hop encoded once

`impact -format json` at 1,000,000 nodes (density 1.5, no evidence, the graph of [performance.md](../performance.md)) writes 2.52 GB, and its profile showed where the time went: `Report.WriteJSON` took 47% of the CPU and loading the graph 24%, while the analysis itself took 13%. Each finding repeats its whole path in the JSON, and each path was marshalled again for every finding, then indented a second time (`json.MarshalIndent`): the work grew with the size of the output times the cost of encoding.

Paths share their prefixes: the report already holds one node per reached artifact, each pointing to the one it was reached from (#35). The writer now encodes each node's hop once, the first time a path holds it, and copies those bytes for every later finding whose path goes through it; the rest of a finding is written field by field. The output is the same byte for byte: `TestFindingWriterMatchesMarshal` compares it with `json.MarshalIndent` on 3,000 generated findings at two indents, with escaped and invalid UTF-8 text, and the output of `impact` was compared with main on the 1M and 100K graphs and on 108 runs over the repository's example graphs, in both modes.

Sorting the findings used `sort.SliceStable`, which merges in O(n log² n) moves; it now sorts positions with a tie-break on the original position, the same order, and moves each finding once.

Measured on one machine (Intel Xeon @ 2.10 GHz, 2 CPUs, 7.8 GiB, Linux; go1.27.5), alternating, wall-clock time and peak RSS of the process:

| impact -format json, 1M nodes | main (0c873cc) | this change |
|---|---:|---:|
| round 1 | 44.73 s, 3.49 GiB | 25.82 s, 3.43 GiB |
| round 2 | 44.99 s, 3.30 GiB | 29.06 s, 3.41 GiB |
| round 3 | 44.87 s, 3.49 GiB | 27.00 s, 3.45 GiB |

These are three runs each on a shared machine, against an older main; the ratios against main after v0.27.4 are [below](#main-after-v0274-against-faster-impact-and-gap-ranking). Peak memory does not change: it is set by loading the graph (the file, the decoder's copy of it and the decoded graph at once) and by the index, which together hold about twice the decoded graph.

### The index: maps sized up front, topo by position

`lineage.Build` took 7-8 s of that run. Its maps keyed by artifact (the artifacts, the edges out and in, the digests) grew one split at a time and rehashed their entries several times; they are now sized for every artifact. `Index.topo` kept the in-degree of each artifact in a map and read the edges through `Index.Out`, which copies every edge; it now keeps the in-degrees in a slice by position in the sorted IDs, reads each edge's target by index, and sorts positions, which orders as sorting the IDs does. The order is the same.

With both changes and those above, the same graph, alternating on the same machine (slower that hour than in the table above):

| impact -format json, 1M nodes | main (0c873cc) | this branch |
|---|---:|---:|
| round 1 | 49.69 s, 3.48 GiB | 24.13 s, 3.02 GiB |
| round 2 | 48.44 s, 3.48 GiB | 25.89 s, 3.03 GiB |
| round 3 | 49.61 s, 3.48 GiB | 25.70 s, 3.03 GiB |

The output was compared with main: the same bytes for `impact` at 1M, and for `validate`, `coverage`, `stats`, `impact` and `audit` on the example and testdata graphs (407 commands) and on the 100K graph, except `generated_at` in `audit`, which differs between two runs of the same binary.

## main after v0.27.4 against faster impact and gap ranking

The changes of the two sections above and the sparse pass for [#175](https://github.com/Vdtry-06/origin-trace/issues/175), measured together with the perf-compare workflow: main at `7638255` (A) and `508ffb9` (B) in turn, 3 rounds each, 4 CPUs, AMD EPYC 9V45, go1.27.5; medians. At 100,000 nodes, run [53248132730](https://github.com/Vdtry-06/origin-trace/actions/runs/53248132730) ([output](gaps/by-name-100k-sparse.md)):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Impact | 212 ms | 128 ms | 0.606 | 73.7 MB → 84.9 MB |
| RankGaps, trigger=influence (both policies) | 2.09 s | 2.01 s | 0.963 | 1.66 GB → 1.54 GB |
| RankGaps, trigger=use | 774 ms | 775 ms | 1.001 | 554 MB → 497 MB |
| RankGapsExact, lifts=0, exact=all | 1.24 s | 1.20 s | 0.968 | 1.10 GB → 1.04 GB |
| RankGapsExact, lifts=1, exact=all | 14.87 s | 1.84 s | 0.124 | 5.24 GB → 1.38 GB |
| RankGapsExact, lifts=10, exact=8 | 18.89 s | 5.25 s | 0.278 | 7.60 GB → 3.36 GB |
| RankGapsExact, lifts=10, exact=all | 19.62 s | 6.16 s | 0.314 | 8.27 GB → 3.92 GB |
| RankGapsExact, lifts=10, exact=default(4) | 18.76 s | 3.27 s | 0.174 | 6.25 GB → 2.23 GB |
| RankGapsExact, lifts=40, exact=8 | 20.10 s | 5.18 s | 0.258 | 7.61 GB → 3.37 GB |
| RankGapsExact, lifts=40, exact=all | 35.68 s | 20.61 s | 0.578 | 18.4 GB → 12.4 GB |
| RankGapsExact, lifts=40, exact=default(4) | 18.84 s | 3.24 s | 0.172 | 6.26 GB → 2.24 GB |

At 1,000,000 nodes, run [53248135784](https://github.com/Vdtry-06/origin-trace/actions/runs/53248135784):

| Benchmark | A | B | B / A | B/op A → B |
|---|---:|---:|---:|---:|
| Impact | 4.66 s | 2.90 s | 0.623 | 807 MB → 919 MB |
| RankGaps, trigger=influence (both policies) | 35.45 s | 32.22 s | 0.909 | 17.7 GB → 16.2 GB |
| RankGaps, trigger=use | 14.88 s | 12.87 s | 0.865 | 6.11 GB → 5.37 GB |

At 100,000 nodes the first round of A was the slowest of its three in every row, by far with one lift (14.28–37.01 s, against 1.84–1.96 s in B); the medians do not rest on it. There the rounds of `RankGaps` and of lifts=0 overlap: the gap ranking without such a gap is not shown to be faster at that size. In every other row, and in all three at 1,000,000 nodes, every round of B was faster than every round of A. `Impact` allocates 15% more at 100,000 nodes and 14% more at 1,000,000. Part of it is the second slice that sorting by position moves the findings through; the rest was not traced. Since `Impact` gained more than the ranking, the ranking now takes more times `Impact`: on B 6.0 times with trigger `use` and 15.7 with both policies at 100,000 nodes (3.7 and 9.9 on A), 4.4 and 11.1 at 1,000,000 (3.2 and 7.6 on A). On B each further lift with no limit costs about 0.48 s, 3.7 times `Impact`.

**[#175](https://github.com/Vdtry-06/origin-trace/issues/175).** Table scope can add a support edge that points back in the topological order, as the `by_name` gaps of this benchmark do. One such edge sent every chunk of 64 gaps through a pass over the whole graph. The pass now visits the strongly connected components of the support graph in order and repeats only inside a component, and only where a gap's labels reach. This graph shows the gain for edges that point back without closing large cycles; long cycles and chains are [below](#long-cycles-and-chains). `BenchmarkRankGapsExact` above 100,000 nodes was run once, on B, on the development machine (Ryzen 7 6800H, Windows), not in perf-compare: at 1,000,000 nodes 23.4 s with lifts=0, 41.2 s with lifts=1 and 30.6 s with one lift and the default limit (N=0).

**Whole processes.** The Go benchmarks do not cover the JSON writer. Binaries built from the same two commits, on the development machine (Ryzen 7 6800H, 16 threads, Windows, go1.27.5), in turn, 3 rounds; the graphs are those of the benchmarks. The first three rows discard the output; the last writes its 345 MB to a file, and one of its rounds of B took 18 s, which was not explained:

| Command | A, rounds | B, rounds | B / A, medians | Peak memory, medians A → B |
|---|---:|---:|---:|---:|
| `impact -format json`, 100,000 nodes | 2.13, 2.02, 2.09 s | 1.16, 1.35, 1.14 s | 0.56 | 0.31 → 0.29 GiB |
| `impact -format json`, 1,000,000 nodes | 28.95, 28.76, 29.82 s | 16.10, 16.30, 17.50 s | 0.56 | 3.68 → 3.63 GiB |
| `audit -format json`, 100,000 nodes | 4.60, 4.52, 4.49 s | 4.21, 4.41, 4.21 s | 0.93 | 0.98 → 0.96 GiB |
| `audit -format json`, 100,000 nodes, one `by_name` gap as above | 67.31, 68.29, 69.50 s | 7.25, 7.09, 18.10 s | 0.11 | 1.25 → 1.28 GiB |

A and B wrote the same bytes in every case, except `generated_at` in `audit`. The gain of `impact` is smaller in `audit`, which spends most of its time elsewhere.

### Long cycles and chains

The passes take time in the number of artifacts a gap's labels reach, for every chunk of 64 gaps, so on a graph that is one long path or one long cycle they grow with the square of its length. Measured on the development machine (Ryzen 7 6800H, Windows, go1.27.5) on generated graphs where every edge is a gap of influence evidence, one influence policy, N = 0; A is main at `7638255`, B is this change with the last paragraph's fix. The cycle is closed by one table whose version is the last artifact of the chain it starts.

| Graph | A | B | Allocated, A → B |
|---|---:|---:|---:|
| one cycle, 20,000 nodes, medians of 3 rounds in turn | 1.86 s | 2.06 s | 441 → 335 MB |
| one cycle, 40,000 nodes, medians of 3 rounds in turn | 7.12 s | 8.00 s | 1,079 → 676 MB |
| one cycle, 100,000 nodes, one run each, not in turn | 42.8 s | 47.3 s | 4.09 → 1.67 GB |
| one chain, 20,000 nodes, one run | 2.22 s | 1.79 s | 622 → 403 MB |
| one chain, 40,000 nodes, one run | 8.81 s | 7.06 s | 1,855 → 1,008 MB |

So on one large cycle the ranking is about 10% slower than before, with the same output. `impact` on the same chains took 40 and 94 ms in B. At first B was slower still (9.73 s on the cycle of 40,000 nodes, medians as above): it collected and sorted the artifacts a pass touched even when they were most of the graph. When a pass touches more nodes than one eighth of the number of `needs_review` findings (and more than 16), it now visits all those findings.
