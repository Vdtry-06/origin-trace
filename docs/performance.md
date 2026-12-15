# Performance

How long origin-trace takes, and how much memory it uses, on synthetic lineage graphs of 1K to 1M nodes. **These numbers hold only for the shapes and the machine below**; they are not a prediction for other graphs or machines.

## How it was measured

- **Graphs** ([`pkg/perf`](../pkg/perf/gen.go)): node `N0000000` is the source; every later node derives from distinct earlier nodes chosen at random (seeded), on average 1.5 (sparse) or 5 (dense) per node, so the source reaches most of the graph. The first tenth of the nodes are datasets, the rest models; every artifact has a digest; one `use` policy is attached to the source.
- **Evidence**: *none* (edges carry no evidence), or *signed*: each edge carries the `execution` and `integrity` evidence that `import intoto` records for a valid signed attestation, and the DSSE-signed attestations (Ed25519 test key, one per node) are written next to the graph so that `verify` re-checks every one.
- **Operations**, each in its own process: *read + write graph.json* (`origin-perf -roundtrip`: `lineage.Load`, then the indented JSON write `import` does), `validate`, `impact` (`dataset_right_revoked` on the source, JSON output), `coverage` (JSON output), `verify` (signed shapes only), and `import openlineage` into an empty graph (one run per node with inputs, START and COMPLETE, in a Postgres namespace, so no URI join; measured once per size and density, under *none*).
- **Time**: wall-clock time of the process, median of 3 runs. An operation whose first run took longer than 2.0 min ran once, and at 1000000 nodes every operation ran once: the *Runs* column says so, and **those figures are single measurements, not medians**. **Memory**: peak resident set size of the process (`getrusage` `ru_maxrss`), the largest over the runs; Windows does not report it here (*not measured*).
- **Limits**: a run that takes longer than 10.0 min is stopped and recorded as *timeout*; a process the system kills, or that reports `out of memory`, is recorded as *OOM*. Either way the measurement moves on, and the same operation is not tried on a larger graph of the same density and evidence (*not run*): it would need more time and memory still. At 1000000 nodes, when reading and writing the graph hits a limit, the configuration's other operations are not run either. Every run is written to [`perf/runs.csv`](perf/runs.csv) as soon as it ends.

## Machine

- Measured on: WSL2 (Ubuntu 24.04.3 LTS, kernel 5.15.153.1) with 2 vCPUs, a WSL memory limit of 3.8 GiB (not the host's 15.2 GiB of RAM) and 2 GiB of swap; host: AMD Ryzen 7 6800H, Windows 11. Nothing else ran in WSL during the measurement. impact was measured again after #35, and import openlineage after #34, on the same machine and settings; the other operations are from the earlier run (their code did not change). verify below is from before 5968358, which finds each evidence's record by digest: at 100000 nodes, density 1.5, signed, its median went from 405.33 s to 23.40 s in three alternating rounds, and to 6.16 s from e17a279, which checks each record once and the evidence in parallel (from 20.44 s for 5968358 in that measurement), with the same report byte for byte ([perf/notes.md](perf/notes.md#verify-and-the-record-index)); the table was not measured again. import openlineage at 1000000 nodes, density 5, ran out of memory after 7.6 min: the importer reads every event into memory before it builds the graph, and the events and the graph together do not fit in this 3.8 GiB limit. import openlineage at 100000 nodes, density 5 took 4.94, 5.13 and 13.37 s (median 5.13 s); a first measurement the same day took 6.16, 17.5 and 23.8 s. This spread is not explained. Peak RSS of one command on one graph varies by about 40-90 MiB from run to run, so a difference under about 100 MiB between rows is not a measured difference; see [perf/notes.md](perf/notes.md), which also has import intoto and import influence before and after #34
- Process: linux/amd64, 2 logical CPUs, go1.27.4
- **Every *timeout* and *OOM* below is a limit of this configuration** (the CPUs and memory given to the measuring system, and the time limit), not of origin-trace in general. On a machine with more memory, a level marked *OOM* may run, and was not measured.
- **A *timeout* near the memory limit is usually about memory, not a slow algorithm.** The system has swap: when a process nears the memory limit it starts swapping and slows down sharply, so it may hit the time limit before it runs out of memory. Peak RSS of the smaller levels shows how close a level comes to the limit.
- Windows: not measured. Peak RSS is read with `getrusage`, which Windows does not have; the Windows build is tested in CI but its time and memory are not measured here.
- Date: 2026-12-03
- Reproduce: `origin-perf -bin bin/origin-trace -sizes 1000,10000,100000,1000000 -densities 1.5,5 -reps 3 -timeout 10m0s -one-run-after 2m0s -single-run-from 1000000 -seed 1 -hardware ...`

## Results

| Nodes | Edges | Density | Evidence | graph.json | Operation | Runs | Median time | Peak RSS | Status |
|---:|---:|---:|---|---:|---|---|---:|---:|---|
| 1000 | 1497 | 1.5 | none | 249 KiB | read + write graph.json | 3 | 9 ms | 11 MiB | ok |
| 1000 | 1497 | 1.5 | none | 249 KiB | validate | 3 | 14 ms | 14 MiB | ok |
| 1000 | 1497 | 1.5 | none | 249 KiB | coverage | 3 | 19 ms | 15 MiB | ok |
| 1000 | 1497 | 1.5 | none | 249 KiB | import openlineage | 3 | 32 ms | 15 MiB | ok |
| 1000 | 1497 | 1.5 | signed | 1 MiB | read + write graph.json | 3 | 19 ms | 17 MiB | ok |
| 1000 | 1497 | 1.5 | signed | 1 MiB | validate | 3 | 16 ms | 17 MiB | ok |
| 1000 | 1497 | 1.5 | signed | 1 MiB | coverage | 3 | 22 ms | 17 MiB | ok |
| 1000 | 1497 | 1.5 | signed | 1 MiB | verify | 3 | 197 ms | 19 MiB | ok |
| 1000 | 4985 | 5 | none | 542 KiB | read + write graph.json | 3 | 11 ms | 13 MiB | ok |
| 1000 | 4985 | 5 | none | 542 KiB | validate | 3 | 18 ms | 15 MiB | ok |
| 1000 | 4985 | 5 | none | 542 KiB | coverage | 3 | 19 ms | 16 MiB | ok |
| 1000 | 4985 | 5 | none | 542 KiB | import openlineage | 3 | 42 ms | 25 MiB | ok |
| 1000 | 4985 | 5 | signed | 4 MiB | read + write graph.json | 3 | 47 ms | 35 MiB | ok |
| 1000 | 4985 | 5 | signed | 4 MiB | validate | 3 | 37 ms | 25 MiB | ok |
| 1000 | 4985 | 5 | signed | 4 MiB | coverage | 3 | 40 ms | 25 MiB | ok |
| 1000 | 4985 | 5 | signed | 4 MiB | verify | 3 | 659 ms | 30 MiB | ok |
| 10000 | 14988 | 1.5 | none | 2 MiB | read + write graph.json | 3 | 42 ms | 30 MiB | ok |
| 10000 | 14988 | 1.5 | none | 2 MiB | validate | 3 | 71 ms | 29 MiB | ok |
| 10000 | 14988 | 1.5 | none | 2 MiB | coverage | 3 | 68 ms | 31 MiB | ok |
| 10000 | 14988 | 1.5 | none | 2 MiB | import openlineage | 3 | 216 ms | 55 MiB | ok |
| 10000 | 14988 | 1.5 | signed | 12 MiB | read + write graph.json | 3 | 148 ms | 94 MiB | ok |
| 10000 | 14988 | 1.5 | signed | 12 MiB | validate | 3 | 127 ms | 61 MiB | ok |
| 10000 | 14988 | 1.5 | signed | 12 MiB | coverage | 3 | 139 ms | 59 MiB | ok |
| 10000 | 14988 | 1.5 | signed | 12 MiB | verify | 3 | 2.93 s | 93 MiB | ok |
| 10000 | 49985 | 5 | none | 5 MiB | read + write graph.json | 3 | 80 ms | 51 MiB | ok |
| 10000 | 49985 | 5 | none | 5 MiB | validate | 3 | 153 ms | 54 MiB | ok |
| 10000 | 49985 | 5 | none | 5 MiB | coverage | 3 | 153 ms | 66 MiB | ok |
| 10000 | 49985 | 5 | none | 5 MiB | import openlineage | 3 | 422 ms | 131 MiB | ok |
| 10000 | 49985 | 5 | signed | 37 MiB | read + write graph.json | 3 | 420 ms | 305 MiB | ok |
| 10000 | 49985 | 5 | signed | 37 MiB | validate | 3 | 336 ms | 158 MiB | ok |
| 10000 | 49985 | 5 | signed | 37 MiB | coverage | 3 | 358 ms | 161 MiB | ok |
| 10000 | 49985 | 5 | signed | 37 MiB | verify | 3 | 9.64 s | 184 MiB | ok |
| 100000 | 150218 | 1.5 | none | 24 MiB | read + write graph.json | 3 | 367 ms | 212 MiB | ok |
| 100000 | 150218 | 1.5 | none | 24 MiB | validate | 3 | 805 ms | 177 MiB | ok |
| 100000 | 150218 | 1.5 | none | 24 MiB | coverage | 3 | 754 ms | 273 MiB | ok |
| 100000 | 150218 | 1.5 | none | 24 MiB | import openlineage | 3 | 2.72 s | 430 MiB | ok |
| 100000 | 150218 | 1.5 | signed | 121 MiB | read + write graph.json | 3 | 1.59 s | 1016 MiB | ok |
| 100000 | 150218 | 1.5 | signed | 121 MiB | validate | 3 | 1.44 s | 471 MiB | ok |
| 100000 | 150218 | 1.5 | signed | 121 MiB | coverage | 3 | 1.53 s | 477 MiB | ok |
| 100000 | 150218 | 1.5 | signed | 121 MiB | verify | 1 (first run over 2.0 min) | 5.8 min | 886 MiB | ok |
| 100000 | 499985 | 5 | none | 53 MiB | read + write graph.json | 3 | 901 ms | 420 MiB | ok |
| 100000 | 499985 | 5 | none | 53 MiB | validate | 3 | 1.92 s | 445 MiB | ok |
| 100000 | 499985 | 5 | none | 53 MiB | coverage | 3 | 1.98 s | 469 MiB | ok |
| 100000 | 499985 | 5 | none | 53 MiB | import openlineage | 3 | 5.13 s | 1.09 GiB | ok |
| 100000 | 499985 | 5 | signed | 374 MiB | read + write graph.json | 3 | 6.80 s | 2.83 GiB | ok |
| 100000 | 499985 | 5 | signed | 374 MiB | validate | 3 | 4.16 s | 1.41 GiB | ok |
| 100000 | 499985 | 5 | signed | 374 MiB | coverage | 3 | 4.43 s | 1.42 GiB | ok |
| 100000 | 499985 | 5 | signed | 374 MiB | verify | 0 |  | 1.52 GiB | timeout |
| 1000000 | 1499704 | 1.5 | none | 243 MiB | read + write graph.json | 1 (size 1000000: one run) | 20.06 s | 1.56 GiB | ok |
| 1000000 | 1499704 | 1.5 | none | 243 MiB | validate | 1 (size 1000000: one run) | 10.80 s | 1.87 GiB | ok |
| 1000000 | 1499704 | 1.5 | none | 243 MiB | coverage | 1 (size 1000000: one run) | 11.41 s | 2.32 GiB | ok |
| 1000000 | 1499704 | 1.5 | none | 243 MiB | import openlineage | 1 (size 1000000: one run) | 1.2 min | 3.45 GiB | ok |
| 1000000 | 1499704 | 1.5 | signed | 1.18 GiB | read + write graph.json | 0 |  | 3.62 GiB | OOM |
| 1000000 | 1499704 | 1.5 | signed | 1.18 GiB | validate | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 1499704 | 1.5 | signed | 1.18 GiB | coverage | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 1499704 | 1.5 | signed | 1.18 GiB | verify | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 4999985 | 5 | none | 530 MiB | read + write graph.json | 1 (size 1000000: one run) | 38.42 s | 3.42 GiB | ok |
| 1000000 | 4999985 | 5 | none | 530 MiB | validate | 1 (size 1000000: one run) | 43.66 s | 3.53 GiB | ok |
| 1000000 | 4999985 | 5 | none | 530 MiB | coverage | 1 (size 1000000: one run) | 47.65 s | 3.62 GiB | ok |
| 1000000 | 4999985 | 5 | none | 530 MiB | import openlineage | 0 |  | 3.61 GiB | OOM |
| 1000000 | 4999985 | 5 | signed | 3.65 GiB | read + write graph.json | 0 |  | 3.61 GiB | OOM |
| 1000000 | 4999985 | 5 | signed | 3.65 GiB | validate | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 4999985 | 5 | signed | 3.65 GiB | coverage | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 4999985 | 5 | signed | 3.65 GiB | verify | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000 | 1497 | 1.5 | none | 249 KiB | impact | 3 | 34 ms | 15 MiB | ok |
| 1000 | 1497 | 1.5 | signed | 1 MiB | impact | 3 | 66 ms | 17 MiB | ok |
| 1000 | 4985 | 5 | none | 542 KiB | impact | 3 | 32 ms | 15 MiB | ok |
| 1000 | 4985 | 5 | signed | 4 MiB | impact | 3 | 66 ms | 25 MiB | ok |
| 10000 | 14988 | 1.5 | none | 2 MiB | impact | 3 | 257 ms | 33 MiB | ok |
| 10000 | 14988 | 1.5 | signed | 12 MiB | impact | 3 | 343 ms | 61 MiB | ok |
| 10000 | 49985 | 5 | none | 5 MiB | impact | 3 | 326 ms | 50 MiB | ok |
| 10000 | 49985 | 5 | signed | 37 MiB | impact | 3 | 650 ms | 160 MiB | ok |
| 100000 | 150218 | 1.5 | none | 24 MiB | impact | 3 | 2.81 s | 194 MiB | ok |
| 100000 | 150218 | 1.5 | signed | 121 MiB | impact | 3 | 4.39 s | 534 MiB | ok |
| 100000 | 499985 | 5 | none | 53 MiB | impact | 3 | 3.61 s | 446 MiB | ok |
| 100000 | 499985 | 5 | signed | 374 MiB | impact | 3 | 8.05 s | 1.55 GiB | ok |
| 1000000 | 1499704 | 1.5 | none | 243 MiB | impact | 1 (size 1000000: one run) | 41.55 s | 2.53 GiB | ok |
| 1000000 | 1499704 | 1.5 | signed | 1.18 GiB | impact | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |
| 1000000 | 4999985 | 5 | none | 530 MiB | impact | 1 (size 1000000: one run) | 1.7 min | 3.54 GiB | ok |
| 1000000 | 4999985 | 5 | signed | 3.65 GiB | impact | 0 |  |  | not run: read + write graph.json OOM at 1000000 nodes |

## Go benchmarks

The core operations in one process, without the CLI around them (`go test -bench` in [`pkg/perf/bench_test.go`](../pkg/perf/bench_test.go)): *Load* reads `graph.json` and builds the index every command works on, *Resolve* finds an event's target by ID, *Impact* is `dataset_right_revoked` on the source in evidence mode, *Coverage* the whole report, and *Verify* re-verifies every evidence of the signed graph against its attestations. Graphs are those above at density 1.5, seed 1: without evidence, and signed for *Verify*. Time, bytes allocated and allocations are per operation (bytes allocated in total, not peak memory: see the table above for peak RSS); with several runs (`-count`), the median of each. The raw output is in [`perf/bench/`](perf/bench/), one file per machine.

### actions-ubuntu-24.04-main

- Machine: GitHub Actions runner ubuntu-24.04: 4 CPUs (Intel(R) Xeon(R) 6975P-C), 15.3 GiB memory, 3.0 GiB swap; go1.27.5
- Commit: f0a1f3868557f654c810e67456afbcc05cf87472; run 49469451320, 2026-12-15
- Command: OT_BENCH_SIZES=1000000 go test ./pkg/perf -run '^$' -bench . -benchmem -benchtime 1x -count 1
- Added when committed: run by hand (workflow_dispatch) on main after #97, to compare with actions-ubuntu-24.04.txt, which ran before its verify changes on the same runner type. Each operation ran once, so the two runs show no spread.
- CPU (go test): Intel(R) Xeon(R) 6975P-C

| Operation | Nodes | Runs | Time/op | Allocated/op | Allocations/op |
|---|---:|---:|---:|---:|---:|
| Load | 1000000 | 1 | 8.15 s | 4.90 GiB | 21,823,897 |
| Resolve | 1000000 | 1 | 3.5 µs | 16 B | 1 |
| Impact | 1000000 | 1 | 4.63 s | 715 MiB | 2,016,453 |
| Coverage | 1000000 | 1 | 1.49 s | 1.02 GiB | 7,999,610 |
| Verify | 1000000 | 1 | 32.84 s | 12.63 GiB | 67,568,093 |

### actions-ubuntu-24.04

- Machine: GitHub Actions runner ubuntu-24.04: 4 CPUs (Intel(R) Xeon(R) 6975P-C), 15.3 GiB memory, 3.0 GiB swap; go1.27.5
- Commit: 17f737e0d9dd9b73ee1f4c1a0a4af93c20cc97f0; run 49331700493, 2026-12-14
- Command: OT_BENCH_SIZES=1000000 go test ./pkg/perf -run '^$' -bench . -benchmem -benchtime 1x -count 1
- Added when committed: the commit above is the pull request's merge ref (5adfa2e merged with main). With -benchtime 1x each operation ran once, so a fast one such as Resolve is a single call, not an average. This run is from before d52ee85 to e17a279, which made Verify and Load faster; actions-ubuntu-24.04-main.txt is the same benchmarks on main after them.
- CPU (go test): Intel(R) Xeon(R) 6975P-C

| Operation | Nodes | Runs | Time/op | Allocated/op | Allocations/op |
|---|---:|---:|---:|---:|---:|
| Load | 1000000 | 1 | 9.56 s | 4.90 GiB | 21,823,951 |
| Resolve | 1000000 | 1 | 4.4 µs | 16 B | 1 |
| Impact | 1000000 | 1 | 4.88 s | 714 MiB | 2,016,437 |
| Coverage | 1000000 | 1 | 1.70 s | 1.02 GiB | 7,999,610 |
| Verify | 1000000 | 1 | 2.7 min | 20.15 GiB | 139,114,877 |

### wsl

- Machine: WSL2 (kernel 5.15.153.1-microsoft-standard-WSL2) on an AMD Ryzen 7 6800H host: 2 CPUs, 3.8 GiB memory, 2.0 GiB swap; go1.27.5
- Commit: e17a279 (perf/verify-index); 2026-12-14
- Command: go test ./pkg/perf -run '^$' -bench . -benchmem -count 3 (OT_BENCH_SIZES unset: 10000,100000)
- Before the run free -m showed 460 MiB used, 3460 MiB available
- CPU (go test): AMD Ryzen 7 6800H with Radeon Graphics

| Operation | Nodes | Runs | Time/op | Allocated/op | Allocations/op |
|---|---:|---:|---:|---:|---:|
| Load | 10000 | 3 | 63 ms | 47 MiB | 218,392 |
| Load | 100000 | 3 | 765 ms | 467 MiB | 2,183,146 |
| Resolve | 10000 | 3 | 79 ns | 16 B | 1 |
| Resolve | 100000 | 3 | 77 ns | 16 B | 1 |
| Impact | 10000 | 3 | 20 ms | 6 MiB | 20,187 |
| Impact | 100000 | 3 | 335 ms | 65 MiB | 201,099 |
| Coverage | 10000 | 3 | 11 ms | 10 MiB | 80,078 |
| Coverage | 100000 | 3 | 138 ms | 104 MiB | 800,587 |
| Verify | 10000 | 3 | 414 ms | 126 MiB | 674,469 |
| Verify | 100000 | 3 | 4.62 s | 1.20 GiB | 6,758,163 |
