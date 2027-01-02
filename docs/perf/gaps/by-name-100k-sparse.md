# perf-compare: impact and gap ranking before and after the sparse pass, 100,000 nodes

```
cpu: AMD EPYC 9V45 96-Core Processor
cpus: 4
memory_gib: 15.6
go: go version go1.27.5 linux/amd64
binary_a: /home/runner/work/_temp/a.test: go1.27.5
binary_b: /home/runner/work/_temp/b.test: go1.27.5
kernel: Linux 7.0.0-1020-azure
runner: ubuntu24 20261129.29.1
run: 53248132730, 2027-01-02T04:27:45Z
benchmarks: BenchmarkImpact,BenchmarkRankGaps,BenchmarkRankGapsExact
sizes: 100000
rounds: 3 per ref, in turn: a b a b ...
package: ./pkg/perf
```

A = `7638255a8d66f9ae5db87137594f69417e0e66ec` (7638255a8d66), B = `508ffb9f0524c79e8d908bbb646a7eff07b93995` (508ffb9f0524). Medians of every round; each round's time in seconds after it.

| Benchmark | A median | B median | B / A | A rounds (s) | B rounds (s) | A B/op | B B/op | A allocs/op | B allocs/op |
|---|---|---|---|---|---|---|---|---|---|
| BenchmarkImpact/nodes=100000 | 0.212 s | 0.128 s | 0.606 | 0.285, 0.212, 0.209 | 0.126, 0.136, 0.128 | 73659976 | 84863376 | 201110 | 201109 |
| BenchmarkRankGaps/trigger=influence/nodes=100000 | 2.092 s | 2.014 s | 0.963 | 2.494, 2.092, 2.020 | 2.014, 1.995, 2.028 | 1655786496 | 1541391992 | 11201065 | 10895043 |
| BenchmarkRankGaps/trigger=use/nodes=100000 | 0.774 s | 0.775 s | 1.001 | 0.987, 0.774, 0.749 | 0.776, 0.751, 0.775 | 554153240 | 496948096 | 4182955 | 4029940 |
| BenchmarkRankGapsExact/nodes=100000/lifts=0/exact=all | 1.238 s | 1.199 s | 0.968 | 1.559, 1.238, 1.205 | 1.308, 1.166, 1.199 | 1101789560 | 1044444328 | 7018122 | 6865104 |
| BenchmarkRankGapsExact/nodes=100000/lifts=1/exact=all | 14.869 s | 1.839 s | 0.124 | 37.005, 14.284, 14.869 | 1.958, 1.839, 1.839 | 5238436048 | 1381116296 | 9054235 | 8798959 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=8 | 18.894 s | 5.247 s | 0.278 | 27.650, 18.618, 18.894 | 5.302, 5.067, 5.247 | 7596994496 | 3360319136 | 22269441 | 20942783 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=all | 19.624 s | 6.158 s | 0.314 | 27.733, 19.624, 19.420 | 6.300, 5.911, 6.158 | 8267704864 | 3923121312 | 26042814 | 24410068 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=default(4) | 18.755 s | 3.266 s | 0.174 | 25.634, 18.755, 17.940 | 3.429, 3.115, 3.266 | 6252045128 | 2231291416 | 14722688 | 14008225 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=8 | 20.097 s | 5.176 s | 0.258 | 33.179, 20.097, 20.032 | 5.185, 5.061, 5.176 | 7610984760 | 3369703024 | 22331422 | 21003653 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=all | 35.676 s | 20.610 s | 0.578 | 37.963, 35.676, 35.632 | 20.712, 19.624, 20.610 | 18386172584 | 12416978408 | 82853880 | 76624773 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=default(4) | 18.835 s | 3.241 s | 0.172 | 23.773, 18.835, 15.726 | 3.241, 3.291, 3.207 | 6262729400 | 2238598552 | 14766058 | 14051003 |
