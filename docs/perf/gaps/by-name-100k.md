# perf-compare: BenchmarkRankGapsExact with by-name copies, 100,000 nodes

```
cpu: AMD EPYC 7763 64-Core Processor
cpus: 4
memory_gib: 15.6
go: go version go1.27.5 linux/amd64
binary_a: /home/runner/work/_temp/a.test: go1.27.5
binary_b: /home/runner/work/_temp/b.test: go1.27.5
kernel: Linux 7.0.0-1020-azure
runner: ubuntu24 20261129.29.1
run: 52270601132, 2026-12-28T09:55:54Z
benchmarks: BenchmarkImpact,BenchmarkRankGapsExact
sizes: 100000
rounds: 3 per ref, in turn: a b a b ...
package: ./pkg/perf
```

A = `b62448460528b3ead5d159071cadc537747ec7e2` (b62448460528), B = `327ce33ca00ec4aa538e816bad9621aa5114e976` (327ce33ca00e). Medians of every round; each round's time in seconds after it.

| Benchmark | A median | B median | B / A | A rounds (s) | B rounds (s) | A B/op | B B/op | A allocs/op | B allocs/op |
|---|---|---|---|---|---|---|---|---|---|
| BenchmarkImpact/nodes=100000 | 0.371 s | 0.351 s | 0.945 | 0.372, 0.371, 0.351 | 0.351, 0.337, 0.406 | 73659272 | 73659272 | 201102 | 201102 |
| BenchmarkRankGapsExact/nodes=100000/lifts=0/exact=all | 1.841 s | 1.893 s | 1.028 | 1.809, 1.942, 1.841 | 1.893, 1.794, 1.934 | 1051285608 | 1085102880 | 6817570 | 6817577 |
| BenchmarkRankGapsExact/nodes=100000/lifts=1/exact=all | 51.218 s | 47.974 s | 0.937 | 51.218, 46.238, 55.874 | 47.974, 39.361, 52.305 | 5171675664 | 5205158040 | 8653128 | 8653115 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=8 | 59.489 s | 54.577 s | 0.917 | 59.489, 59.592, 59.462 | 60.924, 50.169, 54.577 | 7413390632 | 7446196424 | 20464041 | 20464001 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=all | 58.556 s | 52.494 s | 0.896 | 57.222, 65.021, 58.556 | 52.494, 46.207, 57.191 | 8052004056 | 8085516048 | 23836229 | 23836206 |
| BenchmarkRankGapsExact/nodes=100000/lifts=10/exact=default(4) | 59.620 s | 56.082 s | 0.941 | 59.620, 55.310, 59.711 | 62.006, 56.082, 53.530 | 6134543736 | 6168493736 | 13719684 | 13719681 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=8 | 60.298 s | 63.586 s | 1.055 | 57.026, 60.298, 68.969 | 63.586, 69.377, 59.359 | 7426532392 | 7459523512 | 20524373 | 20524326 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=all | 85.127 s | 94.155 s | 1.106 | 85.127, 76.482, 97.491 | 94.155, 94.647, 85.677 | 17671319176 | 17706765560 | 74621891 | 74621888 |
| BenchmarkRankGapsExact/nodes=100000/lifts=40/exact=default(4) | 53.796 s | 53.119 s | 0.987 | 53.796, 43.459, 58.409 | 53.119, 63.812, 52.417 | 6145074624 | 6178960776 | 13762146 | 13762147 |
