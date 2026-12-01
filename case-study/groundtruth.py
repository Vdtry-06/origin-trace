"""Ground truth: re-run the whole pipeline without each source, k seeds.

For every seed s, the baseline and one re-run per withdrawn source. For each
derived artifact Y:
  d[S][Y][s] = change between baseline seed s and the re-run without S, seed s
  e[Y][s]    = change between baseline seeds s and s+1 (mod k), same data
Changes are prediction disagreement on the fixed 10,000-image test set for
models, and the share of rows that change for datasets (where e = 0).
Artifacts not downstream of S must come out with d = 0: a determinism check.
"""
import time

import pipeline as pl


def changes(a, b, test_x):
    out = {}
    for k in pl.DATASETS:
        out[k] = pl.dataset_change(a[k], b[k])
    pa, pb = pl.predictions(a, test_x), pl.predictions(b, test_x)
    for k in pl.MODELS:
        out[k] = pl.disagreement(pa[k], pb[k])
    return out


def run(src, test, k, sources, progress=print):
    t = time.perf_counter()
    test_x, test_y = test
    base = []
    acc = {m: [] for m in pl.MODELS}
    d = {s: {y: [] for y in pl.DERIVED} for s in sources}
    for seed in range(k):
        b = pl.run(src, seed)
        base.append(b)
        for m, v in pl.accuracy(b, test).items():
            acc[m].append(v)
        for s in sources:
            ch = changes(b, pl.run(src, seed, exclude=s), test_x)
            for y in pl.DERIVED:
                d[s][y].append(round(ch[y], 6))
        progress(f'  ground truth: seed {seed + 1}/{k} done ({time.perf_counter() - t:.0f}s)')
    e = {y: [] for y in pl.DERIVED}
    for seed in range(k):
        ch = changes(base[seed], base[(seed + 1) % k], test_x)
        for y in pl.DERIVED:
            e[y].append(round(ch[y], 6))
    return {'k': k, 'test_size': int(len(test_y)), 'd': d, 'e': e, 'accuracy': acc}, time.perf_counter() - t
