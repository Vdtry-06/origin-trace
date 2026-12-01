"""RFC 0001, development set: measure candidate (d) on the case-study pipeline.

    case-study/.venv/Scripts/python case-study/dev/run_d.py     (Windows)
    case-study/.venv/bin/python case-study/dev/run_d.py         (Linux, macOS)

Protocol: docs/rfc/0001-source-conditional-influence.md §7.2, with the
details fixed in case-study/dev/PREDICTIONS.md §0. Writes only raw
measurements to case-study/results/dev-d.json; verdicts and metrics are
computed by evaluate_dev.py (standard library only).

Runs: baselines R0, R1, R2 (whole pipeline, seeds 0-2); for seeds s = 0, 1:
frontier re-runs (one step each, the source's part removed) and attenuation
re-runs (one step each, one input from R_{s+1}). The ground truth is not
re-run. Two checks guard against a changed environment: R0's digests must
equal the committed ones, and every frontier re-run that needs no
propagation must reproduce gt.json d[S][Y][0] exactly on the test set.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))  # case-study/

from common import RESULTS, check_environment, environment, setup_torch, write_json  # noqa: E402

SEEDS = (0, 1)
MODEL_EDGES = [('A', 'A2'), ('A2', 'M'), ('B', 'M'), ('M', 'D'), ('D', 'app')]
SOURCES = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6']


def main():
    check_environment()
    setup_torch()
    import data
    import lineage
    import pipeline as pl

    step_of = {out: step for step, _, out in pl.STEPS}
    t_all = time.perf_counter()
    sources, (ex, _), (tx, _) = data.load()
    src = pl.with_ids(sources)

    def dis(p, q, x):
        mp, mq = pl.model_of(p), pl.model_of(q)
        return pl.disagreement(None if mp is None else pl.predict(mp, x), None if mq is None else pl.predict(mq, x))

    print('baselines R0, R1, R2')
    t = time.perf_counter()
    R = [pl.run(src, s) for s in range(3)]
    baselines_s = time.perf_counter() - t

    ev = json.load(open(os.path.join(RESULTS, 'evidence.json'), encoding='utf-8'))
    gt = json.load(open(os.path.join(RESULTS, 'gt.json'), encoding='utf-8'))
    dig = lineage.digests(R[0])
    digest_mismatch = sorted(k for k in ev['digests'] if ev['digests'][k] != dig.get(k))
    if digest_mismatch:
        sys.exit(f'R0 does not reproduce the committed baseline: {digest_mismatch}')

    t_local = time.perf_counter()
    out = {'seeds': list(SEEDS), 'evidence_set_size': int(len(ex)), 'noise': {}, 'attenuation': {}, 'sources': {}}
    checks = []
    for s in SEEDS:
        base, nxt = R[s], R[s + 1]
        out['noise'][str(s)] = {y: round(dis(base[y], nxt[y], ex), 6) for y in pl.MODELS}
        att = {}
        for x, y in MODEL_EDGES:
            art = dict(base)
            art[x] = nxt[x]
            y2 = pl.compute(step_of[y], art, s)
            dx = dis(base[x], nxt[x], ex)
            dy = dis(base[y], y2, ex)
            att[f'{x}->{y}'] = {'dx': round(dx, 6), 'dy': round(dy, 6), 'a': round(dy / dx, 6) if dx > 0 else None}
        out['attenuation'][str(s)] = att

        for S in SOURCES:
            dep, minus, rec = {S}, dict(base), {}
            minus[S] = None
            for step, inputs, y in pl.STEPS:
                sd = [x for x in inputs if x in dep]
                if not sd:
                    continue
                dep.add(y)
                if y in pl.DATASETS:
                    minus[y] = pl.compute(step, minus, s)
                    rec[y] = {'kind': 'dataset', 'delta': round(pl.dataset_change(base[y], minus[y]), 6)}
                    continue
                direct = [x for x in sd if x in sources or x in pl.DATASETS or rec[x]['kind'] == 'absent']
                prop = [x for x in sd if x not in direct]
                front = 0.0
                if direct:
                    art = dict(base)
                    for x in direct:
                        art[x] = minus[x]
                    y_minus = pl.compute(step, art, s)
                    minus[y] = y_minus
                    if pl.model_of(y_minus) is None:
                        rec[y] = {'kind': 'absent', 'delta': 1.0, 'direct': direct, 'propagated': prop}
                        continue
                    front = dis(base[y], y_minus, ex)
                    if s == 0 and not prop:
                        got = round(dis(base[y], y_minus, tx), 6)
                        want = gt['d'][S][y][0]
                        checks.append({'pair': f'{S}/{y}', 'test_set_change': got, 'gt_seed0': want, 'equal': got == want})
                kind = 'frontier' if not prop else ('mixed' if direct else 'propagated')
                delta = front + sum(att[f'{x}->{y}']['a'] * rec[x]['delta'] for x in prop)
                rec[y] = {'kind': kind, 'direct': direct, 'propagated': prop,
                          'frontier_delta': round(front, 6), 'delta': round(min(1.0, delta), 6)}
            out['sources'].setdefault(S, {})[str(s)] = rec
    local_s = time.perf_counter() - t_local

    out['checks'] = {'r0_digests_match': True, 'frontier_vs_gt': checks}
    out['timing'] = {'baselines_s': round(baselines_s, 1), 'local_s': round(local_s, 1),
                     'total_s': round(time.perf_counter() - t_all, 1)}
    out['environment'] = environment()
    write_json(os.path.join(RESULTS, 'dev-d.json'), out)
    bad = [c for c in checks if not c['equal']]
    print(f"wrote case-study/results/dev-d.json; checks: {len(checks) - len(bad)}/{len(checks)} frontier re-runs equal gt.json; "
          f"timing {out['timing']}")
    if bad:
        sys.exit(f'frontier re-runs differ from gt.json: {bad}')


if __name__ == '__main__':
    main()
