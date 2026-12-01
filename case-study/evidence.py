"""Cheap evidence: a local ablation for every edge, one seed.

For an edge X -> Y produced by step s: re-run only step s with X withdrawn
(all other inputs from the seed-0 baseline) and compare its output with the
baseline Y on the small evidence set E:

  models    d = share of E predictions that change
            n = the step's own seed noise: step s re-run with seed 1, same inputs
            score = max(0, d - n), stderr = sqrt(d(1-d)/|E| + n(1-n)/|E|)
            (sampling error on E only; seed-to-seed variance is not in it)
  datasets  score = share of rows that change, stderr = 0 (deterministic)
  required  if the step cannot run without X, score = 1, stderr = 0
"""
import math
import time

import pipeline as pl

METHOD = 'ablation-local-1seed'


def measure(base0, evidence_x):
    """Returns ({edge: record}, seconds). base0 is the seed-0 baseline run."""
    t = time.perf_counter()
    noise = {}
    for step, inputs, output in pl.STEPS:
        if output in pl.DATASETS or step in pl.DETERMINISTIC:
            noise[step] = 0.0
            continue
        again = pl.compute(step, base0, seed=1)
        noise[step] = pl.disagreement(pl.predict(pl.model_of(base0[output]), evidence_x),
                                      pl.predict(pl.model_of(again), evidence_x))
    out = {}
    n_e = len(evidence_x)
    for step, inputs, output in pl.STEPS:
        for x in inputs:
            art = dict(base0)
            art[x] = None
            result = pl.compute(step, art, seed=0)
            rec = {'from': x, 'to': output, 'step': step}
            if result is None:
                rec.update(score=1.0, stderr=0.0, d=1.0, n=0.0, note='required input: the step cannot run without it')
            elif output in pl.DATASETS:
                d = pl.dataset_change(base0[output], result)
                rec.update(score=round(d, 4), stderr=0.0, d=round(d, 6), n=0.0, note='share of rows that change')
            else:
                p = pl.predict(pl.model_of(base0[output]), evidence_x)
                q = pl.predict(pl.model_of(result), evidence_x)
                d, n = pl.disagreement(p, q), noise[step]
                se = math.sqrt(d * (1 - d) / n_e + n * (1 - n) / n_e)
                rec.update(score=round(max(0.0, d - n), 4), stderr=round(se, 4), d=round(d, 6), n=round(n, 6),
                           note='prediction change on E minus the step seed noise')
            out[f'{x}->{output}'] = rec
    return out, time.perf_counter() - t
