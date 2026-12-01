#!/usr/bin/env python3
"""Toy ablation that writes an origin-trace influence report.

ILLUSTRATION ONLY. This is not a training-data attribution method and its
numbers say nothing about real artifacts. It shows the shape of a measurement
and of the report origin-trace imports:

  1. train a small model on all training data      -> accuracy acc_with
  2. retrain without the subset standing for the
     dataset under test                            -> accuracy acc_without
  3. score = clamp((acc_with - acc_without) / acc_with, 0, 1)
  4. repeat over --repeats train/test splits (default 5): the report gives the
     mean score and its standard error (sd / sqrt(repeats))

Data: scikit-learn's bundled digits dataset (no download), one train/test
split per repeat (seeds 0..N-1), logistic regression. The "dataset under test" is a subset of the
training data:

  classes:0,1    every training example of digits 0 and 1 (large effect)
  random:0.2     a random 20% of the training data (little effect)

Each --measure FROM TO SUBSET adds one result. FROM and TO are written into
the report as given: artifact IDs or full digests from the target graph.

Usage:
  python ablation.py --measured-at 2026-11-20T09:00:00Z \
      --measure sha256:1d9f0c7a sha256:7a7b7c7d random:0.2 \
      --measure sha256:51c0de77 sha256:2b8a6f40 classes:0,1 > influence-report.json

Requires numpy and scikit-learn (not needed by origin-trace itself).
"""
import argparse
import datetime
import json
import sys

import numpy as np
import sklearn
from sklearn.datasets import load_digits
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

VERSION = "origin-trace/influence-report/v0"
SEED = 0


def accuracy(x_train, y_train, x_test, y_test):
    model = LogisticRegression(max_iter=5000, random_state=SEED)
    model.fit(x_train, y_train)
    return float(model.score(x_test, y_test))


def subset_mask(spec, y_train):
    kind, _, arg = spec.partition(":")
    if kind == "classes":
        classes = {int(c) for c in arg.split(",")}
        return np.isin(y_train, list(classes))
    if kind == "random":
        frac = float(arg)
        if not 0 < frac < 1:
            raise SystemExit(f"random fraction must be in (0,1): {arg}")
        rng = np.random.default_rng(SEED)
        mask = np.zeros(len(y_train), dtype=bool)
        mask[rng.choice(len(y_train), size=int(round(frac * len(y_train))), replace=False)] = True
        return mask
    raise SystemExit(f"unknown subset {spec!r}; use classes:<list> or random:<fraction>")


def measure_once(x, y, spec, seed):
    """One split (seed): relative accuracy drop when the subset is removed."""
    x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=0.3, random_state=seed, stratify=y)
    acc_with = accuracy(x_train, y_train, x_test, y_test)
    mask = subset_mask(spec, y_train)
    acc_without = accuracy(x_train[~mask], y_train[~mask], x_test, y_test)
    return min(max((acc_with - acc_without) / acc_with, 0.0), 1.0), int(mask.sum()), len(y_train)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--measure", nargs=3, action="append", required=True, metavar=("FROM", "TO", "SUBSET"))
    ap.add_argument("--method", default="ablation-retrain")
    ap.add_argument("--measured-at", help="RFC 3339 time to record (default: now, UTC)")
    ap.add_argument("--repeats", type=int, default=5,
                    help="train/test splits to repeat over (seeds 0..N-1); score = mean, stderr = sd / sqrt(N); 1 = no stderr")
    args = ap.parse_args()
    if args.repeats < 1:
        raise SystemExit("--repeats must be >= 1")

    x, y = load_digits(return_X_y=True)
    results = []
    for src, dst, spec in args.measure:
        runs = [measure_once(x, y, spec, seed) for seed in range(args.repeats)]
        scores = np.array([r[0] for r in runs])
        score = float(scores.mean())
        result = {"from": src, "to": dst, "score": round(score, 4)}
        if args.repeats > 1:
            stderr = float(scores.std(ddof=1) / np.sqrt(args.repeats))
            result["stderr"] = round(stderr, 4)
        result["ref"] = (f"ablation.py --subset {spec} --repeats {args.repeats} "
                         f"(sklearn {sklearn.__version__}, seeds 0-{args.repeats - 1})")
        print(f"{src} -> {dst} [{spec}]: removed {runs[0][1]} of {runs[0][2]} examples, "
              f"scores {np.round(scores, 4).tolist()}, mean {score:.4f}"
              + (f", stderr {result['stderr']:.4f}" if "stderr" in result else ""), file=sys.stderr)
        results.append(result)

    measured_at = args.measured_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {"version": VERSION, "method": args.method, "measured_at": measured_at, "results": results}
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    print("note: toy ablation on scikit-learn digits; an illustration, not an attribution method", file=sys.stderr)


if __name__ == "__main__":
    main()
