"""The training and scoring steps of case study 2.

Train: a least-squares fit of the mean arrival delay per row, weighted by the
number of flights behind it. Everything up to the last division is exact
(fractions), so the order of the rows and the machine cannot change a byte.
How good the models are does not matter to the study. Standard library only.
"""

import csv
import json
import os
from fractions import Fraction

FEATURES = {"plane": ["age", "seats"], "weather": ["wind_speed", "visib", "precip"]}

# The fixed list `score` predicts for: one case per line, both models' inputs.
CASES = [
    {"case": "a", "age": 2, "seats": 180, "wind_speed": 5, "visib": 10, "precip": 0},
    {"case": "b", "age": 12, "seats": 55, "wind_speed": 20, "visib": 3, "precip": "0.1"},
    {"case": "c", "age": 25, "seats": 140, "wind_speed": 12, "visib": 7, "precip": "0.02"},
]


def _solve(a, b):
    """Solve a*x = b exactly (Gauss-Jordan on fractions)."""
    n = len(b)
    m = [row[:] + [v] for row, v in zip(a, b)]
    for c in range(n):
        p = next((r for r in range(c, n) if m[r][c] != 0), None)
        if p is None:
            raise ValueError("the features are linearly dependent: no unique fit")
        m[c], m[p] = m[p], m[c]
        m[c] = [v / m[c][c] for v in m[c]]
        for r in range(n):
            if r != c and m[r][c] != 0:
                k = m[r][c]
                m[r] = [v - k * w for v, w in zip(m[r], m[c])]
    return [row[n] for row in m]


def _text(x):
    return "%.10g" % float(x)


def train(kind, csv_path, model_path):
    """Write the model and return True; on a file without rows write nothing and return False."""
    names = FEATURES[kind]
    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        return False
    size = len(names) + 1
    a = [[Fraction(0)] * size for _ in range(size)]
    b = [Fraction(0)] * size
    for r in rows:
        x = [Fraction(1)] + [Fraction(r[n]) for n in names]
        n_flights, total = Fraction(r["n_flights"]), Fraction(r["sum_arr_delay"])
        for i in range(size):
            b[i] += x[i] * total
            for j in range(size):
                a[i][j] += n_flights * x[i] * x[j]
    beta = _solve(a, b)
    model = {"kind": kind, "rows": len(rows), "intercept": _text(beta[0]),
             "coefficients": {n: _text(v) for n, v in zip(names, beta[1:])}}
    with open(model_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(model, sort_keys=True) + "\n")
    return True


def _predict(model, case):
    return Fraction(model["intercept"]) + sum(
        Fraction(c) * Fraction(case[n]) for n, c in model["coefficients"].items())


def score(plane_path, weather_path, out_path):
    """Write both predictions per case and return True; without both models return False."""
    if not (os.path.exists(plane_path) and os.path.exists(weather_path)):
        return False
    models = []
    for p in (plane_path, weather_path):
        with open(p, encoding="utf-8") as f:
            models.append(json.load(f))
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("case,plane,weather\n")
        for c in CASES:
            f.write("%s,%s,%s\n" % (c["case"], _text(_predict(models[0], c)), _text(_predict(models[1], c))))
    return True
