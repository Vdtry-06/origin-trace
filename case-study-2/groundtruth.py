"""The ground truth of case study 2: which units each withdrawal truly affects.

Usage: python3 case-study-2/groundtruth.py <output directory of run.py>

Reads <dir>/<run>/manifest.json of the seven runs, and nothing else, and
writes <dir>/ground-truth.json. A unit is truly affected by a withdrawal when
its content differs from the original run (or it is no longer produced), or
when its manifest in the original run names a row of the withdrawn delivery
(DESIGN.md, "Ground truth"). Both are reported, with every unit on which they
differ.

Exit 1, and no ground truth, if a run is incomplete or the control differs
from the original. Standard library only, and no module of this study: a test
checks the imports and the files opened.
"""

import json
import os
import sys

TABLES = ["landing.flights", "landing.exclusions", "landing.planes", "landing.weather",
          "raw.flights", "raw.exclusions", "raw.planes", "raw.weather",
          "analytics.stg_flights", "analytics.plane_features", "analytics.weather_features"]
FILES = ["plane_features.csv", "weather_features.csv", "plane.model", "weather.model", "scores.csv"]
UNITS = TABLES + ["day%d/%s" % (d, f) for d in (1, 2) for f in FILES]
WITHDRAWALS = ["F1", "F2", "P", "W", "X"]


class Invalid(Exception):
    """The runs cannot give a ground truth."""


def load(out, run):
    with open(os.path.join(out, run, "manifest.json"), encoding="utf-8") as f:
        m = json.load(f)
    if m.get("run") != run or m.get("complete") is not True:
        raise Invalid("run %s is not complete" % run)
    want = None if run in ("original", "control") else run
    if m.get("withdrawn") != want:
        raise Invalid("run %s says it withdrew %s" % (run, m.get("withdrawn")))
    if sorted(m["units"]) != sorted(UNITS):
        raise Invalid("run %s does not have the 21 units" % run)
    return m


def sha(manifest, unit):
    """The content hash of a unit, or None if the run did not produce it."""
    u = manifest["units"][unit]
    return None if u is None else u["sha256"]


def compute(runs):
    original, control = runs["original"], runs["control"]
    missing = [u for u in UNITS if sha(original, u) is None]
    if missing:
        raise Invalid("the original run did not produce %s" % missing)
    changed = [u for u in UNITS if original["units"][u] != control["units"][u]]
    if changed:
        raise Invalid("the control differs from the original run: %s" % changed)
    result = {"period": original["period"], "units": UNITS, "withdrawals": {}}
    for w in WITHDRAWALS:
        if runs[w]["period"] != original["period"]:
            raise Invalid("run %s is of another period" % w)
        units = {}
        for u in UNITS:
            content = sha(runs[w], u) != sha(original, u)
            names = original["units"][u]["deliveries"].get(w, {}).get("rows", 0) > 0
            units[u] = {"content_changes": content, "names_source": names, "affected": content or names}
        result["withdrawals"][w] = {
            "delivery_sha256": original["deliveries"][w]["sha256"],
            "affected": sum(v["affected"] for v in units.values()),
            "criteria_differ": [u for u in UNITS if units[u]["content_changes"] != units[u]["names_source"]],
            "units": units,
        }
    return result


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out = argv[0]
    try:
        result = compute({r: load(out, r) for r in ["original", "control"] + WITHDRAWALS})
    except (Invalid, OSError, KeyError, ValueError) as e:
        print("no ground truth: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 1
    with open(os.path.join(out, "ground-truth.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(result, indent=1) + "\n")
    for w, r in result["withdrawals"].items():
        print("%-2s truly affected: %2d of %d, criteria differ on %s" % (
            w, r["affected"], len(UNITS), r["criteria_differ"] or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
