"""The e2e "training" step: read features.csv, write model.bin.

Usage: python3 -I e2e/train.py <features.csv> <model.bin>

Not a real model: it averages the feature columns, which is enough for the
test, since only the file's bytes and the lineage around them matter.
Standard library only.
"""

import csv
import json
import sys


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[0], newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        print("%s has no rows" % argv[0], file=sys.stderr)
        return 1
    model = {
        "kind": "mean-baseline",
        "rows": len(rows),
        "mean_n_orders": sum(float(r["n_orders"]) for r in rows) / len(rows),
        "mean_total_amount": sum(float(r["total_amount"]) for r in rows) / len(rows),
    }
    with open(argv[1], "w", encoding="utf-8") as f:
        json.dump(model, f, sort_keys=True)
        f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
