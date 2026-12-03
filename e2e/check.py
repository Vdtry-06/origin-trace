"""Check the output of one e2e/run.sh chain.

Usage: python3 -I e2e/check.py <dir> [--report-only]

Prints, for each link of the chain landing.orders -> raw.orders ->
stg_orders -> features -> features.csv -> model, the artifacts the graph
holds for it and whether the event on landing.orders reaches them; then
the exit codes and warnings. Unless --report-only, exits 1 when the chain
does not meet what the e2e test expects: imports and coverage exit 0,
verify exits 0, impact and audit exit 3, and the model is affected.
Standard library only.
"""

import json
import os
import sys

LINKS = [
    ("landing.orders", "shop.landing.orders"),
    ("raw.orders", "shop.raw.orders"),
    ("stg_orders", "shop.analytics.stg_orders"),
    ("features", "shop.analytics.features"),
    ("features.csv", "features.csv"),
]


def read(d, name, default=""):
    p = os.path.join(d, name)
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as f:
        return f.read()


def code(d, step):
    s = read(d, step + ".exit").strip()
    return int(s) if s else None


def main(argv):
    report_only = "--report-only" in argv
    args = [a for a in argv if a != "--report-only"]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    d = args[0]
    graph = json.loads(read(d, "graph.json", "{}") or "{}")
    arts = graph.get("artifacts", [])
    impact = json.loads(read(d, "impact.json", "{}") or "{}")
    reached = {}
    for res in impact.get("results", []):
        for f in res.get("findings", []):
            reached[f["artifact"]] = f["status"]
    for s in impact.get("sources", []):
        reached.setdefault(s, "source")

    print("event:", read(d, "event.txt").strip())
    problems = []
    for label, suffix in LINKS:
        found = [a for a in arts if (a.get("name") or a.get("id", "")).endswith(suffix)]
        if not found:
            print("  %-15s NOT IN GRAPH" % label)
            problems.append("%s is not in the graph" % label)
        for a in found:
            print("  %-15s %-60s %s" % (label, a.get("name") or a["id"], reached.get(a["id"], "not reached")))
        if len(found) > 1:
            problems.append("%s is %d artifacts: %s" % (label, len(found), ", ".join(a.get("name") or a["id"] for a in found)))
    models = [a for a in arts if a.get("kind") == "model"]
    for m in models:
        print("  %-15s %-60s %s" % ("model", m["id"], reached.get(m["id"], "not reached")))
    if len(models) != 1:
        problems.append("want 1 model, got %d" % len(models))
    elif reached.get(models[0]["id"]) != "affected":
        problems.append("the model is %s, want affected" % reached.get(models[0]["id"], "not reached"))

    want = {"import-openlineage": 0, "import-intoto": 0, "verify": 0, "coverage": 0, "impact": 3, "audit": 3}
    for step, w in want.items():
        got = code(d, step)
        print("exit %-18s %s (want %d)" % (step, got, w))
        if got != w:
            problems.append("%s exited %s, want %d" % (step, got, w))
    for f in ("predicate.err", "import-openlineage.err", "import-intoto.err", "impact.err", "audit.err"):
        text = read(d, f).strip()
        if text:
            print("--- %s\n%s" % (f, text))
    for p in problems:
        print("PROBLEM:", p)
    if problems and not report_only:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
