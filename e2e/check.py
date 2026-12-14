"""Check the output of the e2e test.

Usage:
  python3 -I e2e/check.py chain <dir> --model affected|needs_review|not-reached [--same-name] [--report-only]
  python3 -I e2e/check.py names <dir>
  python3 -I e2e/check.py tampered <dir>
  python3 -I e2e/check.py version <dir>
  python3 -I e2e/check.py duplicate <dir>

chain prints, for each link of landing.orders -> raw.orders -> stg_orders
-> features -> features.csv -> model, the artifacts the graph holds and
what the event on landing.orders makes of them, then exit codes and
warnings. It fails unless imports, verify and coverage exit 0, impact and
audit exit 3, the model is as --model says, and the train step's extra
input (stg_orders -> model) is a provenance conflict. --same-name also
wants datasets_same_name_different_namespace among the audit's gaps on the
event's paths, with its limitation.

chain and version also compare <dir> (OpenLineage imported first) with
<dir>/intoto-first (the attestation first): the same kinds, the same
coverage counts, the same impact result for each artifact and the same exit
codes (#56). Since graph format v1, IDs do not depend on the order either;
artifacts are still matched by digest, else by ID.

The graph is read in format origin-trace/v1: an artifact has digests (by
algorithm), the series it is a version of, and the names other records
know it by.

The other commands check one case each; see e2e/cases.sh. Every command
prints what it saw, and exits 1 on a problem (unless --report-only).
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


def names_of(a):
    """The names an artifact goes by: ID, name, the series it is a version
    of (and series@version), and the names records know it by."""
    out = [a["id"], a.get("name", "")]
    for m in a.get("series", []):
        out.append(m["series"])
        if m.get("version"):
            out.append(m["series"] + "@" + m["version"])
    return out + [n["name"] for n in a.get("names", [])]


def dataset_of(a):
    """The dataset an artifact is: the series it is a version of, else its ID."""
    series = a.get("series", [])
    return series[0]["series"] if series else a["id"]


def read(d, name, default=""):
    p = os.path.join(d, name)
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as f:
        return f.read()


def load(d, name):
    return json.loads(read(d, name, "{}") or "{}")


def code(d, step):
    s = read(d, step + ".exit").strip()
    return int(s) if s else None


def show_errs(d, *names):
    for f in names:
        text = read(d, f).strip()
        if text:
            print("--- %s\n%s" % (f, text))


def findings(impact):
    out = {}
    for res in impact.get("results", []):
        for f in res.get("findings", []):
            out[f["artifact"]] = f
    return out


def metric(cov, name):
    for m in cov.get("metrics", []):
        if m["name"] == name:
            return m
    return None


def key_of(a):
    digests = a.get("digests", {})
    return min("%s:%s" % kv for kv in digests.items()) if digests else a["id"]


def outcome(d):
    """What one order of import gave, keyed so the two orders compare."""
    arts = load(d, "graph.json").get("artifacts", [])
    keys = {a["id"]: key_of(a) for a in arts}
    kinds = sorted("%s %s%s" % (key_of(a), a.get("kind"), " (assumed)" if a.get("kind_assumed") else "") for a in arts)
    cov = load(d, "coverage.json")
    counts = ["models %s datasets %s" % (cov.get("models"), cov.get("datasets"))]
    counts += ["%s %s/%s" % (m["name"], m["n"], m["total"]) for m in cov.get("metrics", [])]
    status = sorted("%s %s" % (keys.get(i, i), f["status"]) for i, f in findings(load(d, "impact.json")).items())
    exits = ["%s %s" % (s, code(d, s)) for s in ("import-openlineage", "import-intoto", "verify", "coverage", "impact")]
    return {"kinds": kinds, "coverage": counts, "impact": status, "exit codes": exits}


def orders(d):
    """The two orders of import give the same result (#56)."""
    problems = []
    a, b = outcome(d), outcome(os.path.join(d, "intoto-first"))
    for what in a:
        if a[what] == b[what]:
            print("same in both orders of import: %s" % what)
            continue
        problems.append("%s differ between the orders of import" % what)
        print("DIFFERENT %s:\n  OpenLineage first: %s\n  in-toto first:     %s" % (what, a[what], b[what]))
    print("kinds:", "; ".join(a["kinds"]))
    return problems


def chain(d, model_want, same_name):
    problems = []
    arts = load(d, "graph.json").get("artifacts", [])
    found = findings(load(d, "impact.json"))
    print("event:", read(d, "event.txt").strip())
    for label, suffix in LINKS:
        hits = [a for a in arts if any(n.endswith(suffix) for n in names_of(a))]
        if not hits:
            print("  %-15s NOT IN GRAPH" % label)
            problems.append("%s is not in the graph" % label)
        for a in hits:
            st = found.get(a["id"], {}).get("status", "source" if label == "landing.orders" else "not reached")
            print("  %-15s %-70s %s" % (label, a["id"], st))
        if len(hits) > 1 and not same_name:
            problems.append("%s is %d artifacts" % (label, len(hits)))
    models = [a for a in arts if a.get("kind") == "model"]
    for m in models:
        print("  %-15s %-70s %s" % ("model", m["id"], found.get(m["id"], {}).get("status", "not reached")))
    if len(models) != 1:
        problems.append("want 1 model, got %d" % len(models))
    else:
        got = found.get(models[0]["id"], {}).get("status", "not-reached")
        if got != model_want:
            problems.append("the model is %s, want %s" % (got, model_want))

    want = {"import-openlineage": 0, "import-intoto": 0, "verify": 0, "coverage": 0, "impact": 3, "audit": 3}
    for step, w in want.items():
        got = code(d, step)
        print("exit %-18s %s (want %d)" % (step, got, w))
        if got != w:
            problems.append("%s exited %s, want %d" % (step, got, w))

    cov = load(d, "coverage.json")
    conflicts = [c["edge"] for c in cov.get("provenance_conflicts", [])]
    print("provenance_conflicts:", conflicts)
    if not any("shop.analytics.stg_orders" in e and e.endswith(models[0]["id"] if models else "?") for e in conflicts):
        problems.append("the train step's unlisted input stg_orders is not a provenance conflict")

    m = metric(cov, "datasets_same_name_different_namespace") or {}
    print("datasets_same_name_different_namespace:", m.get("items"))
    gaps = [g["item"] for g in load(d, "audit.json").get("coverage", {}).get("on_paths", [])
            if g["metric"] == "datasets_same_name_different_namespace"]
    limitation = "also holds under another namespace" in read(d, "audit.md")
    print("  on the event's paths:", gaps, "limitation in audit.md:", limitation)
    if same_name and (not gaps or not limitation):
        problems.append("datasets_same_name_different_namespace is not among the audit's gaps, or no limitation")
    if not same_name and m.get("n", 0) != 0:
        problems.append("unexpected datasets_same_name_different_namespace: %s" % m.get("items"))
    show_errs(d, "predicate.err", "import-openlineage.err", "import-intoto.err", "impact.err", "audit.err")
    return problems + orders(d)


def names(d):
    """Every postgres:// dataset either is a joinable table or has a warning
    saying why not. Other schemes are listed: origin-trace has no rule for
    them."""
    problems = []
    arts = load(d, "graph.json").get("artifacts", [])
    warns = read(d, "import-openlineage.err")
    print("exit import-openlineage", code(d, "import-openlineage"))
    if code(d, "import-openlineage") != 0:
        problems.append("import failed")
    for a in arts:
        aid = dataset_of(a)
        scheme = aid.split("://", 1)[0].lower() if "://" in aid else ""
        if scheme == "postgres":
            why = [w for w in warns.splitlines() if aid in w and "not a table named as OpenLineage names it" in w]
            if why:
                print("  NOT JOINABLE %s\n      %s" % (aid, why[0].split(": not a table named as OpenLineage names it ", 1)[-1]))
            else:
                print("  joinable     %s" % aid)
        elif scheme.startswith("postgres"):
            print("  OTHER SCHEME %s (no warehouse rule; no warning)" % aid)
    for a in arts:
        aid = dataset_of(a)
        if aid.lower().startswith("postgres://") and not aid.startswith("postgres://db.e2e.internal"):
            problems.append("%s: scheme or host not lowercase" % aid)
    # A run of the special_names DAG that reports no output: the integration
    # dropped the table; import must say the run gives no edges.
    for line in read(d, "events-airflow.jsonl").splitlines():
        ev = json.loads(line)
        job = ev.get("job", {}).get("name", "")
        if ev.get("eventType") != "COMPLETE" or not job.startswith("special_names."):
            continue
        if ev.get("outputs"):
            continue
        run = ev["run"]["runId"]
        if "run %s: run has" % run in warns and "0 outputs; no edges" in warns:
            print("  OBSERVED     %s: the integration reported no output table; import warns that the run gives no edges" % job)
        else:
            problems.append("%s reports no output, and import does not warn" % job)
    for want in ("order-items", "price$", "orders.v2", "with space", "ünïcode"):
        if not any(want in dataset_of(a).lower() for a in arts):
            problems.append("no dataset for %r" % want)
    show_errs(d, "import-openlineage.err")
    return problems


def tampered(d):
    print("exit verify", code(d, "verify"))
    print(read(d, "verify.txt").strip())
    return [] if code(d, "verify") == 4 else ["verify exited %s, want 4" % code(d, "verify")]


def version(d):
    problems = []
    impact = load(d, "impact.json")
    found = findings(impact)
    arts = {a["id"]: a for a in load(d, "graph.json").get("artifacts", [])}
    model = [i for i, a in arts.items() if a.get("kind") == "model"]
    csv = [i for i, a in arts.items() if any(n.endswith("features.csv") for n in names_of(a))]
    print("event:", read(d, "event.txt").strip(), "exit impact", code(d, "impact"))
    for i, f in found.items():
        print("  %-12s %s" % (f["status"], i))
    if code(d, "impact") != 3:
        problems.append("impact exited %s, want 3" % code(d, "impact"))
    # The build names v1 by table name, not digest: needs review at most.
    if len(model) != 1 or found.get(model[0], {}).get("status") != "needs_review":
        problems.append("the model, built from version v1 named without a digest, is not needs_review")
    if len(csv) != 1 or found.get(csv[0], {}).get("status") != "needs_review":
        problems.append("features.csv, exported from the table without a version, is not needs_review")
    elif "no version" not in json.dumps(found[csv[0]]):
        problems.append("the needs_review of features.csv does not say the table has no version")
    show_errs(d, "predicate.err", "import-intoto.err", "impact.err")
    return problems + orders(d)


def duplicate(d):
    """Two builds name one file URI with two digests; an OpenLineage run
    reads that URI without a digest. Since format v1 the URI is a place, and
    each content written there is a version of it: nothing is joined by
    name, and an event on the file reaches both."""
    show_errs(d, "import-intoto.err", "import-openlineage.err")
    arts = load(d, "graph.json").get("artifacts", [])
    problems = []
    for step in ("import-intoto", "import-openlineage"):
        if code(d, step) != 0:
            problems.append("%s exited %s, want 0" % (step, code(d, step)))
    place = "file:///data/shared.csv"
    if not any(a["id"] == place and not a.get("digests") for a in arts):
        problems.append("no place %s without a digest" % place)
    versions = [a["id"] for a in arts if a.get("digests") and any(m["series"] == place for m in a.get("series", []))]
    print("versions of %s: %s" % (place, versions))
    if len(versions) != 2:
        problems.append("want the 2 contents as versions of %s, got %s" % (place, versions))
    joined = [a["id"] for a in arts if any(n.get("basis") == "uri" for n in a.get("names", []))]
    if joined:
        problems.append("joined by URI: %s" % joined)
    return problems


def main(argv):
    report_only = "--report-only" in argv
    argv = [a for a in argv if a != "--report-only"]
    if len(argv) >= 2 and argv[0] == "chain" and "--model" in argv:
        i = argv.index("--model")
        problems = chain(argv[1], argv[i + 1], "--same-name" in argv)
    elif len(argv) == 2 and argv[0] in ("names", "tampered", "version", "duplicate"):
        problems = globals()[argv[0]](argv[1])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for p in problems:
        print("PROBLEM:", p)
    print("OK" if not problems else "FAILED")
    return 1 if problems and not report_only else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
