"""Check the records of the original run against the table in DESIGN.md.

Usage: python3 case-study-2/check_events.py <directory of the original run>

It reads events only, runs no analysis and is not part of the ground truth.
Every run that writes something must have exactly the inputs and the output
the pipeline has, the digest facet must be on exactly the files the design
says, and no run may have one dataset at both ends: origin-trace would keep
such a step in left_out_edges, and the audit would then rank no gap. Every run
must complete once and not fail, every table must be in the database of
CS2_PG_HOST, and every digest must be the one manifest.json has for that file
at that step. The runs of producer.py must be the ones manifest.json names.
Exit 1 if anything differs. Standard library only.
"""

import collections
import json
import os
import sys

FACET = "originTrace_digest"
ARCHIVE = "nycflights13-0.0.3.tar.gz"
DATABASE = "db:"  # stands for the namespace of the study's database


def _file(name, digest=True):
    return (name, digest)


def _table(name):
    return (DATABASE + "shop." + name, False)


def expected():
    """Counter of (inputs, output); an end is (name, has a digest facet)."""
    runs = []
    for f in ("flights", "planes", "weather", "flights"):
        runs.append(([_file(ARCHIVE)], _file("inbox/%s.csv" % f)))
    for f, digest in (("flights", True), ("planes", True), ("weather", False), ("exclusions", True),
                      ("flights", False)):
        runs.append(([_file("inbox/%s.csv" % f, digest)], _table("landing." + f)))
    for _ in (1, 2):
        for t in ("flights", "exclusions", "planes", "weather"):
            runs.append(([_table("landing." + t)], _table("raw." + t)))
        runs.append(([_table("raw.flights"), _table("raw.exclusions")], _table("analytics.stg_flights")))
        for k in ("plane", "weather"):
            features = "analytics.%s_features" % k
            runs.append(([_table("raw.%ss" % k if k == "plane" else "raw.weather"),
                          _table("analytics.stg_flights")], _table(features)))
            runs.append(([_table(features)], _file("exports/%s_features.csv" % k, k == "plane")))
        runs.append(([_file("models/plane.model"), _file("models/weather.model")], _file("scores/scores.csv")))
    return collections.Counter((frozenset(i), o) for i, o in runs)


def _end(dataset, work, database):
    namespace, name = dataset["namespace"], dataset["name"]
    if namespace == "file" and name.startswith(work + "/"):
        name = name[len(work) + 1:]
    elif namespace == database:
        name = DATABASE + name
    else:
        name = "%s %s" % (namespace, name)  # matches nothing expected
    return (name, FACET in (dataset.get("facets") or {}))


def step_digests(manifest):
    """{run ID: {file name: sha256}} for the steps of a manifest that have a record."""
    out = {}
    for s in manifest["steps"]:
        if s["run_id"]:
            if s["run_id"] in out:
                raise ValueError("two steps of the manifest have the run ID %s" % s["run_id"])
            out[s["run_id"]] = {(e.get("path") or e["unit"]).split("/")[-1]: e["sha256"]
                                for e in s["inputs"] + s["outputs"]}
    return out


def check(events, work, database, digests):
    """Return the list of problems, empty if the records are as designed.

    database is the namespace of the tables; digests is from step_digests.
    """
    problems, seen = [], collections.Counter()
    runs, kinds = collections.OrderedDict(), collections.OrderedDict()
    # Import merges the events of a run, so an input named only in START counts too.
    for ev in events:
        ends = runs.setdefault(ev["run"]["runId"], (set(), set()))
        ends[0].update(_end(d, work, database) for d in ev.get("inputs") or [])
        ends[1].update(_end(d, work, database) for d in ev.get("outputs") or [])
        kinds.setdefault(ev["run"]["runId"], collections.Counter())[ev["eventType"]] += 1
        for d in (ev.get("inputs") or []) + (ev.get("outputs") or []):
            facets = d.get("facets") or {}
            if FACET not in facets:
                continue
            got = facets[FACET].get("sha256") if isinstance(facets[FACET], dict) else None
            want = digests.get(ev["run"]["runId"], {}).get(d["name"].split("/")[-1])
            if want is None or got != want:
                problems.append("run %s gives %s the digest %s, the manifest has %s" % (
                    ev["run"]["runId"], d["name"], got, want))
    for run_id, kind in kinds.items():
        if kind["COMPLETE"] != 1 or set(kind) - {"START", "RUNNING", "COMPLETE"}:
            problems.append("run %s did not complete once: %s" % (run_id, dict(kind)))
    for run_id, (inputs, outputs) in runs.items():
        both = {n for n, _ in inputs} & {n for n, _ in outputs}
        if both:
            problems.append("run %s has %s at both ends" % (run_id, sorted(both)))
        if inputs and not outputs:
            problems.append("run %s has inputs and no output: %s" % (run_id, sorted(inputs)))
        if len(outputs) > 1:
            problems.append("run %s writes more than one dataset: %s" % (run_id, sorted(outputs)))
        for o in outputs:
            seen[(frozenset(inputs), o)] += 1
    want = expected()
    for what, diff in (("missing", want - seen), ("not expected", seen - want)):
        for (inputs, output), n in sorted(diff.items(), key=str):
            problems.append("%s (%d): %s -> %s" % (what, n, sorted(inputs), output))
    return problems


def check_producer_runs(events, digests):
    """The runs of producer.py and the steps of the manifest that have a record must be the same."""
    recorded = {ev["run"]["runId"] for ev in events}
    return (["run %s is in no step of the manifest" % r for r in sorted(recorded - set(digests))]
            + ["run %s of the manifest has no event" % r for r in sorted(set(digests) - recorded)])


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    by = {}
    for who in ("producer", "airflow", "dbt"):
        with open(os.path.join(argv[0], "events-%s.jsonl" % who), encoding="utf-8") as f:
            by[who] = [json.loads(line) for line in f if line.strip()]
    events = by["producer"] + by["airflow"] + by["dbt"]
    with open(os.path.join(argv[0], "manifest.json"), encoding="utf-8") as f:
        try:
            digests = step_digests(json.load(f))
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
    problems = check(events, os.environ.get("CS2_WORK", "/tmp/cs2"),
                     "postgres://%s:5432" % os.environ["CS2_PG_HOST"], digests)
    problems += check_producer_runs(by["producer"], digests)
    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print("records: %d events, as designed" % len(events))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
