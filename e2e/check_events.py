"""Summarize OpenLineage events written by the file transport.

Usage: python -I e2e/check_events.py <events.jsonl>... [--require-postgres]

Prints each event's type, job and the namespace/name of its inputs and
outputs. With --require-postgres, exits 1 unless at least one COMPLETE
RunEvent has a postgres:// input and output. Standard library only.
"""

import json
import sys


def events(paths):
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    yield p, n, json.loads(line)
                except json.JSONDecodeError as e:
                    print("%s:%d: not JSON: %s" % (p, n, e), file=sys.stderr)


def names(datasets):
    return ["%s/%s" % (d.get("namespace"), d.get("name")) for d in datasets or []]


def main(argv):
    require = "--require-postgres" in argv
    paths = [a for a in argv if a != "--require-postgres"]
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    total = ok = 0
    for p, n, ev in events(paths):
        total += 1
        job = ev.get("job") or {}
        ins, outs = names(ev.get("inputs")), names(ev.get("outputs"))
        print("%s:%d %s %s/%s in=%s out=%s" % (p, n, ev.get("eventType"), job.get("namespace"), job.get("name"), ins, outs))
        if ev.get("eventType") == "COMPLETE" and any(x.startswith("postgres://") for x in ins) and any(x.startswith("postgres://") for x in outs):
            ok += 1
    print("events: %d; COMPLETE with postgres input and output: %d" % (total, ok))
    if require and ok == 0:
        print("no COMPLETE RunEvent with postgres input and output", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
