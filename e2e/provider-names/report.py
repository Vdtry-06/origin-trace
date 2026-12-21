"""Print what each case of e2e/provider-names reported, as Markdown.

Usage: python3 -I e2e/provider-names/report.py <variant> <out dir>

It records and does not judge: it fails only when a case has no COMPLETE
event of its task. Standard library only.
"""

import json
import pathlib
import sys

CASES = {
    "lowercase": "raw.orders",
    "quoted_schema": '"Sales"."Orders"',
    "unquoted_mixed": "Raw.Orders_Unquoted",
    "quoted_table": 'raw."Orders" (no raw.orders)',
    "twins": 'raw."Orders" (raw.orders exists too)',
}


def datasets(items):
    if not items:
        return "none"
    out = []
    for d in items:
        schema = d.get("facets", {}).get("schema")
        cols = "no schema facet"
        if schema:
            cols = "schema facet: " + ", ".join(f["name"] for f in schema["fields"])
        out.append("`%s` (%s)" % (d["name"], cols))
    return "; ".join(out)


def main(argv):
    variant, out = argv[0], pathlib.Path(argv[1])
    print("### %s\n" % variant)
    print("| Target in the SQL | Rows written | Inputs | Outputs | Lines about a table not found |")
    print("|---|---|---|---|---|")
    ok = True
    for case, target in CASES.items():
        d = out / case
        events = [json.loads(x) for x in (d / "events.jsonl").read_text("utf-8").splitlines() if x]
        done = [e for e in events if e["eventType"] == "COMPLETE" and e["job"]["name"] == "names_%s.load" % case]
        if len(done) != 1:
            print("%s: %d COMPLETE events" % (case, len(done)), file=sys.stderr)
            ok = False
            continue
        rows = ", ".join("`%s` %s" % tuple(x.rsplit("|", 1)) for x in (d / "rows.txt").read_text("utf-8").splitlines())
        log = (d / "airflow.log").read_text("utf-8", "replace").splitlines()
        for f in out.glob("airflow-logs/**/dag_id=names_%s/**/*.log" % case):
            log += f.read_text("utf-8", "replace").splitlines()
        found = [x for x in log if "could not find table" in x.lower()]
        print("| `%s` | %s | %s | %s | %d |" % (
            target, rows, datasets(done[0].get("inputs")), datasets(done[0].get("outputs")), len(found)))
        for x in found:
            print("%s: %s" % (case, x), file=sys.stderr)
        for x in log:
            if "openlineage" in x.lower() and "warn" in x.lower() and x not in found:
                print("%s, other warning: %s" % (case, x[:300]), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
