"""Emit the OpenLineage events of the e2e export step.

Usage: python3 -I e2e/export_features.py <pg-namespace> <table> <csv> <events.jsonl>

The workflow first exports <table> to <csv> with psql. This script is the
producer of that step, written for the test (no integration reports a psql
export): it appends a START and a COMPLETE RunEvent to <events.jsonl>, with
the table as input under <pg-namespace>, and the CSV as output under the
namespace "file" with its absolute path, carrying the originTrace_digest
facet from integrations/python/origin_trace_facet.py. The model's signed
predicate names the same file by digest, which is what joins the two.

OpenLineage RunEvent 2-0-2: https://openlineage.io/spec/2-0-2/OpenLineage.json
Naming (file and postgres datasets): https://openlineage.io/docs/spec/naming
Standard library only.
"""

import datetime
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "integrations", "python"))
import origin_trace_facet  # noqa: E402

SCHEMA_URL = "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"
PRODUCER = "https://github.com/Vdtry-06/origin-trace/tree/main/e2e"


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def event(kind, run_id, inputs, outputs):
    return {
        "eventType": kind,
        "eventTime": now(),
        "producer": PRODUCER,
        "schemaURL": SCHEMA_URL,
        "run": {"runId": run_id},
        "job": {"namespace": "e2e_export", "name": "export_features"},
        "inputs": inputs,
        "outputs": outputs,
    }


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    pg_namespace, table, csv_path, events_path = argv
    csv_abs = os.path.abspath(csv_path)
    run_id = str(uuid.uuid4())
    inputs = [{"namespace": pg_namespace, "name": table}]
    facets = origin_trace_facet.digest_facets(csv_abs, producer=PRODUCER)
    outputs = [{"namespace": "file", "name": csv_abs, "facets": facets}]
    with open(events_path, "a", encoding="utf-8") as f:
        for ev in (event("START", run_id, inputs, []), event("COMPLETE", run_id, inputs, outputs)):
            f.write(json.dumps(ev, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
