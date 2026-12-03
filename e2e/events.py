"""Emit the OpenLineage events of the e2e steps no integration reports.

Usage:
  python3 -I e2e/events.py export <pg-namespace> <features.csv> <events.jsonl>
  python3 -I e2e/events.py train <pg-namespace> <features.csv> <model.bin> <events.jsonl>

This is a producer written for the test. Each command appends a START and
a COMPLETE RunEvent to <events.jsonl>:

- export: input shop.analytics.features under <pg-namespace>; output the
  CSV, under the namespace "file" with its absolute path.
- train: inputs the CSV and shop.analytics.stg_orders (read for a sanity
  check); output the model file.

Files carry the originTrace_digest facet from
integrations/python/origin_trace_facet.py, which joins them by content to
the signed predicate. The train step's predicate names the CSV and
shop.analytics.features, not stg_orders: OpenLineage records an input the
signed record does not mention, which coverage reports as a provenance
conflict.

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


def file_dataset(path):
    p = os.path.abspath(path)
    return {"namespace": "file", "name": p, "facets": origin_trace_facet.digest_facets(p, producer=PRODUCER)}


def emit(path, job, inputs, outputs):
    run_id = str(uuid.uuid4())
    with open(path, "a", encoding="utf-8") as f:
        for kind, outs in (("START", []), ("COMPLETE", outputs)):
            ev = {
                "eventType": kind,
                "eventTime": now(),
                "producer": PRODUCER,
                "schemaURL": SCHEMA_URL,
                "run": {"runId": run_id},
                "job": {"namespace": "e2e_steps", "name": job},
                "inputs": inputs,
                "outputs": outs,
            }
            f.write(json.dumps(ev, sort_keys=True) + "\n")


def main(argv):
    if len(argv) == 4 and argv[0] == "export":
        _, ns, csv_path, events = argv
        emit(events, "export_features", [{"namespace": ns, "name": "shop.analytics.features"}], [file_dataset(csv_path)])
        return 0
    if len(argv) == 5 and argv[0] == "train":
        _, ns, csv_path, model, events = argv
        inputs = [file_dataset(csv_path), {"namespace": ns, "name": "shop.analytics.stg_orders"}]
        emit(events, "train", inputs, [file_dataset(model)])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
