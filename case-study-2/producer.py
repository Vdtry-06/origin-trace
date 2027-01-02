"""OpenLineage events of the steps no integration reports (case study 2).

receive, load, export and score each get a START and a COMPLETE RunEvent.
DESIGN.md says which files carry the originTrace_digest facet; the caller
passes digest=False for the others, so the record then names a path only.

OpenLineage RunEvent 2-0-2: https://openlineage.io/spec/2-0-2/OpenLineage.json
Naming (file and postgres datasets): https://openlineage.io/docs/spec/naming
Standard library only, plus the facet helper of this repository.
"""

import datetime
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "integrations", "python"))
import origin_trace_facet  # noqa: E402

SCHEMA_URL = "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"
PRODUCER = "https://github.com/Vdtry-06/origin-trace/tree/main/case-study-2"


def file_dataset(path, digest):
    p = os.path.abspath(path)
    facets = origin_trace_facet.digest_facets(p, producer=PRODUCER) if digest else {}
    return {"namespace": "file", "name": p, "facets": facets}


def table_dataset(namespace, name):
    return {"namespace": namespace, "name": name, "facets": {}}


def emit(path, job, inputs, output):
    """Append the two events of one run, which writes one dataset; return the run ID."""
    run_id = str(uuid.uuid4())
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        for kind, outs in (("START", []), ("COMPLETE", [output])):
            f.write(json.dumps({
                "eventType": kind,
                "eventTime": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
                "producer": PRODUCER,
                "schemaURL": SCHEMA_URL,
                "run": {"runId": run_id},
                "job": {"namespace": "cs2_steps", "name": job},
                "inputs": inputs,
                "outputs": outs,
            }, sort_keys=True) + "\n")
    return run_id
