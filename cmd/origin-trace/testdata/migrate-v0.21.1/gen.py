# Writes the records of the migrate-equivalence scenarios.
import json, os, sys
root = sys.argv[1]
SCHEMA = "https://openlineage.io/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"

def ds(ns, name, version=None, digest=None):
    d = {"namespace": ns, "name": name}
    f = {}
    if version is not None:
        f["version"] = {"_producer": "p", "_schemaURL": "https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json", "datasetVersion": version}
    if digest is not None:
        f["originTrace_digest"] = {"sha256": digest}
    if f:
        d["facets"] = f
    return d

def run(rid, inputs, outputs):
    job = {"namespace": "jobs", "name": "job-" + rid}
    base = {"run": {"runId": rid}, "job": job, "producer": "https://github.com/Vdtry-06/origin-trace", "schemaURL": SCHEMA}
    start = dict(base, eventType="START", eventTime="2026-12-01T00:00:00Z", inputs=inputs, outputs=[])
    done = dict(base, eventType="COMPLETE", eventTime="2026-12-01T01:00:00Z", inputs=inputs, outputs=outputs)
    return [start, done]

def stmt(subject, deps):
    return {"_type": "https://in-toto.io/Statement/v1", "subject": [subject],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": "https://example.com/build", "externalParameters": {}, "resolvedDependencies": deps},
                          "runDetails": {"builder": {"id": "https://example.com/builder"}, "metadata": {"finishedOn": "2026-12-01T02:00:00Z"}}}}

def write(scn, part, name, lines):
    d = os.path.join(root, scn, part)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "w", newline="\n") as f:
        for l in lines:
            f.write(json.dumps(l, sort_keys=True) + "\n")

A, B, E, F = "a" * 64, "b" * 64, "e" * 64, "5" * 64
places = {"file": ("file", "/data/train.csv"), "trailing-slash": ("s3://c/", "y.csv"),
          "leading-slash": ("s3://c", "/y.csv"), "upper-host": ("s3://B", "x.csv")}
for scn, (ns, name) in places.items():
    write(scn, "first", "events.jsonl", run("r1", [ds(ns, name)], [ds("s3://m", "model-1")]))
    write(scn, "second", "events.jsonl", run("r2", [ds(ns, name)], [ds("s3://m", "model-2")]))

# One version in two artifacts: the in-toto content T is ns/T@5 by its
# digest facet (r1), and r2 names ns/T@5 without it.
write("version-in-two", "first", "t.intoto.jsonl", [stmt({"name": "T", "digest": {"sha256": E}}, [{"name": "src", "digest": {"sha256": F}}])])
write("version-in-two", "first", "events.jsonl",
      run("r1", [ds("ns", "T", "5", E)], [ds("s3://o", "x-r1")]) + run("r2", [ds("ns", "T", "5")], [ds("s3://o", "y")]))
write("version-in-two", "second", "events.jsonl", run("r3", [ds("ns", "T", "5")], [ds("s3://o", "z")]))

# Content with a uri: OpenLineage gives s3://d/z.csv a digest; a later run
# names it without one, and a build depends on the content.
write("content-uri", "first", "events.jsonl", run("r1", [ds("s3://d", "z.csv", digest=A)], [ds("s3://m", "model-1")]))
write("content-uri", "second", "events.jsonl", run("r2", [ds("s3://d", "z.csv")], [ds("s3://m", "model-2")]))
write("content-uri", "second", "m3.intoto.jsonl", [stmt({"name": "model-3", "digest": {"sha256": B}}, [{"uri": "s3://d/z.csv", "digest": {"sha256": A}}])])
