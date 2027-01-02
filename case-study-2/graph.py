"""Build the graphs of case study 2 from its records, and check them.

Usage: python3 case-study-2/graph.py <origin-trace binary> <records directory>

Both arms are imported into graphs of their own, in a temporary directory, and
checked with `origin-trace verify`. The checks look at the graph only: every
signature valid, every edge the design describes present, no step with one
artifact at both ends. No impact and no audit is run here, so this may run on
the development months (DESIGN.md, "Order of work"). Standard library only.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import records

KEY_ID = "case-study-2026"  # case-study/sign.go
TRUST, GRAPH = "trust-root.json", "lineage-graph.json"


class ToolError(Exception):
    """origin-trace failed, or gave an answer the analysis cannot use."""


class Workspace:
    """A directory with the records of one arm and the graph made from them."""

    def __init__(self, binary, source, arm, path):
        self.binary, self.path = os.path.abspath(binary), path
        self.events = ["events-%s.jsonl" % who for who in records.EVENTS]
        self.attested = records.attestations(arm)
        for name in self.events + self.attested:
            shutil.copyfile(os.path.join(source, name), os.path.join(path, name))
        with open(os.path.join(source, records.PUBLIC_KEY), encoding="utf-8") as f:
            pem = f.read()
        self.write(TRUST, {"keys": [{"keyid": KEY_ID, "algorithm": "ed25519", "status": "trusted",
                                     "public_key_pem": pem}]})
        self.run(["import", "intoto"] + self.attested + ["-into", GRAPH, "-trust", TRUST, "-subject-kind", "model",
                  "-dependency-kind", "dataset"])
        self.run(["import", "openlineage"] + self.events + ["-into", GRAPH])

    def write(self, name, value):
        with open(os.path.join(self.path, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(value, indent=1) + "\n")

    def run(self, args, allowed=(0,)):
        """(exit code, output); allowed=None takes any exit code but that of a wrong command line."""
        r = subprocess.run([self.binary] + args, cwd=self.path, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # One line, because it may end up in a table of the report. Warnings can come before the error.
        lines = r.stderr.decode("utf-8", "replace").strip().splitlines() or ["no message"]
        crashed = [line for line in lines if line.startswith(("panic:", "fatal error:"))]
        why = (crashed + [line for line in lines if line.startswith("error:")] + lines)[0]
        said = "origin-trace %s: exit %d: %s" % (
            " ".join(args[:2 if args[0] == "import" else 1]), r.returncode, why.replace("|", "/"))
        if r.returncode == 2 and not crashed:  # a Go panic exits with 2 as well
            raise RuntimeError("the study uses the tool wrongly: " + said)
        if allowed is not None and r.returncode not in allowed:
            raise ToolError(said)
        return r.returncode, r.stdout.decode("utf-8")

    def graph(self, name=GRAPH):
        with open(os.path.join(self.path, name), encoding="utf-8") as f:
            return json.load(f)

    def verify(self, graph=GRAPH):
        """The exit code of verify. Any other than 0 is a failure (DESIGN.md), so none stops the analysis."""
        return self.run(["verify", "-g", graph, "-trust", TRUST], allowed=None)[0]

    def fill(self, events, name):
        """Import events into a copy of the graph; return the copy's name."""
        source, graph = "fill-%s.jsonl" % name, "graph-%s.json" % name
        with open(os.path.join(self.path, source), "w", encoding="utf-8", newline="\n") as f:
            for ev in events:
                f.write(json.dumps(ev, sort_keys=True) + "\n")
        self.run(["import", "openlineage", source, "-into", GRAPH, "-o", graph])
        return graph


class Broken:
    """Stands for an arm the tool could not import: it has an empty graph, and nothing can be run on it."""

    def __init__(self, error):
        self.error = error

    def run(self, args, allowed=(0,)):
        raise self.error

    def graph(self, name=GRAPH):
        return {"artifacts": [], "edges": []}

    def verify(self, graph=GRAPH):
        return None  # not run

    def fill(self, events, name):
        raise self.error


def left_out(graph):
    return len(graph.get("left_out_edges") or [])


def by_digest(graph):
    """{sha256: artifact ID}."""
    return {a["digests"]["sha256"]: a["id"] for a in graph["artifacts"] if "sha256" in (a.get("digests") or {})}


def check(graph, original, arm):
    """What a graph lacks of the records it was made from, as a list."""
    problems = []
    if left_out(graph):
        problems.append("%d edges are in left_out_edges" % left_out(graph))
    ids = by_digest(graph)
    edges = {(e["from"], e["to"]): e for e in graph["edges"]}
    series = {a["id"]: {s["series"] for s in a.get("series") or []} for a in graph["artifacts"]}
    for day, kind, source, output in records.trainings(original):
        e = edges.get((ids.get(source["sha256"]), ids.get(output["sha256"])))
        if e is None:
            problems.append("%s: no edge for train %s of day %d" % (arm, kind, day))
        elif {ev.get("verification") for ev in e["evidence"]} != {"valid"}:
            problems.append("%s: train %s of day %d has evidence without a valid signature" % (arm, kind, day))
        # Only the attestation can link the weather export to its place: its own record has no digest.
        linked = "file://" + source["path"] in series.get(ids.get(source["sha256"]), ())
        if kind == "weather" and linked != (arm == "main"):
            problems.append("%s: the input of train %s of day %d is %s its place" % (
                arm, kind, day, "linked to" if linked else "not linked to"))
    for name, d in sorted(original["deliveries"].items()):
        if d["sha256"] not in ids:
            problems.append("%s: no artifact has the digest of delivery %s" % (arm, name))
    return problems


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    with open(os.path.join(argv[1], "manifest.json"), encoding="utf-8") as f:
        original = json.load(f)
    problems = []
    for arm in records.ARMS:
        with tempfile.TemporaryDirectory() as tmp:
            w = Workspace(argv[0], argv[1], arm, tmp)
            g = w.graph()
            problems += check(g, original, arm)
            rc = w.verify()
            if rc != 0:
                problems.append("%s: verify exits %d" % (arm, rc))
            print("%s: %d artifacts, %d edges, verify exits %d" % (arm, len(g["artifacts"]), len(g["edges"]), rc))
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
