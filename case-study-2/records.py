"""Sign the training steps and collect the records of case study 2.

Usage: python3 case-study-2/records.py <origin-trace binary> <output directory of run.py> <records directory>

Runs in a second job, after the pipeline. It writes one SLSA predicate per
training step of the original run, twice: with the uri of the input (the main
arm, `predicate slsa -dep`) and without (the no-uri arm, `-dep-file`). Both
arms are signed in one process with one Ed25519 test key, generated in memory
(case-study/sign.go). The records directory then holds everything the analysis
reads: the events, the two sets of attestations, the public key, the manifest
of the original run and the ground truth. It runs no analysis. Standard
library only; signing needs Go.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import manifest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_TYPE = "https://github.com/Vdtry-06/origin-trace/case-study-2/train/v1"
BUILDER = "https://github.com/Vdtry-06/origin-trace/case-study-2/run.py"
STATEMENT = "https://in-toto.io/Statement/v1"
PREDICATE = "https://slsa.dev/provenance/v1"
ARMS = ("main", "no-uri")
EVENTS = ("producer", "airflow", "dbt")
PUBLIC_KEY = "public-key.pem"


def attestations(arm):
    """One file per attestation: evidence names its record by the file."""
    return ["train-%s-day%d-%s.intoto.jsonl" % (arm, day, kind) for day in (1, 2) for kind in ("plane", "weather")]


def trainings(original):
    """The training steps of a manifest: (day, kind, input step entry, output step entry)."""
    found = []
    for s in original["steps"]:
        if s["step"].startswith("train "):
            (source,), (output,) = s["inputs"], s["outputs"]
            if output["sha256"] is None:
                raise ValueError("day %d, %s: the original run wrote no model" % (s["day"], s["step"]))
            found.append((s["day"], s["step"].split()[1], source, output))
    if len(found) != 4:
        raise ValueError("%d training steps, want 4" % len(found))
    return sorted(found, key=lambda t: t[:2])  # the order of attestations()


def statement(binary, files, arm, training):
    """One in-toto Statement about a training step, from the kept files of its day."""
    day, kind, source, output = training
    day_dir = os.path.join(files, "day%d" % day)
    dep = "exports/" + os.path.basename(source["path"])
    model = "models/%s.model" % kind
    # The kept copies must be the files the step read and wrote.
    for name, want in ((dep, source["sha256"]), (model, output["sha256"])):
        got = manifest.file_sha256(os.path.join(day_dir, *name.split("/")))
        if got != want:
            raise ValueError("day %d: the kept %s has sha256 %s, the manifest %s" % (day, name, got, want))
    if arm == "main":
        how = ["-dep", "file://%s=sha256:%s" % (source["path"], source["sha256"])]
    else:
        how = ["-dep-file", dep]
    r = subprocess.run([os.path.abspath(binary), "predicate", "slsa", "-build-type", BUILD_TYPE, "-builder", BUILDER,
                        "-param", "step=train " + kind, "-param", "day=%d" % day] + how,
                       cwd=day_dir, stdout=subprocess.PIPE, check=True)
    return {"_type": STATEMENT, "subject": [{"name": model, "digest": {"sha256": output["sha256"]}}],
            "predicateType": PREDICATE, "predicate": json.loads(r.stdout.decode("utf-8"))}


def sign(statements, records):
    """Sign {arm: [statement]} with one new key; write the envelopes and the public key."""
    with tempfile.TemporaryDirectory() as tmp:
        pairs = []
        for arm, items in statements.items():
            for name, s in zip(attestations(arm), items):
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(json.dumps(s, sort_keys=True, separators=(",", ":")) + "\n")
                pairs.append("%s=%s" % (path, os.path.join(os.path.abspath(records), name)))
        root = os.path.join(tmp, "root.json")
        subprocess.run(["go", "run", "case-study/sign.go", root] + pairs, cwd=REPO, check=True)
        with open(root, encoding="utf-8") as f:
            (key,) = json.load(f)["keys"]
    with open(os.path.join(records, PUBLIC_KEY), "w", encoding="utf-8", newline="\n") as f:
        f.write(key["public_key_pem"])


def collect(binary, out, records):
    original_dir = os.path.join(out, "original")
    with open(os.path.join(original_dir, "manifest.json"), encoding="utf-8") as f:
        original = json.load(f)
    steps = trainings(original)
    os.makedirs(records)
    sign({arm: [statement(binary, os.path.join(original_dir, "files"), arm, t) for t in steps] for arm in ARMS},
         records)
    for who in EVENTS:
        shutil.copyfile(os.path.join(original_dir, "events-%s.jsonl" % who),
                        os.path.join(records, "events-%s.jsonl" % who))
    shutil.copyfile(os.path.join(original_dir, "manifest.json"), os.path.join(records, "manifest.json"))
    shutil.copyfile(os.path.join(out, "ground-truth.json"), os.path.join(records, "ground-truth.json"))


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    collect(*argv)
    print("records: %s" % ", ".join(sorted(os.listdir(argv[2]))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
