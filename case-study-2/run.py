"""Run the pipeline of case study 2 seven times: original, control, five withdrawals.

Usage: python3 case-study-2/run.py <period> <output directory>

<period> is `dev` (March and April) until the code is frozen; `study` is the
one the design measures. Each run does both days from an empty database. Only
the original writes records, to <out>/original/events-*.jsonl; every run writes
<out>/<run>/manifest.json and keeps a copy of each day's files. The first step
that fails ends everything: a run counts only if every step of both days
succeeds.

Needs psql, CS2_PG_HOST, AIRFLOW_VENV and DBT_VENV (the virtualenvs of the
end-to-end test) and the Airflow settings of the workflow. CS2_WORK is where
the pipeline reads and writes its files (default /tmp/cs2): the records name
these paths. Standard library only.
"""

import json
import os
import shutil
import subprocess
import sys

import data
import manifest
import model
import producer

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.environ.get("CS2_WORK", "/tmp/cs2")
RAW = ["raw.flights", "raw.exclusions", "raw.planes", "raw.weather"]
MODELS = ["analytics.stg_flights", "analytics.plane_features", "analytics.weather_features"]
OUTPUTS = ["exports/plane_features.csv", "exports/weather_features.csv",
           "models/plane.model", "models/weather.model", "scores/scores.csv"]
# The facets left out on purpose (DESIGN.md, "Records").
LOAD_WITHOUT_DIGEST = ("F2", "W")
EXPORT_WITHOUT_DIGEST = ("weather",)


def work(name):
    return os.path.join(WORK, *name.split("/"))


class Run:
    """One run of both days."""

    def __init__(self, name, period, deliveries, out):
        self.name, self.period = name, period
        self.withdrawn = name if name in data.DELIVERIES else None
        self.recording = name == "original"
        self.deliveries = {n: d.withdrawn() if n == self.withdrawn else d for n, d in deliveries.items()}
        self.dir = os.path.join(out, name)
        self.steps, self.units, self.used, self.received = [], {}, {}, {}

    # Records.

    def events(self, who):
        return os.path.join(self.dir, "events-%s.jsonl" % who)

    def record(self, job, inputs, output):
        """Write the events of one step of the study's own producer, in the original run only."""
        return producer.emit(self.events("producer"), job, inputs, output) if self.recording else None

    def table(self, name):
        return producer.table_dataset("postgres://%s:5432" % os.environ["CS2_PG_HOST"], "shop." + name)

    def step(self, day, name, inputs, outputs, run_id=None):
        """Note a finished step: the files it read by hash, and the units it wrote."""
        self.steps.append({
            "day": day, "step": name, "run_id": run_id,
            "inputs": [{"path": p, "sha256": manifest.file_sha256(p)} for p in inputs],
            "outputs": [dict(self.units[u], unit=u) if self.units[u] else {"unit": u, "sha256": None}
                        for u in outputs],
        })

    def note_table(self, table):
        entry, used = manifest.table_entry(table)
        self.used[table] = used
        self.units[table] = dict(entry, deliveries=manifest.summary(used))

    def note_file(self, day, path, used):
        unit = "day%d/%s" % (day, os.path.basename(path))
        if os.path.exists(path):
            self.used[unit] = used
            self.units[unit] = {"sha256": manifest.file_sha256(path), "deliveries": manifest.summary(used)}
        else:
            self.used[unit], self.units[unit] = {}, None
        return unit

    # Steps.

    def receive(self, day, name):
        d = self.deliveries[name]
        path = work("inbox/" + data.DELIVERIES[name][0])
        with open(path, "wb") as f:
            f.write(d.content())
        manifest.keep_delivery(name, d.header, d.rows, os.path.join(self.dir, "delivery.tmp"))
        digest = manifest.file_sha256(path)
        self.received[name] = dict(
            manifest.rows_digest([manifest.row_hash(r) for r in d.rows]), file=path, day=day, sha256=digest)
        run_id = None
        if name != "X":  # copied unchanged from a committed file: one artifact at both ends
            run_id = self.record("receive_" + name, [producer.file_dataset(work(data.ARCHIVE), True)],
                                 producer.file_dataset(path, True))
        self.steps.append({"day": day, "step": "receive " + name, "run_id": run_id,
                           "inputs": [] if name == "X" else [{"path": work(data.ARCHIVE), "sha256": data.SHA256}],
                           "outputs": [{"path": path, "sha256": digest}]})

    def load(self, day, name):
        path = work("inbox/" + data.DELIVERIES[name][0])
        table = "landing." + data.DELIVERIES[name][0][:-len(".csv")]
        manifest.psql("\\copy %s FROM '%s' (FORMAT csv, HEADER, NULL 'NA')" % (table, path))
        run_id = self.record("load_" + name, [producer.file_dataset(path, name not in LOAD_WITHOUT_DIGEST)],
                             self.table(table))
        self.note_table(table)
        self.step(day, "load " + name, [path], [table], run_id)

    def rebuild(self, day):
        env = dict(os.environ)
        env["AIRFLOW_CONN_PG_MAIN"] = "postgres://e2e:e2e@%s:5432/shop" % os.environ["CS2_PG_HOST"]
        if self.recording:
            env["AIRFLOW__OPENLINEAGE__TRANSPORT"] = json.dumps(
                {"type": "file", "log_file_path": self.events("airflow"), "append": True})
        else:
            env["AIRFLOW__OPENLINEAGE__DISABLED"] = "True"
        self.tool(day, "airflow", [os.path.join(os.environ["AIRFLOW_VENV"], "bin", "airflow"),
                                   "dags", "test", "cs2_rebuild"], env)
        for raw in RAW:
            self.note_table(raw)
            # Do not rely on the exit code alone: a rebuild that did not run leaves the rows of the day before.
            if self.units[raw]["sha256"] != manifest.table_sha256(raw.replace("raw.", "landing."))[0]:
                raise RuntimeError("%s is not a copy of its landing table" % raw)
        self.step(day, "airflow rebuild", [], RAW)

    def transform(self, day):
        bin_dir = os.path.join(os.environ["DBT_VENV"], "bin")
        target = os.path.join(self.dir, "dbt-target-day%d" % day)
        env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ["PATH"])
        if self.recording:
            env.update(OPENLINEAGE_NAMESPACE="cs2_dbt", OPENLINEAGE__TRANSPORT__TYPE="file",
                       OPENLINEAGE__TRANSPORT__LOG_FILE_PATH=self.events("dbt"), OPENLINEAGE__TRANSPORT__APPEND="true")
        project = os.path.join(HERE, "dbt")
        self.tool(day, "dbt", [os.path.join(bin_dir, "dbt-ol" if self.recording else "dbt"), "run",
                               "--project-dir", project, "--profiles-dir", project, "--target-path", target], env)
        with open(os.path.join(target, "run_results.json"), encoding="utf-8") as f:
            status = [r["status"] for r in json.load(f)["results"]]
        if status != ["success"] * len(MODELS):
            raise RuntimeError("dbt results: %s" % status)
        for m in MODELS:
            self.note_table(m)
        self.step(day, "dbt run", [], MODELS)

    def tool(self, day, name, command, env):
        log = os.path.join(self.dir, "%s-day%d.log" % (name, day))
        with open(log, "wb") as f:
            rc = subprocess.run(command, env=env, stdout=f, stderr=subprocess.STDOUT).returncode
        if rc != 0:
            raise RuntimeError("%s exited with %d, see %s" % (name, rc, log))

    def export(self, day, kind):
        table = "analytics.%s_features" % kind
        path = work("exports/%s_features.csv" % kind)
        key = "tailnum" if kind == "plane" else "origin, year, month, day, hour"
        manifest.psql("\\copy (SELECT * FROM %s ORDER BY %s) TO '%s' (FORMAT csv, HEADER)" % (table, key, path))
        run_id = self.record("export_" + kind, [self.table(table)],
                             producer.file_dataset(path, kind not in EXPORT_WITHOUT_DIGEST))
        unit = self.note_file(day, path, self.used[table])
        self.step(day, "export " + kind, [], [unit], run_id)

    def train(self, day, kind):
        # No event: a second job signs a predicate for it, from the kept files.
        source, path = work("exports/%s_features.csv" % kind), work("models/%s.model" % kind)
        model.train(kind, source, path)
        unit = self.note_file(day, path, self.used["day%d/%s_features.csv" % (day, kind)])
        self.step(day, "train " + kind, [source], [unit])

    def score(self, day):
        models = [work("models/plane.model"), work("models/weather.model")]
        path = work("scores/scores.csv")
        run_id = None
        if model.score(models[0], models[1], path):
            run_id = self.record("score", [producer.file_dataset(m, True) for m in models],
                                 producer.file_dataset(path, True))
        unit = self.note_file(day, path, manifest.union(
            self.used["day%d/%s.model" % (day, k)] for k in ("plane", "weather")))
        self.step(day, "score", [m for m in models if os.path.exists(m)], [unit], run_id)

    def day(self, day):
        for name in OUTPUTS:
            if os.path.exists(work(name)):
                os.remove(work(name))
        today = [n for n, (_, d) in data.DELIVERIES.items() if d == day]
        for name in today:
            self.receive(day, name)
        for name in today:
            self.load(day, name)
        self.rebuild(day)
        self.transform(day)
        for kind in ("plane", "weather"):
            self.export(day, kind)
        for kind in ("plane", "weather"):
            self.train(day, kind)
        self.score(day)
        for sub in ("inbox", "exports", "models", "scores"):
            shutil.copytree(work(sub), os.path.join(self.dir, "files", "day%d" % day, sub))

    def run(self):
        os.makedirs(self.dir)
        for sub in ("inbox", "exports", "models", "scores"):
            shutil.rmtree(work(sub), ignore_errors=True)
            os.makedirs(work(sub))
        with open(os.path.join(HERE, "sql", "setup.sql"), encoding="utf-8") as f:
            manifest.psql(f.read())
        # F2 has not arrived on day 1: no row of it can be in any output.
        manifest.keep_delivery("F2", self.deliveries["F2"].header, [], os.path.join(self.dir, "delivery.tmp"))
        for day in (1, 2):
            self.day(day)
        # A table is judged at the end of both days: nothing may have changed it since its last step.
        for t in manifest.TABLES:
            if manifest.table_sha256(t)[0] != self.units[t]["sha256"]:
                raise RuntimeError("%s changed after the step that wrote it" % t)
        result = {"run": self.name, "period": self.period, "withdrawn": self.withdrawn, "complete": True,
                  "deliveries": self.received, "units": self.units, "steps": self.steps}
        with open(os.path.join(self.dir, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(result, indent=1, sort_keys=True) + "\n")


def main(argv):
    if len(argv) != 2 or argv[0] not in data.PERIODS:
        print(__doc__, file=sys.stderr)
        return 2
    period, out = argv[0], os.path.abspath(argv[1])
    os.makedirs(WORK, exist_ok=True)
    data.download(work(data.ARCHIVE))
    deliveries = data.deliveries(work(data.ARCHIVE), period)
    for name in ["original", "control"] + list(data.DELIVERIES):
        print("== run %s (%s)" % (name, period), flush=True)
        Run(name, period, deliveries, out).run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
