"""Tests of the parts of case study 2 that need no database.

python3 -m unittest discover -s case-study-2/tests -v
"""

import ast
import contextlib
import copy
import io
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
STUDY = os.path.dirname(HERE)
sys.path.insert(0, STUDY)

import check_events  # noqa: E402
import data  # noqa: E402
import groundtruth  # noqa: E402
import manifest  # noqa: E402
import model  # noqa: E402
import producer  # noqa: E402
import run  # noqa: E402


def imports(name):
    with open(os.path.join(STUDY, name), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            yield "." if node.level else node.module.split(".")[0]


class Independence(unittest.TestCase):
    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "needs Python 3.10")
    def test_ground_truth_imports_only_the_standard_library(self):
        for name in ("groundtruth.py", "manifest.py"):
            self.assertEqual([m for m in imports(name) if m not in sys.stdlib_module_names], [], name)

    def test_ground_truth_opens_only_manifests(self):
        with tempfile.TemporaryDirectory() as out:
            write_runs(out, make_runs())
            for name in ("graph.json", "original/events-producer.jsonl", "original/graph.json"):
                with open(os.path.join(out, name), "w", encoding="utf-8") as f:
                    f.write("{}\n")
            code = ("import runpy, sys\n"
                    "sys.addaudithook(lambda e, a: print('OPEN', a[0]) if e == 'open' else None)\n"
                    "sys.argv = sys.argv[1:]\n"
                    "runpy.run_path(sys.argv[0], run_name='__main__')\n")
            r = subprocess.run([sys.executable, "-c", code, os.path.join(STUDY, "groundtruth.py"), out],
                               stdout=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(r.returncode, 0)
            opened = [line[5:] for line in r.stdout.splitlines() if line.startswith("OPEN " + out)]
            runs = ["original", "control"] + groundtruth.WITHDRAWALS
            self.assertEqual(sorted(opened), sorted([os.path.join(out, n, "manifest.json") for n in runs]
                                                    + [os.path.join(out, "ground-truth.json")]))


def first(unit):
    return min(groundtruth.reaches(unit))


def make_runs():
    """Seven manifests in which every unit is built from one delivery, the first that can reach it."""
    runs = {}
    for name in ["original", "control"] + groundtruth.WITHDRAWALS:
        runs[name] = {
            "run": name, "period": "dev", "complete": True,
            "withdrawn": name if name in groundtruth.WITHDRAWALS else None,
            "deliveries": {w: {"sha256": "empty" if w == name else w, "rows": 0 if w == name else 3}
                           for w in groundtruth.WITHDRAWALS},
            "units": {u: {"sha256": "b" if name == first(u) else "a",
                          "deliveries": {} if name == first(u) else {first(u): {"rows": 1, "rows_sha256": "r"}}}
                      for u in groundtruth.UNITS},
        }
    return runs


def write_runs(out, runs):
    for name, m in runs.items():
        os.makedirs(os.path.join(out, name), exist_ok=True)
        with open(os.path.join(out, name, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(m, f)


class GroundTruth(unittest.TestCase):
    def test_units(self):
        self.assertEqual(len(groundtruth.UNITS), 21)
        self.assertEqual(groundtruth.TABLES, manifest.TABLES)

    def test_either_criterion_is_enough(self):
        runs = make_runs()
        before = {w: r["affected"] for w, r in groundtruth.compute(runs)["withdrawals"].items()}
        self.assertEqual(before, {"F1": 15, "F2": 0, "P": 2, "W": 2, "X": 2})
        runs["P"]["units"]["day1/plane.model"] = None  # no longer produced
        runs["W"]["units"]["day1/weather.model"]["sha256"] = "c"  # other content, not named
        runs["original"]["units"]["analytics.stg_flights"]["deliveries"]["X"] = {"rows": 2}  # named, same content
        runs["control"]["units"]["analytics.stg_flights"]["deliveries"]["X"] = {"rows": 2}
        got = groundtruth.compute(runs)["withdrawals"]
        self.assertEqual({w: r["affected"] for w, r in got.items()}, {"F1": 15, "F2": 0, "P": 3, "W": 3, "X": 3})
        self.assertEqual(got["F1"]["criteria_differ"], [])
        self.assertEqual(got["X"]["criteria_differ"], ["analytics.stg_flights"])
        self.assertEqual(got["X"]["units"]["analytics.stg_flights"],
                         {"content_changes": False, "names_source": True, "affected": True})
        self.assertTrue(got["P"]["units"]["day1/plane.model"]["content_changes"])

    def test_a_delivery_with_no_row_used_is_not_named(self):
        runs = make_runs()
        for r in ("original", "control"):
            runs[r]["units"]["analytics.stg_flights"]["deliveries"]["X"] = {"rows": 0}
        self.assertEqual(groundtruth.compute(runs)["withdrawals"]["X"]["affected"], 2)

    def test_what_reaches_a_unit(self):
        want = {"analytics.stg_flights": "F1 F2 X", "analytics.plane_features": "F1 F2 P X",
                "analytics.weather_features": "F1 F2 W X"}
        for schema in ("landing", "raw"):
            want.update({schema + ".flights": "F1 F2", schema + ".planes": "P", schema + ".weather": "W",
                         schema + ".exclusions": "X"})
        for day, flights in (("day1/", "F1"), ("day2/", "F1 F2")):
            for name, rest in (("plane_features.csv", " P X"), ("plane.model", " P X"), ("scores.csv", " P W X"),
                               ("weather_features.csv", " W X"), ("weather.model", " W X")):
                want[day + name] = flights + rest
        self.assertEqual({u: groundtruth.reaches(u) for u in groundtruth.UNITS},
                         {u: set(w.split()) for u, w in want.items()})

    def test_invalid_runs(self):
        def control(r):
            r["control"]["units"]["day2/scores.csv"]["sha256"] = "z"

        def control_rows(r):
            r["control"]["units"]["day2/scores.csv"]["deliveries"]["F1"]["rows"] = 2

        def incomplete(r):
            r["W"]["complete"] = False

        def other(r):
            r["W"]["withdrawn"] = "P"

        def unit(r):
            del r["W"]["units"]["raw.weather"]

        def period(r):
            r["W"]["period"] = "study"

        def not_produced(r):
            r["original"]["units"]["day1/scores.csv"] = r["control"]["units"]["day1/scores.csv"] = None

        def not_withdrawn(r):
            r["F2"]["deliveries"]["F2"] = copy.deepcopy(r["original"]["deliveries"]["F2"])

        def another_withdrawn(r):
            r["X"] = dict(copy.deepcopy(r["W"]), run="X", withdrawn="X")

        def another_delivery(r):
            r["P"]["deliveries"]["W"]["sha256"] = "z"

        def delivery_missing(r):
            del r["P"]["deliveries"]["W"]

        def nothing_to_withdraw(r):
            for m in r.values():
                m["deliveries"]["X"]["rows"] = 0

        def names_of_the_other_model(r):
            for n in ("original", "control"):
                r[n]["units"]["day1/weather.model"]["deliveries"]["P"] = {"rows": 1}

        def still_named(r):
            r["F1"]["units"] = copy.deepcopy(r["original"]["units"])

        def names_day_2_on_day_1(r):
            for n in ("original", "control"):
                r[n]["units"]["day1/plane.model"]["deliveries"]["F2"] = {"rows": 1}

        for change in (control, control_rows, incomplete, other, unit, period, not_produced, not_withdrawn,
                       another_withdrawn, another_delivery, delivery_missing, nothing_to_withdraw,
                       names_of_the_other_model, still_named, names_day_2_on_day_1):
            with self.subTest(change.__name__), tempfile.TemporaryDirectory() as out:
                runs = copy.deepcopy(make_runs())
                change(runs)
                write_runs(out, runs)
                with open(os.path.join(out, "ground-truth.json"), "w", encoding="utf-8") as f:
                    f.write("of an earlier call")
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(groundtruth.main([out]), 1)
                self.assertIn("no ground truth", err.getvalue())
                self.assertFalse(os.path.exists(os.path.join(out, "ground-truth.json")))


class Model(unittest.TestCase):
    def fit(self, rows, name="m"):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "f.csv"), os.path.join(d, name)
            with open(src, "w", encoding="utf-8") as f:
                f.write("tailnum,age,seats,n_flights,sum_arr_delay\n" + "".join(r + "\n" for r in rows))
            wrote = model.train("plane", src, dst)
            self.assertEqual(wrote, os.path.exists(dst))
            if not wrote:
                return None
            with open(dst, "rb") as f:
                return f.read()

    def test_recovers_a_plane_and_ignores_row_order(self):
        # mean delay = 3 + 2*age - 0.5*seats, for n flights
        rows = ["N%d,%d,%d,%d,%s" % (i, a, s, n, n * (3 + 2 * a) - n * s // 2)
                for i, (a, s, n) in enumerate([(1, 10, 2), (2, 30, 4), (7, 50, 6), (9, 20, 8)])]
        want = self.fit(rows)
        self.assertEqual(json.loads(want), {"kind": "plane", "rows": 4, "intercept": "3",
                                            "coefficients": {"age": "2", "seats": "-0.5"}})
        random.Random(1).shuffle(rows)
        self.assertEqual(self.fit(rows), want)

    def test_no_rows_no_model(self):
        self.assertIsNone(self.fit([]))

    def test_no_unique_fit_is_an_error(self):
        with self.assertRaises(ValueError):
            self.fit(["N1,1,10,1,1", "N2,2,20,1,1"])

    def test_score_needs_both_models(self):
        with tempfile.TemporaryDirectory() as d:
            plane, weather, out = (os.path.join(d, n) for n in ("p", "w", "s.csv"))
            with open(plane, "w", encoding="utf-8") as f:
                json.dump({"intercept": "1", "coefficients": {"age": "1", "seats": "0"}}, f)
            self.assertFalse(model.score(plane, weather, out))
            self.assertFalse(os.path.exists(out))
            with open(weather, "w", encoding="utf-8") as f:
                json.dump({"intercept": "0", "coefficients": {"wind_speed": "0", "visib": "0", "precip": "1"}}, f)
            self.assertTrue(model.score(plane, weather, out))
            with open(out, encoding="utf-8") as f:
                self.assertEqual(f.read(), "case,plane,weather\na,3,0\nb,13,0.1\nc,26,0.02\n")


class Data(unittest.TestCase):
    def test_exclusions(self):
        with open(data.EXCLUSIONS, "rb") as f:
            header, rows = data._lines(f.read())
        self.assertEqual(header, "tailnum")
        self.assertEqual((len(rows), len(set(rows))), (data.EXCLUSION_ROWS, data.EXCLUSION_ROWS))

    def test_withdrawn_is_header_only(self):
        d = data.Delivery("a,b", ["1,2"])
        self.assertEqual((d.content(), d.withdrawn().content()), (b"a,b\n1,2\n", b"a,b\n"))

    def test_wrong_archive_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, data.ARCHIVE)
            with open(p, "wb") as f:
                f.write(b"not the archive")
            with self.assertRaises(data.DataError):
                data.download(p)

    def test_quoted_field_is_refused(self):
        with self.assertRaises(data.DataError):
            data._lines(b'a\n"1,2"\n')


class Manifest(unittest.TestCase):
    def test_rows_digest_ignores_order(self):
        a, b = manifest.row_hash("a"), manifest.row_hash("b")
        self.assertEqual(manifest.rows_digest([a, b]), manifest.rows_digest({b, a}))
        self.assertNotEqual(manifest.rows_digest([a]), manifest.rows_digest([b]))

    def entry(self, table, holds, found):
        """table_entry on a database that holds `holds` rows, of which the queries find `found`."""
        def psql(command):
            if command.startswith("SELECT d.row_hash"):
                return "".join("h%d\n" % i for i in range(found)).encode()
            if "count(*)" in command or "n_flights" in command:
                return b"%d\n" % holds
            return b"a\nb\n"
        with mock.patch.object(manifest, "psql", psql):
            return manifest.table_entry(table)

    def test_a_row_of_no_delivery_stops_the_run(self):
        # The weather data writes five pressures as 1e3; a text join lost them (26,110 of 26,115 rows).
        for table in ("landing.weather", "raw.weather", "raw.planes", "landing.exclusions"):
            with self.subTest(table):
                self.assertEqual({d: len(h) for d, h in self.entry(table, 5, 5)[1].items()},
                                 {{"weather": "W", "planes": "P", "exclusions": "X"}[table.split(".")[1]]: 5})
                with self.assertRaisesRegex(RuntimeError, "holds 5 delivered rows .* found 4"):
                    self.entry(table, 5, 4)

    def test_every_count_of_a_feature_table_is_checked(self):
        for table, source in (("analytics.plane_features", "P"), ("analytics.weather_features", "W")):
            good = {"F1": {1, 2, 3}, "F2": {4}, source: {1, 2}, "X": {1}}
            for change, ok in (({}, True), ({"F1": {1}}, False), ({source: {1}}, False), ({source: set()}, False)):
                with self.subTest(table, change=change), mock.patch.object(
                        manifest, "psql", lambda command: b"4\n" if "n_flights" in command else b"2\n"):
                    if ok:
                        manifest._check_count(table, good)
                    else:
                        with self.assertRaises(RuntimeError):
                            manifest._check_count(table, dict(good, **change))

    def test_an_exclusion_counts_if_it_dropped_a_flight(self):
        # SQLite runs the condition; only the text form of a row differs from Postgres,
        # and the test has no null tail number.
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("ATTACH ':memory:' AS raw; ATTACH ':memory:' AS truth;"
                         "CREATE TABLE raw.flights (tailnum text, arr_delay integer);"
                         "CREATE TABLE truth.x (tailnum text);"
                         "INSERT INTO raw.flights VALUES ('late', 5), ('cancelled', NULL), ('both', NULL), ('both', 0);"
                         "INSERT INTO truth.x VALUES ('late'), ('cancelled'), ('both'), ('absent');")
        for table in ("analytics.stg_flights", "analytics.plane_features", "analytics.weather_features"):
            condition = re.sub(r"ROW\((\w+\.\w+)\)::text", r"\1", manifest._queries(table)["X"])
            got = db.execute("SELECT d.tailnum FROM truth.x d WHERE %s ORDER BY 1" % condition).fetchall()
            self.assertEqual(got, [("both",), ("late",)], table)

    def test_union_counts_a_shared_row_once(self):
        got = manifest.union([{"F1": {"r1", "r2"}, "P": {"p"}}, {"F1": {"r2", "r3"}}])
        self.assertEqual(got, {"F1": {"r1", "r2", "r3"}, "P": {"p"}})


class Runs(unittest.TestCase):
    def test_only_the_named_delivery_is_withdrawn(self):
        full = {n: data.Delivery("a", ["1", "2"]) for n in data.DELIVERIES}
        for name in ["original", "control"] + list(data.DELIVERIES):
            got = run.Run(name, "dev", full, "out")
            self.assertEqual({n: len(d.rows) for n, d in got.deliveries.items()},
                             {n: 0 if n == name else 2 for n in data.DELIVERIES}, name)
            self.assertEqual(got.recording, name == "original")


DATABASE = "postgres://h:5432"


def designed_events(work):
    """The events the pipeline should give, built from the table check_events expects, and their digests."""
    def dataset(end):
        name, digest = end
        facets = {check_events.FACET: {"sha256": "of " + name.split("/")[-1]}} if digest else {}
        if name.startswith(check_events.DATABASE):
            return {"namespace": DATABASE, "name": name[len(check_events.DATABASE):], "facets": facets}
        return {"namespace": "file", "name": work + "/" + name, "facets": facets}

    events, digests = [], {}
    for (inputs, output), n in check_events.expected().items():
        for _ in range(n):
            r = {"runId": str(len(events))}
            events.append({"eventType": "START", "run": r, "inputs": [dataset(i) for i in inputs], "outputs": []})
            events.append({"eventType": "COMPLETE", "run": r, "inputs": [], "outputs": [dataset(output)]})
            names = [end[0].split("/")[-1] for end in list(inputs) + [output]]
            digests[r["runId"]] = {name: "of " + name for name in names}
    return events, digests


class Events(unittest.TestCase):
    def setUp(self):
        self.events, self.digests = designed_events("/w")

    def check(self):
        return check_events.check(self.events, "/w", DATABASE, self.digests)

    def find(self, suffix, side):
        return next(e for e in self.events if any(d["name"].endswith(suffix) for d in e[side]))

    def test_as_designed(self):
        self.assertEqual(self.check(), [])
        # 4 receives, 5 loads, and per day 4 rebuilds, 3 models, 2 exports, 1 score
        self.assertEqual(sum(check_events.expected().values()), 4 + 5 + 2 * (4 + 3 + 2 + 1))

    def test_one_dataset_at_both_ends(self):
        e = self.find("raw.flights", "outputs")
        e["inputs"].append(copy.deepcopy(e["outputs"][0]))
        self.assertTrue(any("both ends" in p for p in self.check()))

    def test_a_missing_run(self):
        self.events.remove(self.find("scores.csv", "outputs"))
        self.assertTrue(any("missing" in p for p in self.check()))

    def test_a_digest_that_should_not_be_there(self):
        self.find("weather_features.csv", "outputs")["outputs"][0]["facets"][check_events.FACET] = {}
        self.assertTrue(any("not expected" in p for p in self.check()))

    def test_a_run_that_did_not_complete_once(self):
        complete = self.find("scores.csv", "outputs")
        for change in ("FAIL", "ABORT", "START"):
            complete["eventType"] = change
            self.assertTrue(any("did not complete once" in p for p in self.check()), change)
        complete["eventType"] = "COMPLETE"
        for also in ("COMPLETE", "FAIL", "ABORT", "OTHER"):
            self.events.append(dict(copy.deepcopy(complete), eventType=also))
            self.assertTrue(any("did not complete once" in p for p in self.check()), also)
            self.events.pop()

    def test_a_table_of_another_database(self):
        self.find("raw.flights", "outputs")["outputs"][0]["namespace"] = "postgres://other:5432"
        self.assertTrue(any("not expected" in p for p in self.check()))

    def test_a_digest_the_manifest_does_not_have(self):
        facets = self.find("scores.csv", "outputs")["outputs"][0]["facets"]
        good = facets[check_events.FACET]
        for facet in (None, {}, "text", {"sha256": "other"}):
            facets[check_events.FACET] = facet
            self.assertTrue(any("the manifest has" in p for p in self.check()), facet)
        facets[check_events.FACET] = good
        self.digests.clear()  # no step of the manifest has these runs
        facets[check_events.FACET] = None
        self.assertTrue(any("the digest None, the manifest has None" in p for p in self.check()))

    def test_the_manifest_and_the_producer_have_the_same_runs(self):
        self.assertEqual(check_events.check_producer_runs(self.events, self.digests), [])
        gone = self.events[0]["run"]["runId"]
        entry = self.digests.pop(gone)
        self.assertEqual(check_events.check_producer_runs(self.events, self.digests),
                         ["run %s is in no step of the manifest" % gone])
        self.digests.update({gone: entry, "other": {}})
        self.assertEqual(check_events.check_producer_runs(self.events, self.digests),
                         ["run other of the manifest has no event"])

    def test_step_digests(self):
        steps = [{"run_id": "r", "inputs": [{"path": "/w/models/plane.model", "sha256": "1"}],
                  "outputs": [{"unit": "day1/scores.csv", "sha256": "2"}]},
                 {"run_id": None, "inputs": [], "outputs": []}]
        self.assertEqual(check_events.step_digests({"steps": steps}), {"r": {"plane.model": "1", "scores.csv": "2"}})
        with self.assertRaisesRegex(ValueError, "two steps of the manifest have the run ID r"):
            check_events.step_digests({"steps": steps + steps[:1]})

    def test_command(self):
        # By the table of the design, one run per step; "producer" wrote the runs that touch a file.
        by = {"producer": [], "airflow": [], "dbt": []}
        files = {e["run"]["runId"] for e in self.events for d in e["inputs"] + e["outputs"] if d["namespace"] == "file"}
        for e in self.events:
            by["producer" if e["run"]["runId"] in files else "dbt"].append(e)
        steps = [{"run_id": r, "inputs": [{"path": "/w/" + n, "sha256": s} for n, s in names.items()], "outputs": []}
                 for r, names in self.digests.items() if r in files]

        def command():
            with tempfile.TemporaryDirectory() as d:
                for who, events in by.items():
                    with open(os.path.join(d, "events-%s.jsonl" % who), "w", encoding="utf-8") as f:
                        f.writelines(json.dumps(e) + "\n" for e in events)
                with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
                    json.dump({"steps": steps}, f)
                with mock.patch.dict(os.environ, {"CS2_WORK": "/w", "CS2_PG_HOST": "h"}), \
                        contextlib.redirect_stdout(io.StringIO()) as out, \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    return check_events.main([d]), out.getvalue() + err.getvalue()

        self.assertEqual(command(), (0, "records: %d events, as designed\n" % len(self.events)))
        # A run without a digest facet (the load of February, say), where only the run ID can tell.
        plain = next(r for r in files if not any(d["facets"] for e in self.events if e["run"]["runId"] == r
                                                 for d in e["inputs"] + e["outputs"]))
        entry = next(s for s in steps if s["run_id"] == plain)
        entry["run_id"] = "other"
        rc, text = command()
        self.assertEqual(rc, 1)
        self.assertEqual(sorted(text.splitlines()), ["run %s is in no step of the manifest" % plain,
                                                     "run other of the manifest has no event"])
        entry["run_id"] = next(s["run_id"] for s in steps if s is not entry)
        self.assertEqual(command()[0], 1)

    def test_producer_writes_the_facet_only_when_asked(self):
        with tempfile.TemporaryDirectory() as d:
            src, log = os.path.join(d, "f.csv"), os.path.join(d, "e.jsonl")
            with open(src, "wb") as f:
                f.write(b"x\n")
            run_id = producer.emit(log, "j", [producer.file_dataset(src, False)], producer.file_dataset(src, True))
            with open(log, encoding="utf-8") as f:
                start, complete = (json.loads(line) for line in f)
        self.assertEqual((start["run"]["runId"], complete["run"]["runId"]), (run_id, run_id))
        self.assertEqual((start["outputs"], complete["eventType"]), ([], "COMPLETE"))
        self.assertEqual(complete["inputs"][0]["facets"], {})
        self.assertIn(check_events.FACET, complete["outputs"][0]["facets"])


if __name__ == "__main__":
    unittest.main()
