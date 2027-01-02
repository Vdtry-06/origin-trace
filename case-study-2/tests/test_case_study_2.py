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


def make_runs():
    """Seven manifests in which every unit is built from F1 and nothing depends on F2, P, W or X."""
    runs = {}
    for name in ["original", "control"] + groundtruth.WITHDRAWALS:
        content = "b" if name == "F1" else "a"
        runs[name] = {
            "run": name, "period": "dev", "complete": True,
            "withdrawn": name if name in groundtruth.WITHDRAWALS else None,
            "deliveries": {w: {"sha256": w} for w in groundtruth.WITHDRAWALS},
            "units": {u: {"sha256": content, "deliveries": {"F1": {"rows": 1, "rows_sha256": "r"}}}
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
        runs["P"]["units"]["day1/plane.model"] = None  # no longer produced
        runs["W"]["units"]["raw.weather"]["sha256"] = "c"  # other content, not named
        runs["original"]["units"]["raw.planes"]["deliveries"]["X"] = {"rows": 2}  # named, same content
        runs["control"]["units"]["raw.planes"]["deliveries"]["X"] = {"rows": 2}
        got = groundtruth.compute(runs)["withdrawals"]
        self.assertEqual({w: r["affected"] for w, r in got.items()}, {"F1": 21, "F2": 0, "P": 1, "W": 1, "X": 1})
        self.assertEqual(got["F1"]["criteria_differ"], [])
        self.assertEqual(got["X"]["criteria_differ"], ["raw.planes"])
        self.assertEqual(got["X"]["units"]["raw.planes"],
                         {"content_changes": False, "names_source": True, "affected": True})
        self.assertTrue(got["P"]["units"]["day1/plane.model"]["content_changes"])

    def test_a_delivery_with_no_row_used_is_not_named(self):
        runs = make_runs()
        for r in ("original", "control"):
            runs[r]["units"]["raw.planes"]["deliveries"]["X"] = {"rows": 0}
        self.assertEqual(groundtruth.compute(runs)["withdrawals"]["X"]["affected"], 0)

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

        for change in (control, control_rows, incomplete, other, unit, period, not_produced):
            with self.subTest(change.__name__), tempfile.TemporaryDirectory() as out:
                runs = copy.deepcopy(make_runs())
                change(runs)
                write_runs(out, runs)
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
                with self.assertRaisesRegex(RuntimeError, "holds 5 delivered rows, .* found 4"):
                    self.entry(table, 5, 4)

    def test_union_counts_a_shared_row_once(self):
        got = manifest.union([{"F1": {"r1", "r2"}, "P": {"p"}}, {"F1": {"r2", "r3"}}])
        self.assertEqual(got, {"F1": {"r1", "r2", "r3"}, "P": {"p"}})


def designed_events(work):
    """The events the pipeline should give, built from the table check_events expects."""
    def dataset(end):
        name, digest = end
        facets = {check_events.FACET: {}} if digest else {}
        if name.startswith("shop."):
            return {"namespace": "postgres://h:5432", "name": name, "facets": facets}
        return {"namespace": "file", "name": work + "/" + name, "facets": facets}

    events = []
    for (inputs, output), n in check_events.expected().items():
        for _ in range(n):
            run = {"runId": str(len(events))}
            events.append({"run": run, "inputs": [dataset(i) for i in inputs], "outputs": []})
            events.append({"run": run, "inputs": [], "outputs": [dataset(output)]})
    return events


class Events(unittest.TestCase):
    def setUp(self):
        self.events = designed_events("/w")

    def find(self, suffix, side):
        return next(e for e in self.events if any(d["name"].endswith(suffix) for d in e[side]))

    def test_as_designed(self):
        self.assertEqual(check_events.check(self.events, "/w"), [])
        # 4 receives, 5 loads, and per day 4 rebuilds, 3 models, 2 exports, 1 score
        self.assertEqual(sum(check_events.expected().values()), 4 + 5 + 2 * (4 + 3 + 2 + 1))

    def test_one_dataset_at_both_ends(self):
        e = self.find("raw.flights", "outputs")
        e["inputs"].append(copy.deepcopy(e["outputs"][0]))
        self.assertTrue(any("both ends" in p for p in check_events.check(self.events, "/w")))

    def test_a_missing_run(self):
        self.events.remove(self.find("scores.csv", "outputs"))
        self.assertTrue(any("missing" in p for p in check_events.check(self.events, "/w")))

    def test_a_digest_that_should_not_be_there(self):
        self.find("weather_features.csv", "outputs")["outputs"][0]["facets"][check_events.FACET] = {}
        self.assertTrue(any("not expected" in p for p in check_events.check(self.events, "/w")))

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
