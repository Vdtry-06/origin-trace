"""Tests of the signing, the import, the analysis and the report of case study 2.

python3 -m unittest discover -s case-study-2/tests -v

The tool is run on examples/ only. measure() itself is tested with a stand-in
for the tool that answers what PREDICTIONS.md says: until the code is frozen,
no impact and no audit runs on a graph of this pipeline (DESIGN.md, "Order of
work"). The tests that need the tool need ORIGIN_TRACE_BIN.
"""

import contextlib
import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
STUDY = os.path.dirname(HERE)
REPO = os.path.dirname(STUDY)
sys.path.insert(0, STUDY)

import analysis  # noqa: E402
import check_events  # noqa: E402
import evaluate  # noqa: E402
import graph  # noqa: E402
import groundtruth  # noqa: E402
import producer  # noqa: E402
import records  # noqa: E402

GRAPH = graph.GRAPH
BIN = os.environ.get("ORIGIN_TRACE_BIN")
if BIN:
    BIN = os.path.abspath(BIN)
needs_tool = unittest.skipUnless(BIN, "needs ORIGIN_TRACE_BIN")

PREFIX = "postgres://db:5432/shop."
WORK = "/w/"
DIRS = {"plane_features.csv": "exports", "weather_features.csv": "exports", "plane.model": "models",
        "weather.model": "models", "scores.csv": "scores"}
FLIGHT_TABLES = ["landing.flights", "raw.flights", "analytics.stg_flights", "analytics.plane_features",
                 "analytics.weather_features"]


def sha(name):
    return records.manifest.row_hash(name)


def day_files(day, names=tuple(DIRS)):
    return ["day%d/%s" % (day, n) for n in names]


# What each withdrawal truly affects, by PREDICTIONS.md ("Why").
TRUTH = {
    "F1": FLIGHT_TABLES + day_files(1) + day_files(2),
    "F2": FLIGHT_TABLES + day_files(2),
    "P": ["landing.planes", "raw.planes", "analytics.plane_features"]
         + [f for d in (1, 2) for f in day_files(d, ("plane_features.csv", "plane.model", "scores.csv"))],
    "W": ["landing.weather", "raw.weather", "analytics.weather_features"]
         + [f for d in (1, 2) for f in day_files(d, ("weather_features.csv", "weather.model", "scores.csv"))],
    "X": ["landing.exclusions", "raw.exclusions"],
}


def file_ds(name, digest=None):
    facets = {check_events.FACET: {"sha256": digest}} if digest else {}
    return {"namespace": "file", "name": WORK + name, "facets": facets}


def table_ds(name):
    return {"namespace": "postgres://db:5432", "name": "shop." + name, "facets": {}}


def fake_records():
    """(manifest, ground truth, producer events) with the shape the pipeline writes."""
    deliveries = {d: {"sha256": sha(d), "rows": 3, "day": day, "file": WORK + "inbox/" + name}
                  for d, name, day in (("F1", "flights.csv", 1), ("F2", "flights.csv", 2), ("P", "planes.csv", 1),
                                       ("W", "weather.csv", 1), ("X", "exclusions.csv", 1))}
    steps, events = [], []

    def step(day, name, inputs, outputs, run, datasets=None):
        steps.append({"day": day, "step": name, "run_id": run, "inputs": inputs, "outputs": outputs})
        if run:
            events.append({"eventType": "START", "run": {"runId": run}, "inputs": datasets[0], "outputs": []})
            events.append({"eventType": "COMPLETE", "run": {"runId": run}, "inputs": datasets[0],
                           "outputs": [datasets[1]]})

    for d, e in deliveries.items():
        name = os.path.basename(e["file"])
        table = "landing." + name[:-4]
        step(e["day"], "load " + d, [{"path": e["file"], "sha256": e["sha256"]}],
             [{"unit": table, "sha256": sha(table)}], "load-" + d,
             ([file_ds("inbox/" + name, None if d in ("F2", "W") else e["sha256"])], table_ds(table)))
    for day in (1, 2):
        def unit(name):
            return {"unit": "day%d/%s" % (day, name), "sha256": sha("day%d/%s" % (day, name))}

        def path(name):
            return {"path": WORK + DIRS[name] + "/" + name, "sha256": unit(name)["sha256"]}
        for k in ("weather", "plane"):
            csv, model = k + "_features.csv", k + ".model"
            step(day, "export " + k, [], [unit(csv)], "export-%s-%d" % (k, day),
                 ([table_ds("analytics.%s_features" % k)],
                  file_ds("exports/" + csv, path(csv)["sha256"] if k == "plane" else None)))
            step(day, "train " + k, [path(csv)], [unit(model)], None)
        step(day, "score", [path("plane.model"), path("weather.model")], [unit("scores.csv")], "score-%d" % day,
             ([file_ds("models/" + m, path(m)["sha256"]) for m in ("plane.model", "weather.model")],
              file_ds("scores/scores.csv", path("scores.csv")["sha256"])))
    original = {"period": "study", "deliveries": deliveries, "steps": steps,
                "units": {u: {"sha256": sha(u)} for u in groundtruth.UNITS}}
    truth = {"period": "study", "manifest": groundtruth.fingerprint(original), "withdrawals": {
        w: {"delivery_sha256": sha(w), "criteria_differ": [],
            "units": {u: {"affected": u in TRUTH[w]} for u in groundtruth.UNITS}} for w in groundtruth.WITHDRAWALS}}
    return original, truth, events


def write_records(directory, original, truth, events):
    for name, value in (("manifest.json", original), ("ground-truth.json", truth)):
        with open(os.path.join(directory, name), "w", encoding="utf-8") as f:
            json.dump(value, f)
    with open(os.path.join(directory, "events-producer.jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(e) + "\n" for e in events)


DAY_SHA = {d: sha("day%d/weather_features.csv" % d) for d in (1, 2)}
WEATHER_PLACE = "file://" + WORK + "exports/weather_features.csv"


def short(digest):
    return "sha256:" + digest[:12]


def predicted_statuses(w, filled, arm):
    """{artifact: status} as PREDICTIONS.md explains them; filled is a set of digests."""
    ids = {u: PREFIX + u if "/" not in u else short(sha(u)) for u in groundtruth.UNITS}
    ids["day1/weather_features.csv"] = ids["day2/weather_features.csv"] = WEATHER_PLACE
    reached = {"F1": TRUTH["F1"], "F2": TRUTH["F1"], "P": TRUTH["P"], "W": TRUTH["W"],
               "X": TRUTH["X"] + FLIGHT_TABLES[2:] + day_files(1) + day_files(2)}[w]
    start = "affected" if w not in ("F2", "W") or sha(w) in filled else "needs_review"
    out = {}
    for u in reached:
        status = start
        through_model = u.endswith("weather.model") or (w == "W" and u.endswith("scores.csv"))
        if through_model:
            if arm == "no-uri":
                continue
            if DAY_SHA[int(u[3])] not in filled:
                status = "needs_review"
        out[ids[u]] = status
    for d in (1, 2):
        if DAY_SHA[d] in filled and w != "P":
            out[short(DAY_SHA[d])] = start  # the version the fill records
    return out


class FakeTool:
    """Stands in for graph.Workspace; `change` may alter what it reports."""

    change = staticmethod(lambda kind, w, filled, value: value)

    def __init__(self, binary, source, arm, path):
        self.arm, self.filled = arm, {GRAPH: frozenset()}
        self.original = fake_records()[0]

    def graph(self, name=GRAPH):
        digests = [u["sha256"] for n, u in self.original["units"].items() if "/" in n]
        digests += [d["sha256"] for d in self.original["deliveries"].values()]
        edges = [{"from": short(s["sha256"]), "to": short(o["sha256"]), "evidence": [{"verification": "valid"}]}
                 for _, _, s, o in records.trainings(self.original)]
        g = {"artifacts": [{"id": short(d), "digests": {"sha256": d}} for d in digests], "edges": edges}
        if self.arm == "main":
            for a in g["artifacts"]:
                if a["id"] in map(short, DAY_SHA.values()):
                    a["series"] = [{"series": WEATHER_PLACE}]
        return self.change("graph", None, self.filled[name], g)

    def verify(self, name=GRAPH):
        return self.change("verify", self.arm, self.filled[name], 0)

    def fill(self, events, name):
        known = {m.sha256 for m in analysis.missing_digests(
            fake_records()[2], analysis.event_digests(fake_records()[2], self.original))}
        added = {d["facets"][check_events.FACET]["sha256"] for e in events for d in e["inputs"] + e["outputs"]
                 if d["facets"]}
        self.filled[name] = frozenset(added & known)
        self.change("fill", self.arm, self.filled[name], None)
        return name

    def run(self, args, allowed=(0,)):
        options = dict(zip(args[1::2], args[2::2]))
        w = next(d for d in groundtruth.WITHDRAWALS if options["-e"].endswith(sha(d)))
        filled = self.filled[options["-g"]]
        before = self.change("impact", w, filled, predicted_statuses(w, filled, self.arm))
        findings = [{"artifact": a, "status": s} for a, s in before.items()]
        if args[0] == "impact":
            return 3, json.dumps({"results": [{"findings": findings}]})
        rc = 4 if self.verify(options["-g"]) == 4 else 3  # as the real audit, which runs verify itself
        if rc not in allowed:
            raise graph.ToolError("origin-trace audit: exit %d: no message" % rc)
        return rc, json.dumps({"policies": [{"findings": findings, "gaps": self.gaps(w)}]})

    def gaps(self, w):
        def settles(*digests):
            after = predicted_statuses(w, frozenset(digests), self.arm)
            return [a for a, s in predicted_statuses(w, frozenset(), self.arm).items() if s != after[a]]

        def gap(place, digest):
            return {"gap": "version_unknown", "at": {"artifact": place, "version": short(digest)}, "action": "a",
                    "settles_if_confirmed": len(settles(digest)), "findings": settles(digest)}
        days = [gap(WEATHER_PLACE, DAY_SHA[d]) for d in (1, 2)]
        report = {"ranked": [], "no_leverage": 0}
        if w in ("F1", "X"):
            report = {"ranked": days, "no_leverage": int(w == "F1")}
        elif w in ("F2", "W"):
            load = gap("file:///w/inbox/%s.csv" % ("flights" if w == "F2" else "weather"), sha(w))
            report = {"ranked": [load, days[0]], "no_leverage": 1,
                      "suggestion": {"k": 3, "gaps": [0, 1], "settles": len(settles(sha(w), DAY_SHA[1]))}}
        return self.change("gaps", w, None, report)


def measure(change=None):
    original, truth, events = fake_records()
    attrs = {"change": staticmethod(change)} if change else {}
    with tempfile.TemporaryDirectory() as d, \
            mock.patch.object(graph, "Workspace", type("Tool", (FakeTool,), attrs)):
        write_records(d, original, truth, events)
        r = analysis.measure("unused", d)
    r["measured_with"] = {"version": "v", "commit": "c", "run": ""}
    return r, original


class Measure(unittest.TestCase):
    def test_as_predicted(self):
        r, original = measure()
        self.assertEqual(evaluate.wrong_predictions(r, original), [])
        self.assertEqual((r["question_1"], r["question_2"]), (["yes", []], ["yes", []]))
        # Under F2 and W the version the suggestion leaves out is filled too, without a prediction by name.
        self.assertEqual([[f["what"] for f in e["fills"]] for e in r["withdrawals"].values()],
                         [["gap 1", "gap 2"], ["gap 1", "gap 2", "suggestion", "not named by the audit"], [],
                          ["gap 1", "gap 2", "suggestion", "not named by the audit"], ["gap 1", "gap 2"]])
        self.assertTrue(all(f["hit"] for e in r["withdrawals"].values() for f in e["fills"]))
        text = evaluate.report(r, original)
        self.assertIn("Nothing that the report compares differs from the predictions", text)
        self.assertIn("**Filling a gap does not remove over-marking", text)
        self.assertIn("| F2 February flights | 10 (10) | 0 (0) | 15 (15) | 5 (5) | 0 (0) |", text)
        self.assertIn("**F2**: `day1/plane_features.csv`, `day1/weather_features.csv`, `day1/plane.model`, "
                      "`day1/weather.model`, `day1/scores.csv`", text)
        self.assertNotIn("no cause foreseen", text)

    def test_a_missed_unit_is_a_no(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P":
                value.pop(PREFIX + "raw.planes", None)
            return value
        r, original = measure(change)
        self.assertEqual(r["question_1"], ["no", ["P: raw.planes missed"]])
        self.assertEqual(r["question_2"][0], "yes")
        text = evaluate.report(r, original)
        self.assertIn("**no**: P: raw.planes missed.", text)
        self.assertIn("**Missed** under P: `raw.planes`.", text)
        self.assertIn("| P, missed | 0 | 1 |", text)

    def test_a_cleared_unit_is_missed_and_cleared(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P":
                value[PREFIX + "raw.planes"] = "cleared"
            return value
        r, _ = measure(change)
        self.assertEqual(r["question_1"], ["no", ["P: raw.planes missed, and cleared"]])
        self.assertEqual(r["withdrawals"]["P"]["main"]["wrong_cleared"], ["raw.planes"])

    def test_a_fill_that_does_something_else_is_a_no(self):
        def one_less(kind, w, filled, value):
            if kind == "impact" and w == "F2" and sha("F2") in filled:
                value[PREFIX + "raw.flights"] = "needs_review"
            return value

        def another_way(kind, w, filled, value):
            if kind == "impact" and w == "X" and filled == {DAY_SHA[1]}:
                value.pop(PREFIX + "raw.exclusions")
            return value

        def not_named(kind, w, filled, value):
            if kind == "impact" and w == "W" and filled == {DAY_SHA[2]}:
                value[PREFIX + "raw.weather"] = "affected"
            return value
        for change, want in ((one_less, ["F2, gap 1", "F2, suggestion"]), (another_way, ["X, gap 1"]),
                             (not_named, ["W, not named by the audit"])):
            r, original = measure(change)
            self.assertEqual(r["question_2"], ["no", [w + ": the prediction does not hold" for w in want]])
            text = evaluate.report(r, original)
            self.assertIn("**miss**", text)
            self.assertNotIn("Nothing that the report compares differs", text)
            self.assertEqual([what.split(":")[0] for what, _, _ in evaluate.wrong_predictions(r, original)
                              if "exactly the findings" in what], want)
            self.assertEqual("F2, suggestion (units, findings)" in [
                what for what, _, _ in evaluate.wrong_predictions(r, original)], change is one_less)

    def test_verify_decides_the_question_it_belongs_to(self):
        def before(kind, w, filled, value):
            return 4 if kind == "verify" and w == "main" and not filled else value

        def after(kind, w, filled, value):
            return 4 if kind == "verify" and filled == {sha("W")} else value

        def other_arm(kind, w, filled, value):
            return 4 if kind == "verify" and w == "no-uri" else value
        def everything(kind, w, filled, value):
            return 4 if kind == "verify" and len(filled) == 4 else value
        for change, want in ((before, ("no", "yes")), (after, ("yes", "no")), (everything, ("yes", "no")),
                             (other_arm, ("yes", "yes"))):
            r, original = measure(change)
            self.assertEqual((r["question_1"][0], r["question_2"][0]), want)
            self.assertTrue(any("verify" in what for what, _, _ in evaluate.wrong_predictions(r, original)))

    def test_question_2_is_not_answered_without_gaps(self):
        def no_gaps(kind, w, filled, value):
            return {"ranked": [], "no_leverage": 2} if kind == "gaps" and w == "F1" else value

        def left_out(kind, w, filled, value):
            return dict(value, left_out_edges=[{}]) if kind == "graph" and not filled else value

        def left_out_later(kind, w, filled, value):
            return dict(value, left_out_edges=[{}]) if kind == "graph" and filled == {sha("W")} else value

        def no_record(kind, w, filled, value):
            if kind == "gaps" and w == "X":
                for g in value["ranked"]:
                    g["at"]["artifact"] = "file:///elsewhere"
            return value
        for change, why in ((no_gaps, "F1: the audit ranks no gap"), (left_out, "1 edges are in left_out_edges"),
                            (left_out_later, "W, gap 1: 1 edges are in left_out_edges"),
                            (no_record, "X: no ranked gap could be filled")):
            r, original = measure(change)
            self.assertEqual(r["question_2"], ["not answered", [why]])
            evaluate.report(r, original)

    def test_a_yes_says_what_was_not_tested(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w in ("F1", "F2"):
                value["ranked"][1]["at"]["artifact"] = "file:///elsewhere"
            return value
        r, original = measure(change)
        # Two gaps, and the suggestion of F2, which needs one of them.
        self.assertEqual(r["question_2"], ["yes", ["but 3 of the audit's 10 predictions could not be tested"]])
        self.assertNotIn("units_settled", r["withdrawals"]["F2"]["fills"][2])
        text = evaluate.report(r, original)
        self.assertIn("**yes**: but 3 of the audit's 10 predictions could not be tested.", text)
        self.assertIn("| F2 | the suggestion: ", text)
        self.assertIn("not filled: one of its gaps cannot be filled", text)

    def test_an_error_of_the_tool_is_a_failure_and_is_kept(self):
        boom = graph.ToolError("origin-trace x: exit 1: boom")

        def fails(want_kind, want_w, want_filled):
            def change(kind, w, filled, value):
                if (kind, w, filled) == (want_kind, want_w, want_filled):
                    raise boom
                return value
            return change
        none, everything = frozenset(), frozenset([sha("F2"), sha("W")] + list(DAY_SHA.values()))
        for change, answers, why, says in (
                # An import that refuses the record a gap asks for.
                (fails("fill", "main", {sha("F2")}), ("yes", "no"), "F2, gap 1: %s" % boom,
                 "failed: %s | - | - | **miss** |" % boom),
                (fails("fill", "main", everything), ("yes", "no"), "every digest added: %s" % boom, "**no**: every"),
                (fails("impact", "W", {sha("W")}), ("yes", "no"), "W, gap 1: %s" % boom,
                 "failed: %s | - | - | **miss** |" % boom),
                (fails("impact", "W", everything), ("yes", "no"), "every digest added: W: %s" % boom, "**no**: every"),
                (fails("gaps", "P", None), ("yes", "no"), "P, audit: %s" % boom, "no count under P"),
                (fails("impact", "P", none), ("no", "no"), "P, audit: not run, because impact failed",
                 "**no**: P: %s; P: landing.planes missed" % boom)):
            r, original = measure(change)
            self.assertEqual((r["question_1"][0], r["question_2"][0]), answers)
            self.assertIn(why, r["question_2"][1])
            self.assertIn(says, evaluate.report(r, original))
            self.assertTrue(evaluate.wrong_predictions(r, original))

    def test_an_arm_that_cannot_be_imported(self):
        for broken, answers, missed in (("main", ("no", "no"), 45), ("no-uri", ("yes", "yes"), 0)):
            def init(self, binary, source, arm, path, broken=broken):
                if arm == broken:
                    raise graph.ToolError("origin-trace import intoto: exit 1: boom")
                FakeTool.__init__(self, binary, source, arm, path)
            original, truth, events = fake_records()
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(graph, "Workspace", type("Tool", (FakeTool,), {"__init__": init})):
                write_records(d, original, truth, events)
                r = analysis.measure("unused", d)
            r["measured_with"] = {"version": "v", "commit": "c", "run": ""}
            self.assertEqual((r["question_1"][0], r["question_2"][0]), answers)
            self.assertEqual(evaluate.total(r, "main", "missed"), missed)
            self.assertEqual(r["errors"][broken][0], "origin-trace import intoto: exit 1: boom")
            text = evaluate.report(r, original)
            self.assertIn("exit 1: boom", text)
            self.assertIn("| exit code of verify, %s arm | 0 | not run |" % broken, text)
            self.assertEqual("Errors in this arm: origin-trace import" in text, broken == "no-uri")
            if broken == "no-uri":
                self.assertIn("had errors, so it does not show what the uri is worth. Counting", text)
                self.assertNotIn("the tool misses", text)
                self.assertIn("| F1 | not run | - | - | - |", text)
                self.assertIn("| no-uri arm, needs review in total | 18 | not run for every withdrawal |", text)
            else:
                self.assertIn("**`impact` gave no usable answer** under F1, F2, P, W, X.", text)
                self.assertIn("(4 records), no unit counts could be measured. Errors: origin-trace import", text)

    def test_no_findings_at_all_is_an_answer(self):
        # The tool writes an empty list as null (RealTool has the proof).
        for arm, answer, missed in (("main", "no", 9), ("no-uri", "yes", 0)):
            def run(self, args, allowed=(0,), arm=arm):
                rc, out = FakeTool.run(self, args, allowed)
                if self.arm != arm or sha("P") not in args[args.index("-e") + 1]:
                    return rc, out
                return 0, json.dumps({"results": [{"findings": None}], "policies": [{"findings": None}]})
            original, truth, events = fake_records()
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(graph, "Workspace", type("Tool", (FakeTool,), {"run": run})):
                write_records(d, original, truth, events)
                r = analysis.measure("unused", d)
            self.assertEqual((r["question_1"][0], r["question_2"][0]), (answer, "yes"))
            self.assertEqual(len(r["withdrawals"]["P"]["main"]["missed"]), missed)
            self.assertEqual(r["errors"], {"main": [], "no-uri": []})

    def test_output_that_is_not_json_is_an_error_of_the_tool(self):
        w = mock.Mock(run=mock.Mock(return_value=(3, "not json")))
        for ask in (lambda: analysis.impact(w, "e"), lambda: analysis.audit_gaps(w, "e", {})):
            with self.assertRaisesRegex(graph.ToolError, "not JSON"):
                ask()

    def test_json_without_the_expected_keys_is_an_error_of_the_tool(self):
        finding = {"artifact": "a", "status": "affected"}
        gap = {"gap": "version_unknown", "at": {"artifact": "p", "version": "v"}, "findings": ["a"],
               "settles_if_confirmed": 1}
        by_name = dict(gap, gap="by_name", at={"run": "r", "input": "i"})

        def without(d, key):
            return {k: v for k, v in d.items() if k != key}

        def audit(**gaps):
            return {"policies": [{"findings": [finding], "gaps": dict({"ranked": [gap], "no_leverage": 0}, **gaps)}]}

        def ask(out, of):
            w = mock.Mock(run=mock.Mock(return_value=(3, json.dumps(out))))
            return analysis.impact(w, "e") if of == "impact" else analysis.audit_gaps(w, "e", {"a": "affected"})
        self.assertEqual(ask({"results": [{"findings": [finding]}]}, "impact"), ({"a": "affected"}, 3))
        good = audit(ranked=[gap, by_name], suggestion={"gaps": [0, 1], "settles": 1},
                     not_ranked=[{"gap": "by_name", "at": {"input": "i"}, "reason": "why"}])
        self.assertEqual(ask(audit(), "audit")["ranked"], [gap])
        self.assertEqual(ask(good, "audit")["ranked"], [gap, by_name])
        bad = [("impact", out) for out in (
            None, [], {}, {"results": {}}, {"results": [None]}, {"results": [{}]}, {"results": [{"findings": {}}]},
            {"results": [{"findings": [without(finding, "artifact")]}]},
            {"results": [{"findings": [without(finding, "status")]}]})]
        bad += [("audit", out) for out in (
            None, {}, {"policies": [{}]}, {"policies": [{"findings": [finding], "gaps": {}}]},
            audit(ranked=[without(gap, "gap")]), audit(ranked=[without(gap, "at")]),
            audit(ranked=[without(gap, "findings")]), audit(ranked=[without(gap, "settles_if_confirmed")]),
            audit(not_ranked=[{"gap": "g", "at": {}}]), audit(suggestion={"gaps": [0]}),
            audit(suggestion={"settles": 1}), audit(no_leverage=None), audit(ranked=[dict(gap, findings=[None])]))]
        bad += [("audit", audit(ranked=[dict(gap, at=at)])) for at in (
            None, {}, {"artifact": "p"}, {"version": "v"}, {"artifact": "p", "version": None})]
        bad += [("audit", audit(ranked=[dict(by_name, at=at)])) for at in ({"run": "r"}, {"input": "i"})]
        bad += [("audit", audit(ranked=[dict(gap, gap=None)])), ("audit", audit(not_ranked=[
            {"gap": "by_name", "at": None, "reason": "why"}]))]
        bad += [("audit", audit(suggestion={"gaps": gaps, "settles": 1})) for gaps in (None, [], [1], [-1], ["0"])]
        bad += [("audit", audit(suggestion={"gaps": [0], "settles": None}))]
        for of, out in bad:
            with self.subTest(of=of, out=out), self.assertRaises(graph.ToolError):
                ask(out, of)

    def test_a_failed_audit_predicts_nothing(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "F2":
                raise graph.ToolError("boom")
            return value
        r, original = measure(change)
        self.assertEqual((r["question_2"], r["withdrawals"]["F2"]["fills"]), (["no", ["F2, audit: boom"]], []))
        text = evaluate.report(r, original)
        self.assertIn("Hits: 8 of 8.", text)
        wrong = {what: got for what, _, got in evaluate.wrong_predictions(r, original)}
        # The audit ran, so its own count is not "not run"; the 3 fills and the suggestion are.
        self.assertEqual(wrong.pop("F2, gaps that settle nothing (no_leverage)"), "no usable answer")
        self.assertEqual((len(wrong), set(wrong.values())), (4, {"not run"}))
        self.assertNotIn("no such gap", text)

    def test_a_failed_impact_measures_no_counts(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P":
                raise graph.ToolError("boom")
            return value
        r, original = measure(change)
        wrong = {what: got for what, _, got in evaluate.wrong_predictions(r, original) if what.startswith("P, ")}
        self.assertEqual(wrong.pop("P, exit code of impact"), "no usable answer")
        self.assertEqual(wrong.pop("P, missed"), 9)
        self.assertEqual(wrong.pop("P, missed with digests alone"), 9)
        self.assertEqual(set(wrong.values()), {"not run"})
        self.assertLessEqual({"P, affected", "P, needs review", "P, over marked", "P, suggestion",
                              "P, units found only by their place"}, set(wrong))

    def test_a_fill_that_failed_is_listed_once(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "X" and filled == {DAY_SHA[1]}:
                raise graph.ToolError("boom")
            return value
        r, original = measure(change)
        self.assertEqual(evaluate.wrong_predictions(r, original),
                         [("X, filling %s alone (units, findings)" % evaluate.DAY1, (1, 1), "failed: boom")])

    def test_other_over_marked_units_than_foreseen_are_a_wrong_prediction(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "X":
                value[PREFIX + "raw.planes"] = value.pop(PREFIX + "analytics.stg_flights")
            return value
        r, original = measure(change)
        self.assertEqual((r["question_1"][0], r["question_2"][0]), ("yes", "yes"))
        self.assertEqual([what for what, _, _ in evaluate.wrong_predictions(r, original)],
                         ["X, which units are over-marked"])

    def test_a_finding_a_fill_takes_away_is_reported(self):
        for status in (None, "cleared"):
            def change(kind, w, filled, value, status=status):
                if kind == "impact" and w == "F2" and filled == {sha("F2")}:
                    value[short(sha("day1/scores.csv"))] = status
                    if status is None:
                        del value[short(sha("day1/scores.csv"))]
                return value
            r, original = measure(change)
            text = evaluate.report(r, original)
            self.assertIn("**A fill took findings away**", text)
            self.assertIn("- **F2**, gap 1: `day1/scores.csv`.", text)
            self.assertNotIn("does not remove over-marking", text)
            self.assertIn("These units are not truly affected", text)

    def test_only_ranked_gaps_answer_question_2(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "F2":
                for g in value["ranked"]:
                    g["at"]["artifact"] = "file:///elsewhere"
            return value
        r, original = measure(change)
        self.assertTrue(any(f.get("hit") for f in r["withdrawals"]["F2"]["fills"]))  # not named by the audit
        self.assertEqual(r["question_2"], ["not answered", ["F2: no ranked gap could be filled"]])
        self.assertIn("| F2 | gap 2 (at file:///elsewhere) | 0 | not filled: ", evaluate.report(r, original))

    def test_left_out_edges_belong_to_their_arm(self):
        def no_uri(kind, w, filled, value):
            if kind == "graph" and not any("series" in a for a in value["artifacts"]):
                value["left_out_edges"] = [{}]
            return value

        def everything(kind, w, filled, value):
            return dict(value, left_out_edges=[{}]) if kind == "graph" and len(filled) == 4 else value
        r, original = measure(no_uri)
        self.assertEqual((r["question_1"][0], r["question_2"][0]), ("yes", "yes"))
        self.assertIn("Errors in this arm: 1 edges are in left_out_edges.", evaluate.report(r, original))
        self.assertEqual(measure(everything)[0]["question_2"],
                         ["not answered", ["every digest added: 1 edges are in left_out_edges"]])

    def test_every_digest_is_reported_as_far_as_measured(self):
        def refused(kind, w, filled, value):
            if kind == "fill" and len(filled) == 4:
                raise graph.ToolError("boom")
            return value

        def one(kind, w, filled, value):
            if kind == "impact" and w == "F2" and len(filled) == 4:
                raise graph.ToolError("boom")
            return value
        r, original = measure(refused)
        text = evaluate.report(r, original)
        self.assertIn("(4 records), no unit counts could be measured. Errors: boom.", text)
        self.assertIn("| F2, units settled with every digest added | 15 | not run |", text)
        text = evaluate.report(*measure(one))
        self.assertIn("2 under F1, not measured under F2, 0 under P, 9 under W, 2 under X. Errors: F2: boom.", text)

    def test_an_error_with_every_digest_is_a_wrong_prediction_under_p_too(self):
        # P has no predicted number there, but the error alone answers question 2 with no.
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P" and len(filled) == 4:
                raise graph.ToolError("boom")
            return value
        r, original = measure(change)
        self.assertEqual(r["question_2"], ["no", ["every digest added: P: boom"]])
        self.assertEqual(evaluate.wrong_predictions(r, original),
                         [("P, units settled with every digest added", "no number given", "not run")])

    def test_a_finding_that_every_digest_takes_away_is_reported(self):
        for status in (None, "cleared"):
            def change(kind, w, filled, value, status=status):
                if kind == "impact" and w == "F2" and len(filled) == 4:
                    value[short(sha("day1/scores.csv"))] = status
                    if status is None:
                        del value[short(sha("day1/scores.csv"))]
                return value
            r, original = measure(change)
            self.assertEqual(r["question_2"][0], "yes")  # reported, not scored
            text = evaluate.report(r, original)
            self.assertIn("**A fill took findings away**", text)
            self.assertIn("- **F2**, every digest added: `day1/scores.csv`.", text)
            self.assertNotIn("does not remove over-marking", text)

    def test_a_finding_cleared_by_a_fill_is_reported(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "F2" and filled == {sha("F2")}:
                value[PREFIX + "raw.flights"] = "cleared"
            return value
        r, original = measure(change)
        text = evaluate.report(r, original)
        self.assertEqual(r["question_2"][0], "no")
        self.assertIn("**Wrongly cleared: 0** of the units above", text)
        self.assertIn("any run of `impact`: F2, gap 1: 1. ", text)
        self.assertNotIn("nothing can be cleared", text)

    def test_a_lost_edge_is_a_failure_of_question_1(self):
        def change(kind, w, filled, value):
            if kind == "graph" and "series" in value["artifacts"][1]:  # the main arm
                value["edges"].pop()
            return value
        r, _ = measure(change)
        self.assertEqual(r["question_1"], ["no", ["main: no edge for train weather of day 2"]])

    def test_any_exit_code_of_verify_is_kept(self):
        def change(kind, w, filled, value):
            return 1 if kind == "verify" and w == "main" and not filled else value
        self.assertEqual(measure(change)[0]["question_1"], ["no", ["verify exits 1"]])

    def test_an_unknown_status_is_an_error(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P":
                value[PREFIX + "raw.planes"] = "maybe"
            return value
        r, _ = measure(change)
        self.assertEqual(r["question_1"][1][0], "P: impact gives a status the study does not know: maybe")

    def test_what_the_report_says_about_clearing(self):
        self.assertIn("Wrongly cleared: 0. This is not evidence", evaluate.report(*measure()))
        for unit, wrong in (("raw.planes", 1), ("raw.weather", 0)):
            def change(kind, w, filled, value, unit=unit):
                if kind == "impact" and w == "P":
                    value[PREFIX + unit] = "cleared"
                return value
            text = evaluate.report(*measure(change))
            self.assertNotIn("nothing can be cleared", text)
            self.assertIn("**Wrongly cleared: %d** of the units above%s. " % (
                wrong, ", also counted as missed" if wrong else ""), text)
            self.assertIn("any run of `impact`: P, main arm: 1; P, no-uri arm: 1; P, every digest added: 1. ", text)

    def test_every_withdrawal_with_a_predicted_gap_needs_one(self):
        for name in ("F1", "F2", "W", "X"):
            def change(kind, w, filled, value, name=name):
                return {"ranked": [], "no_leverage": 0} if kind == "gaps" and w == name else value
            self.assertEqual(measure(change)[0]["question_2"], ["not answered", [name + ": the audit ranks no gap"]])

    def test_differences_that_decide_nothing_are_still_wrong_predictions(self):
        def more_leverage(kind, w, filled, value):
            return dict(value, no_leverage=7) if kind == "gaps" and w == "F1" else value

        def one_more_place(kind, w, filled, value):
            if kind == "impact" and w == "F1" and not any(a == short(DAY_SHA[1]) for a in value) \
                    and short(sha("day1/weather.model")) not in value:  # the no-uri arm
                value[short(sha("day1/weather.model"))] = "affected"
            return value

        def same_gap_twice(kind, w, filled, value):
            if kind == "gaps" and w == "F1":
                value["ranked"].append(copy.deepcopy(value["ranked"][0]))
            return value
        for change, what in ((more_leverage, "F1, gaps that settle nothing (no_leverage)"),
                             (one_more_place, "F1, missed in the no-uri arm"),
                             (same_gap_twice, "F1, filling %s alone (units, findings)" % evaluate.DAY1)):
            r, original = measure(change)
            self.assertEqual((r["question_1"][0], r["question_2"][0]), ("yes", "yes"))
            self.assertEqual([w for w, _, _ in evaluate.wrong_predictions(r, original)], [what])
        self.assertEqual(evaluate.wrong_predictions(r, original)[0][2], "2 gaps: 1, 1; 1, 1")

        r, original = measure()
        r["withdrawals"]["P"]["impact_exit"] = 0
        r["withdrawals"]["P"]["criteria_differ"] = ["raw.planes"]
        self.assertEqual([w for w, _, _ in evaluate.wrong_predictions(r, original)], ["P, exit code of impact"])
        self.assertIn("differ on P: `raw.planes`.", evaluate.report(r, original))

    def test_a_miss_comes_before_not_answered(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "F1":
                return {"ranked": [], "no_leverage": 2}
            if kind == "impact" and w == "X" and filled == {DAY_SHA[1]}:
                value.pop(PREFIX + "raw.exclusions")
            return value
        self.assertEqual(measure(change)[0]["question_2"][0], "no")

    def test_a_suggestion_that_names_no_export_has_both_filled(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "F2":
                value["ranked"].pop()
                value["suggestion"] = None
            return value
        r, original = measure(change)
        self.assertEqual([f["what"] for f in r["withdrawals"]["F2"]["fills"]],
                         ["gap 1", "not named by the audit", "not named by the audit"])
        self.assertEqual([w for w, _, _ in evaluate.wrong_predictions(r, original)],
                         ["F2, suggestion (units, findings)"])

    def test_an_export_under_not_ranked_is_not_filled(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "W":
                value["not_ranked"] = [{"gap": "version_unknown", "reason": "too costly",
                                        "at": {"artifact": WEATHER_PLACE, "version": short(DAY_SHA[2])}}]
            return value
        r, original = measure(change)
        self.assertEqual([f["what"] for f in r["withdrawals"]["W"]["fills"]], ["gap 1", "gap 2", "suggestion"])
        self.assertIn("| W | weather_features.csv | version_unknown | too costly |", evaluate.report(r, original))

    def test_an_unforeseen_over_marked_unit_gets_no_cause(self):
        def change(kind, w, filled, value):
            if kind == "impact" and w == "P":
                value[PREFIX + "landing.weather"] = "affected"
            return value
        r, original = measure(change)
        self.assertIn("**P**, 1 unit with no cause foreseen: `landing.weather`", evaluate.report(r, original))

    def test_audit_and_impact_must_agree(self):
        def run(self, args, allowed=(0,)):
            rc, out = FakeTool.run(self, args, allowed)
            return rc, out.replace('"needs_review"', '"affected"') if args[0] == "audit" else out
        original, truth, events = fake_records()
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(graph, "Workspace", type("Tool", (FakeTool,), {"run": run})):
            write_records(d, original, truth, events)
            r = analysis.measure("unused", d)
        self.assertEqual(r["question_2"][0], "no")
        self.assertIn("audit and impact give different findings", r["question_2"][1][0])

    def test_a_cut_list_of_findings_is_an_error(self):
        def change(kind, w, filled, value):
            if kind == "gaps" and w == "W":
                value["ranked"][0]["findings"].pop()
            return value
        self.assertEqual(measure(change)[0]["question_2"], ["no", ["W, audit: a gap lists 3 findings of 4"]])

    def test_refuses_any_other_period(self):
        for which in (0, 1):
            parts = list(fake_records())
            parts[which]["period"] = "dev"
            with tempfile.TemporaryDirectory() as d, mock.patch.object(graph, "Workspace") as tool:
                write_records(d, *parts)
                with self.assertRaisesRegex(analysis.Refused, "period 'dev'"):
                    analysis.measure("unused", d)
                tool.assert_not_called()

    def test_refuses_records_of_two_runs(self):
        original, truth, events = fake_records()
        original["steps"][0]["run_id"] = "of another run"
        with tempfile.TemporaryDirectory() as d:
            write_records(d, original, truth, events)
            with self.assertRaisesRegex(analysis.Refused, "not of one run"):
                analysis.measure("unused", d)


class Parts(unittest.TestCase):
    def test_the_stronger_status_counts_and_a_place_is_named(self):
        original, _, events = fake_records()
        places = analysis.unit_places(original, analysis.table_prefix(events))
        self.assertEqual(places["day1/scores.csv"], "file:///w/scores/scores.csv")
        self.assertEqual(places["raw.planes"], PREFIX + "raw.planes")
        unit = "day1/weather_features.csv"
        for by_digest, by_place, want in (
                ("needs_review", "affected", ("affected", "digest")), ("affected", "needs_review", ("affected", "digest")),
                (None, "needs_review", ("needs_review", "place")), (None, None, (None, None)),
                ("cleared", None, ("cleared", "digest"))):
            statuses = {k: s for k, s in (("v", by_digest), (WEATHER_PLACE, by_place)) if s}
            got = analysis.match(original, places, {DAY_SHA[1]: "v"}, statuses)
            self.assertEqual((got[unit]["status"], got[unit]["by"]), want)
            self.assertEqual(got[unit]["by_digest"], by_digest)
            self.assertEqual(got["day2/weather_features.csv"]["status"], by_place)  # never another version

    def test_which_record_a_gap_asks_for(self):
        M = analysis.Missing
        missing = [M("r1", "inputs", "/a", "file:///a", "1"), M("r2", "outputs", "/a", "file:///a", "1"),
                   M("r3", "outputs", "/a", "file:///a", "2")]
        ids = {"v1": "1", "v2": "2", "v3": "3"}

        def ask(kind, **at):
            return [m.run for m in analysis.records_for({"gap": kind, "at": at}, missing, ids)[0]]
        self.assertEqual(ask("version_unknown", artifact="file:///a", version="v1"), ["r1", "r2"])
        self.assertEqual(ask("version_unknown", artifact="file:///a", version="v2"), ["r3"])
        self.assertEqual(ask("version_unknown", artifact="file:///a", version="v3"), [])
        self.assertEqual(ask("version_unknown", artifact="file:///a", version="gone"), [])
        self.assertEqual(ask("by_name", run="r1", input="file:///a"), ["r1"])
        self.assertEqual(ask("by_name", run="r1", input="file:///a", written_by="r2"), ["r1", "r2"])
        self.assertEqual(ask("two_versions", run="r1", artifact="file:///a", version="v1"), [])

    def test_a_hit(self):
        up = ["needs_review", "affected"]
        for changed, findings, want in (({"a": up}, ["a"], True), ({"a": up, "b": up}, ["a"], False),
                                        ({}, ["a"], False), ({}, [], True), ({"a": up}, [], False),
                                        ({"a": up}, ["b"], False),
                                        ({"a": up, "b": ["needs_review", None]}, ["a"], False),
                                        ({"a": ["affected", "needs_review"]}, ["a"], False)):
            self.assertEqual(analysis.hit(changed, findings=findings), want, (changed, findings))
        self.assertTrue(analysis.hit({"a": up, "b": up}, settles=2))
        self.assertFalse(analysis.hit({"a": up}, settles=2))
        self.assertFalse(analysis.hit({"a": up, "b": ["affected", None]}, settles=1))

    def test_changes_keep_new_findings_apart(self):
        self.assertEqual(analysis.changes({"a": "needs_review", "b": "affected"}, {"a": "affected", "c": "affected"}),
                         ({"a": ["needs_review", "affected"], "b": ["affected", None]}, {"c": "affected"}))

    def test_digests_are_added_to_copies_of_the_named_runs_only(self):
        original, _, events = fake_records()
        kept = copy.deepcopy(events)
        digests = analysis.event_digests(events, original)
        missing = analysis.missing_digests(events, digests)
        self.assertEqual([m.run for m in missing], ["export-weather-1", "export-weather-2", "load-F2", "load-W"])
        again = analysis.with_digests(events, missing[2:3])
        self.assertEqual([e["run"]["runId"] for e in again], ["load-F2"] * 2)
        for e in again:
            self.assertEqual(e["inputs"][0]["facets"][check_events.FACET]["sha256"], sha("F2"))
            self.assertEqual(e["inputs"][0]["facets"][check_events.FACET]["_schemaURL"],
                             producer.origin_trace_facet.SCHEMA_URL)
        self.assertEqual(events, kept)

    def test_graph_check(self):
        original = fake_records()[0]
        tool = FakeTool(None, None, "main", None)
        self.assertEqual(graph.check(tool.graph(), original, "main"), [])
        g = tool.graph()
        g["left_out_edges"] = [{}]
        g["edges"][0]["evidence"][0]["verification"] = "unsigned"
        g["edges"].pop()
        g["artifacts"].pop()
        self.assertEqual(len(graph.check(g, original, "main")), 4)
        # The attestations of one arm in the graph of the other.
        other = FakeTool(None, None, "no-uri", None).graph()
        self.assertEqual(graph.check(other, original, "no-uri"), [])
        self.assertEqual(graph.check(other, original, "main"),
                         ["main: the input of train weather of day %d is not linked to its place" % d for d in (1, 2)])
        self.assertEqual(graph.check(tool.graph(), original, "no-uri"),
                         ["no-uri: the input of train weather of day %d is linked to its place" % d for d in (1, 2)])

    def test_exit_codes_and_messages_of_the_tool(self):
        w = object.__new__(graph.Workspace)
        w.binary, w.path = "unused", "."

        def run(code, err, args=("import", "openlineage", "x"), allowed=(0,)):
            ran = mock.Mock(returncode=code, stdout=b"out", stderr=err)
            with mock.patch.object(graph.subprocess, "run", return_value=ran):
                return w.verify() if args is None else w.run(list(args), allowed)
        for code, err, want in (
                (1, b"warning: a\nerror: b | c\nerror: nothing written\n", "exit 1: error: b / c"),
                (1, b"x [issue]\ny\n", r"exit 1: x \[issue\]"), (1, b"", "exit 1: no message"),
                (2, b"warning: a\npanic: nil\n\ngoroutine 1", "exit 2: panic: nil")):
            with self.assertRaisesRegex(graph.ToolError, r"\Aorigin-trace import openlineage: %s\Z" % want):
                run(code, err)
        self.assertEqual(run(3, b"", allowed=(0, 3)), (3, "out"))
        # A wrong command line is a fault of the study, not of the tool.
        for args in (("impact", "-x"), None):
            with self.assertRaisesRegex(RuntimeError, "the study uses the tool wrongly"):
                run(2, b"usage: x", args)
        self.assertEqual([run(code, b"error: x", None) for code in (0, 1, 3, 4)], [0, 1, 3, 4])

    def test_the_import_step_fails_on_a_problem(self):
        def run(change):
            attrs = {"change": staticmethod(change)}
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(graph, "Workspace", type("Tool", (FakeTool,), attrs)), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                write_records(d, *fake_records())
                return graph.main(["unused", d]), err.getvalue()
        self.assertEqual(run(lambda kind, w, filled, value: value), (0, ""))
        rc, err = run(lambda kind, w, filled, value: 4 if kind == "verify" and w == "no-uri" else value)
        self.assertEqual((rc, err), (1, "no-uri: verify exits 4\n"))
        rc, err = run(lambda kind, w, filled, value: dict(value, edges=[]) if kind == "graph" else value)
        self.assertEqual((rc, err.count("no edge for train")), (1, 8))

    def test_the_build_information_of_a_binary(self):
        for modified, want in (("false", ("abc", False)), ("true", ("abc", True))):
            lines = ["x: go1.27.5", "\tpath\t" + evaluate.COMMAND,
                     "\tbuild\t-ldflags=\"-X a=b\"", "\tbuild\tvcs.revision=abc",
                     "\tbuild\tvcs.modified=" + modified, ""]
            ran = mock.Mock(stdout="\n".join(lines).encode())
            with mock.patch.object(evaluate.subprocess, "run", return_value=ran):
                self.assertEqual(evaluate.built_from("x"), want)
            # Another command of the same commit.
            ran.stdout = ran.stdout.replace(b"cmd/origin-trace", b"cmd/origin-trace-x")
            with mock.patch.object(evaluate.subprocess, "run", return_value=ran):
                self.assertEqual(evaluate.built_from("x"), (None, True))
        with mock.patch.object(evaluate.subprocess, "run", return_value=mock.Mock(stdout=b"x: go1.27.5\n")):
            self.assertEqual(evaluate.built_from("x"), (None, True))


class Predictions(unittest.TestCase):
    """The numbers in evaluate.py are those of PREDICTIONS.md."""

    def setUp(self):
        with open(os.path.join(STUDY, "PREDICTIONS.md"), encoding="utf-8") as f:
            self.rows = [[c.strip() for c in line.strip().strip("|").split("|")] for line in f if line.startswith("|")]

    def test_units(self):
        found = {r[0].split()[0]: tuple(int(c) for c in r[1:]) for r in self.rows
                 if len(r) == 6 and r[0].split()[0] in evaluate.PREDICTED_UNITS}
        self.assertEqual(found, evaluate.PREDICTED_UNITS)
        total = next(r for r in self.rows if r[0].startswith("**Total**"))
        self.assertEqual([int(c.strip("*")) for c in total[1:]],
                         [sum(p[i] for p in evaluate.PREDICTED_UNITS.values()) for i in range(5)])

    def test_gaps(self):
        alone, suggestion = {w: {} for w in evaluate.PREDICTED_ALONE}, {"P": None}
        for withdrawn, what, units, findings in (r for r in self.rows if len(r) == 4):
            if not re.fullmatch(r"[FPWX]\d?(, X)?", withdrawn):
                continue
            for w in withdrawn.split(", "):
                if what == "no gap":
                    continue
                number = None if units in ("none made", "-") else (int(units), int(findings))
                load = evaluate.FLIGHTS if w == "F2" else evaluate.WEATHER
                if what.startswith("the audit's suggestion"):
                    suggestion[w] = number and (load,) + number
                elif "either day" in what:
                    alone[w].update({evaluate.DAY1: number, evaluate.DAY2: number})
                elif "of day" in what:
                    alone[w][evaluate.DAY1 if "of day 1" in what else evaluate.DAY2] = number
                else:
                    alone[w][load] = number
        self.assertEqual(alone, evaluate.PREDICTED_ALONE)
        self.assertEqual(suggestion, evaluate.PREDICTED_SUGGESTION)


class CommandLine(unittest.TestCase):
    def run_main(self, root, *args, built=("abc", False)):
        with mock.patch.object(evaluate, "RESULTS", os.path.join(root, "results")), \
                mock.patch.object(evaluate, "REPORT", os.path.join(root, "report.md")), \
                mock.patch.object(graph, "Workspace", FakeTool), \
                mock.patch.object(evaluate, "built_from", return_value=built), \
                mock.patch.object(evaluate.subprocess, "run", return_value=mock.Mock(stdout=b"v1\n")), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            return evaluate.main(["--bin", "unused"] + list(args)), out.getvalue() + err.getvalue()

    def test_measure_once_then_check(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(self.run_main(root, "--check")[0], 0)  # nothing there yet
            os.makedirs(os.path.join(root, "results", "records"))
            self.assertEqual(self.run_main(root, "--check")[0], 1)  # records without results
            write_records(os.path.join(root, "results", "records"), *fake_records())
            for built in (("other", False), ("abc", True), (None, True)):
                rc, out = self.run_main(root, "--commit", "abc", built=built)
                self.assertEqual(rc, 1)
                self.assertIn("not a clean build of origin-trace at abc", out)
            self.assertEqual(self.run_main(root, "--commit", "abc")[0], 0)
            rc, out = self.run_main(root, "--commit", "abc")
            self.assertEqual(rc, 1)
            self.assertIn("measures once", out)
            self.assertEqual(self.run_main(root, "--check")[0], 0)
            results = os.path.join(root, "results", "results.json")
            with open(results, encoding="utf-8") as f:
                kept = f.read()
            with open(results, "w", encoding="utf-8", newline="\n") as f:
                f.write(kept.replace('"impact_exit": 3', '"impact_exit": 0', 1))
            self.assertEqual(self.run_main(root, "--check")[0], 1)
            with open(results, "w", encoding="utf-8", newline="\n") as f:
                f.write(kept)
            self.assertEqual(self.run_main(root, "--check")[0], 0)
            report = os.path.join(root, "report.md")
            with open(report, encoding="utf-8") as f:
                text = f.read()
            self.assertIn("origin-trace `v1`, commit `abc`", text)
            with open(report, "w", encoding="utf-8", newline="\n") as f:
                f.write(text.replace("**yes**", "**no**", 1))
            self.assertEqual(self.run_main(root, "--check")[0], 1)
            os.remove(report)
            self.assertEqual(self.run_main(root, "--check")[0], 1)

    def test_a_crash_of_the_report_keeps_the_results(self):
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "results", "records"))
            write_records(os.path.join(root, "results", "records"), *fake_records())
            with mock.patch.object(evaluate, "report", side_effect=KeyError("bug")), self.assertRaises(KeyError):
                self.run_main(root, "--commit", "abc")
            with open(os.path.join(root, "results", "results.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f)["measured_with"], {"version": "v1", "commit": "abc", "run": ""})
            rc, out = self.run_main(root, "--commit", "abc")
            self.assertEqual(rc, 1)
            self.assertIn("measures once", out)

    def test_dev_records_are_refused(self):
        original, truth, events = fake_records()
        original["period"] = truth["period"] = "dev"
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "results", "records"))
            write_records(os.path.join(root, "results", "records"), original, truth, events)
            rc, out = self.run_main(root, "--commit", "abc")
            self.assertEqual(rc, 1)
            self.assertIn("not measured", out)
            self.assertFalse(os.path.exists(os.path.join(root, "report.md")))


class ExampleTool(graph.Workspace):
    """A workspace on examples/uri-join: its attestations are those of examples/slsa-build."""

    def __init__(self, path):
        self.binary, self.path = BIN, path
        signed = os.path.join(REPO, "examples", "slsa-build")
        for source, name in ((os.path.join(signed, "preprocess.intoto.jsonl"), "preprocess.intoto.jsonl"),
                             (os.path.join(signed, "train.intoto.jsonl"), "train.intoto.jsonl"),
                             (os.path.join(signed, "trust.json"), graph.TRUST),
                             (os.path.join(REPO, "examples", "uri-join", "events.jsonl"), "events.jsonl")):
            shutil.copyfile(source, os.path.join(path, name))
        self.run(["import", "intoto", "preprocess.intoto.jsonl", "train.intoto.jsonl", "-into", graph.GRAPH,
                  "-trust", graph.TRUST])
        self.run(["import", "openlineage", "events.jsonl", "-into", graph.GRAPH])


@needs_tool
class RealTool(unittest.TestCase):
    def test_a_gap_of_an_example_is_filled_as_predicted(self):
        event = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
        with tempfile.TemporaryDirectory() as tmp:
            w = ExampleTool(tmp)
            self.assertEqual(w.verify(), 0)
            before, rc = analysis.impact(w, event)
            self.assertEqual((rc, sorted(before.values())), (3, ["affected", "needs_review", "needs_review"]))
            gaps = analysis.audit_gaps(w, event, before)
            self.assertEqual((len(gaps["ranked"]), gaps["no_leverage"], gaps["suggestion"]), (1, 0, None))
            g = gaps["ranked"][0]
            digest_of = {i: s for s, i in graph.by_digest(w.graph()).items()}
            with open(os.path.join(tmp, "events.jsonl"), encoding="utf-8") as f:
                events = [json.loads(line) for line in f if line.strip()]
            export = next(e for e in events if e.get("outputs"))
            name = export["outputs"][0]["name"]
            missing = analysis.missing_digests(
                events, {(export["run"]["runId"], name): digest_of[g["at"]["version"]]})
            fills, why = analysis.records_for(g, missing, digest_of)
            self.assertEqual((len(fills), why), (1, None))
            got = analysis.fill(w, "one", event, before, fills, events, lambda graph_, statuses: {
                u: {"status": None} for u in groundtruth.UNITS})
            self.assertTrue(analysis.hit(got["changed"], findings=g["findings"]))
            self.assertEqual((len(got["changed"]), got["verify"], got["left_out_edges"]), (2, 0, 0))
            # The version the fill records is a finding that was not there before.
            self.assertEqual(got["new"], {g["at"]["version"]: "affected"})
            # Nothing is built from the trained model: the tool writes no findings as null.
            last = "dataset_right_revoked:sha256:a3bc7702f692"
            self.assertEqual(analysis.impact(w, last), ({}, 0))
            self.assertEqual(analysis.audit_gaps(w, last, {})["ranked"], [])
            # The copy was filled, not the graph.
            self.assertEqual(analysis.impact(w, event)[0], before)

    def test_an_error_of_the_tool_is_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = ExampleTool(tmp)
            with self.assertRaisesRegex(graph.ToolError, r"\Aorigin-trace impact: exit 1: [^\n|]+\Z"):
                analysis.impact(w, "dataset_right_revoked:nowhere")
            os.remove(os.path.join(tmp, "train.intoto.jsonl"))
            self.assertNotEqual(w.verify(), 0)  # the real exit code, not an assumed one

    def test_an_audit_that_exits_4_still_has_its_report(self):
        event = "dataset_right_revoked:postgres://db.example.com:5432/app.public.photo_uploads"
        with tempfile.TemporaryDirectory() as tmp:
            w = ExampleTool(tmp)
            before, _ = analysis.impact(w, event)
            os.remove(os.path.join(tmp, "train.intoto.jsonl"))
            self.assertEqual(w.verify(), 4)
            self.assertEqual(w.run(["audit", "-g", graph.GRAPH, "-e", event, "-trust", graph.TRUST, "-format", "json"],
                                   allowed=None)[0], 4)
            self.assertEqual(len(analysis.audit_gaps(w, event, before)["ranked"]), 1)

    @unittest.skipUnless(shutil.which("go"), "signing needs Go")
    def test_both_arms_are_signed_with_one_key(self):
        original = fake_records()[0]
        with tempfile.TemporaryDirectory() as out:
            for day in (1, 2):
                for name in ("exports/plane_features.csv", "exports/weather_features.csv", "models/plane.model",
                             "models/weather.model"):
                    path = os.path.join(out, "original", "files", "day%d" % day, *name.split("/"))
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w", encoding="utf-8", newline="\n") as f:
                        f.write("day%d/%s" % (day, os.path.basename(name)))  # what sha() hashes
            write_records(os.path.join(out, "original"), original, {}, [])
            write_records(out, original, {"period": "study"}, [])
            for who in records.EVENTS:
                open(os.path.join(out, "original", "events-%s.jsonl" % who), "a", encoding="utf-8").close()
            kept = os.path.join(out, "records")
            records.collect(BIN, out, kept)
            self.assertEqual(sorted(os.listdir(kept)), sorted(
                ["events-%s.jsonl" % who for who in records.EVENTS] + records.attestations("main")
                + records.attestations("no-uri") + ["ground-truth.json", "manifest.json", records.PUBLIC_KEY]))
            for arm, uri in (("main", "file:///w/exports/weather_features.csv"), ("no-uri", None)):
                with tempfile.TemporaryDirectory() as tmp, \
                        mock.patch.object(records, "EVENTS", ()), \
                        mock.patch.object(graph.Workspace, "run", autospec=True, side_effect=only_attestations):
                    w = graph.Workspace(BIN, kept, arm, tmp)
                    g = w.graph()
                    self.assertEqual(w.verify(), 0)
                edges = [(e["from"], e["to"]) for e in g["edges"]]
                self.assertEqual(len(edges), 4)
                self.assertIn((short(DAY_SHA[1]), short(sha("day1/weather.model"))), edges)
                self.assertEqual({ev["verification"] for e in g["edges"] for ev in e["evidence"]}, {"valid"})
                source = next(a for a in g["artifacts"] if a["id"] == short(DAY_SHA[1]))
                self.assertEqual([s["series"] for s in source.get("series", [])], [uri] if uri else [])
            # A kept file that is not the one the step read stops the signing.
            with open(os.path.join(out, "original", "files", "day1", "models", "plane.model"), "a") as f:
                f.write("x")
            with self.assertRaisesRegex(ValueError, "the kept models/plane.model"):
                records.collect(BIN, out, os.path.join(out, "again"))


REAL_RUN = graph.Workspace.run


def only_attestations(w, args, allowed=(0,)):
    """Workspace.run without the import of the (empty) event files."""
    return (0, "") if args[:2] == ["import", "openlineage"] else REAL_RUN(w, args, allowed)


if __name__ == "__main__":
    unittest.main()
