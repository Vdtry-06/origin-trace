"""Measure case study 2 and write its report.

  python3 case-study-2/evaluate.py --bin <origin-trace> --commit <sha> [--run <url>]   # measure, once
  python3 case-study-2/evaluate.py --bin <origin-trace> --check                        # CI: same again

Reads the records in case-study-2/results/records (written by records.py),
runs every analysis and fill (analysis.py), and writes
case-study-2/results/results.json and docs/case-study-2.md. With --check it
does all of it again and fails if either file would differ; the version that
was measured is then taken from the committed results. It measures once: with
results in place, it refuses to write new ones. Standard library only.
"""

import argparse
import difflib
import json
import os
import subprocess
import sys

import analysis

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
REPORT = os.path.join(os.path.dirname(HERE), "docs", "case-study-2.md")
WITHDRAWN = {"F1": "January flights", "F2": "February flights", "P": "planes", "W": "weather", "X": "exclusions"}

# Transcribed from PREDICTIONS.md, which was committed before the code; a test
# compares the two tables. Columns: truly affected, affected, needs review,
# over-marked, missed.
COLUMNS = ("truly_affected", "affected", "needs_review", "over_marked", "missed")
PREDICTED_UNITS = {"F1": (15, 13, 2, 0, 0), "F2": (10, 0, 15, 5, 0), "P": (9, 9, 0, 0, 0), "W": (9, 0, 9, 0, 0),
                   "X": (2, 13, 2, 13, 0)}
DAY1, DAY2 = "weather_features.csv of day 1", "weather_features.csv of day 2"
FLIGHTS, WEATHER = "February load", "weather load"
# {withdrawal: {what is filled: (units settled, findings the audit counts)}}.
PREDICTED_ALONE = {
    "F1": {DAY1: (1, 1), DAY2: (1, 1)}, "X": {DAY1: (1, 1), DAY2: (1, 1)}, "P": {},
    "F2": {FLIGHTS: (13, 12), DAY1: (0, 0), DAY2: (0, 0)}, "W": {WEATHER: (5, 4), DAY1: (0, 0), DAY2: (0, 0)}}
# {withdrawal: (the load in the suggestion, with one weather_features.csv; units; findings)}.
PREDICTED_SUGGESTION = {"F1": None, "X": None, "P": None, "F2": (FLIGHTS, 14, 13), "W": (WEATHER, 7, 6)}
PREDICTED_NO_LEVERAGE = {"F1": 1, "F2": 1, "W": 1, "X": 0, "P": 0}
PREDICTED_ALL_DIGESTS = {"F1": 2, "X": 2, "F2": 15, "W": 9}  # P has no gap, and no number
PREDICTED_DIGEST_ONLY_MISSED = {"F1": 2, "F2": 1, "P": 0, "W": 2, "X": 0}
PREDICTED_NO_URI_MISSED = {
    "F1": ["day1/weather.model", "day2/weather.model"], "F2": ["day2/weather.model"], "P": [], "X": [],
    "W": ["day1/weather.model", "day1/scores.csv", "day2/weather.model", "day2/scores.csv"]}
PREDICTED_NO_URI_TOTALS = {"over_marked": 15, "needs_review": 18}
PREDICTED_BY_PLACE = ["day1/weather_features.csv", "day2/weather_features.csv"]

# Why a unit was expected to be over-marked. One that is not here has no explanation in the report.
DAY1_FILES = [u for u in analysis.UNITS if u.startswith("day1/")]
CAUSES = {
    "F2": (DAY1_FILES, "the tables have no versions, so the tool cannot tell the two days apart"),
    "X": ([u for u in analysis.UNITS if "/" in u or u.startswith("analytics.")],
          "the list was read but matches no row; the records say that it was read, not that it had no effect"),
}


def count(value):
    return len(value) if isinstance(value, list) else value


def filled(entry, manifest):
    """What a fill adds, in the words of PREDICTIONS.md."""
    shas = {manifest["units"]["day1/weather_features.csv"]["sha256"]: DAY1,
            manifest["units"]["day2/weather_features.csv"]["sha256"]: DAY2,
            manifest["deliveries"]["F2"]["sha256"]: FLIGHTS, manifest["deliveries"]["W"]["sha256"]: WEATHER}
    return sorted({shas.get(r["sha256"], r["place"]) for r in entry["records"]})


def wrong_predictions(r, manifest):
    """[(what, predicted, measured)] for everything PREDICTIONS.md gives and the run did not confirm."""
    wrong = []

    def compare(what, predicted, measured):
        if predicted != measured:
            wrong.append((what, predicted, measured))

    for w, e in r["withdrawals"].items():
        no_answer = e["impact_exit"] is None
        for column, n in zip(COLUMNS, PREDICTED_UNITS[w]):
            # Without an answer every truly affected unit counts as missed, by the design; the rest was not measured.
            compare("%s, %s" % (w, column.replace("_", " ")), n,
                    "not run" if no_answer and column not in ("truly_affected", "missed") else
                    count(e["main"][column]))
        expected = sorted(CAUSES.get(w, ([], ""))[0])
        if len(e["main"]["over_marked"]) == len(expected):  # another number is listed above
            compare("%s, which units are over-marked" % w, expected, sorted(e["main"]["over_marked"]))
        compare("%s, exit code of impact" % w, 3, "no usable answer" if no_answer else e["impact_exit"])
        compare("%s, units found only by their place" % w, [] if w == "P" else PREDICTED_BY_PLACE,
                "not run" if no_answer else e["by_place_only"])
        compare("%s, missed with digests alone" % w, PREDICTED_DIGEST_ONLY_MISSED[w], len(e["digest_only"]["missed"]))
        compare("%s, missed in the no-uri arm" % w, sorted(PREDICTED_NO_URI_MISSED[w]),
                "not run" if e["no_uri_exit"] is None else sorted(e["no_uri"]["missed"]))
        no_audit = "error" in e["gaps"]
        compare("%s, gaps that settle nothing (no_leverage)" % w, PREDICTED_NO_LEVERAGE[w],
                e["gaps"]["no_leverage"] if not no_audit else "not run" if no_answer else "no usable answer")
        alone, suggestion = {}, "not run" if no_audit else None
        for f in e["fills"]:
            what = filled(f, manifest)
            if "not_filled" in f:
                got = "not filled: " + f["not_filled"]
            else:
                got = "failed: " + f["error"] if "error" in f else (len(f["units_settled"]), f["predicted"])
            if f["what"] == "suggestion":
                suggestion = (what, got)
            else:
                alone.setdefault(" and ".join(what) or f["what"], []).append(got)
        for what in sorted(set(alone) | set(PREDICTED_ALONE[w])):
            # Two gaps may ask for the same record: both are listed, and that is not as predicted.
            got = alone.get(what, ["not run" if no_audit else "no such gap"])
            compare("%s, filling %s alone (units, findings)" % (w, what), PREDICTED_ALONE[w].get(what, "no such gap"),
                    got[0] if len(got) == 1 else "%d gaps: %s" % (len(got), "; ".join(show(g) for g in got)))
        want = PREDICTED_SUGGESTION[w]
        if want is None:
            compare("%s, suggestion" % w, None, suggestion)
        else:
            ok = isinstance(suggestion, tuple) and suggestion[0] in (sorted([want[0], DAY1]), sorted([want[0], DAY2]))
            if not ok or suggestion[1] != want[1:]:
                wrong.append(("%s, suggestion (units, findings)" % w, "the %s and one weather_features.csv, %s" % (
                    want[0], want[1:]), suggestion))
        for f in e["fills"]:
            if f.get("hit") is False and "error" not in f:  # the numbers can be right and the findings wrong
                compare("%s, %s: exactly the findings the audit counts, and no other change" % (w, f["what"]),
                        "yes", "no")
        settled = r["all_digests"]["units_settled"][w]
        if settled is None or w in PREDICTED_ALL_DIGESTS:
            compare("%s, units settled with every digest added" % w, PREDICTED_ALL_DIGESTS.get(w, "no number given"),
                    "not run" if settled is None else len(settled))
    for column, n in PREDICTED_NO_URI_TOTALS.items():
        compare("no-uri arm, %s in total" % column.replace("_", " "), n,
                "not run for every withdrawal" if any(e["no_uri_exit"] is None for e in r["withdrawals"].values())
                else total(r, "no_uri", column))
    codes = [("main arm", r["verify"]["main"]), ("no-uri arm", r["verify"]["no-uri"]),
             ("every digest added", r["all_digests"]["verify"])]
    codes += [("%s, %s" % (w, f["what"]), f["verify"]) for w, e in r["withdrawals"].items() for f in e["fills"]
              if "verify" in f]
    for what, code in codes:
        compare("exit code of verify, " + what, 0, "not run" if code is None else code)
    return wrong


# --- the report --------------------------------------------------------------

def plural(n, noun, many=None):
    return "%d %s" % (n, noun if n == 1 else many or noun + "s")


def units(names):
    return ", ".join("`%s`" % n for n in names) or "none"


def table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + [
        "| " + " | ".join(str(c) for c in row) + " |" for row in rows] + [""]


def total(r, arm, column):
    return sum(count(e[arm][column]) for e in r["withdrawals"].values())


def answer(question):
    verdict, why = question
    return "**%s**%s" % (verdict, "." if not why else ": " + "; ".join(why) + ".")


def over_marked(w, e):
    """What to say about the over-marked units of one withdrawal."""
    got = e["main"]["over_marked"]
    expected, why = CAUSES.get(w, ([], ""))
    known, other = [u for u in got if u in expected], [u for u in got if u not in expected]
    out = []
    if known:
        out.append("- **%s**, %s: %s. Cause: %s." % (w, plural(len(known), "unit"), units(known), why))
    if other:
        out.append("- **%s**, %s with no cause foreseen: %s." % (w, plural(len(other), "unit"), units(other)))
    return out


def fill_rows(r, manifest):
    rows = []
    for w, e in r["withdrawals"].items():
        for f in e["fills"]:
            what = {"suggestion": "the suggestion: "}.get(f["what"], "")
            what += " and ".join(filled(f, manifest)) or f["what"]
            if f["what"].startswith("gap ") and not f["records"]:
                at = e["gaps"]["ranked"][int(f["what"][4:]) - 1]["at"]
                place = at.get("artifact") or at.get("input")
                what += " (at %s)" % e["names"].get(place, place)
            if not f["ranked"]:
                what += " (not named by the audit)"
            if "hit" not in f:
                rows.append((w, what, f["predicted"], "not filled: " + f["not_filled"], "-", "-", "not scored"))
                continue
            if "error" in f:
                rows.append((w, what, f["predicted"], "failed: " + f["error"], "-", "-", "**miss**"))
                continue
            rows.append((w, what, f["predicted"], len([c for c in f["changed"].values()
                                                       if c == ["needs_review", "affected"]]),
                         len(f["units_settled"]), len(f["new"]), "hit" if f["hit"] else "**miss**"))
    return rows


def cleared_note(r):
    wrong = total(r, "main", "wrong_cleared")
    found = []
    for w, e in r["withdrawals"].items():
        found += ["%s, %s: %d" % (w, where, len(ids)) for where, ids in e["cleared"].items() if ids]
        found += ["%s, %s: %d" % (w, f["what"], len(f["cleared"])) for f in e["fills"] if f.get("cleared")]
    if not found:
        return ("Wrongly cleared: 0. This is not evidence: no influence is measured in this study, so nothing can be "
                "cleared.")
    return ("**Wrongly cleared: %d** of the units above%s. Findings reported as `cleared` in "
            "any run of `impact`: %s. The design expected none, because no influence is measured in this study." % (
                wrong, ", also counted as missed" if wrong else "", "; ".join(found)))


def newly_wrong(r):
    """{withdrawal: units not truly affected that some fill moved from needs_review to affected}."""
    out = {}
    for w, e in r["withdrawals"].items():
        moved = {u for f in e["fills"] for u in f.get("units_settled", [])} - set(e["truth"])
        if moved:
            out[w] = [u for u in analysis.UNITS if u in moved]
    return out


def removed(r):
    """["withdrawal, fill: findings"] for findings that a fill made disappear or cleared."""
    out = []
    for w, e in r["withdrawals"].items():
        gone = [(f["what"], analysis.taken_away(f.get("changed", {}))) for f in e["fills"]]
        gone.append(("every digest added", r["all_digests"]["taken_away"][w]))
        out += ["- **%s**, %s: %s." % (w, what, units(e["names"].get(a, a) for a in found))
                for what, found in gone if found]
    return out


def without_uri(r):
    """The sentences on the two weaker ways to measure, under the answers."""
    if r["errors"]["no-uri"]:
        other = ("The [no-uri arm](#without-the-uri), where the signed attestations lack the uri of the input, had "
                 "errors, so it does not show what the uri is worth.")
    else:
        other = ("Without the uri of the input in the signed attestations (the [no-uri arm](#without-the-uri)), the "
                 "tool misses %s." % plural(total(r, "no_uri", "missed"), "truly affected unit"))
    return "%s Counting files by digest alone, the main arm misses %d." % (other, total(r, "digest_only", "missed"))


def all_digests(r):
    """The sentences on the graph with every missing digest."""
    got = r["all_digests"]
    what = "every missing digest added at once (%s)" % plural(got["records"], "record")
    if all(u is None for u in got["units_settled"].values()):
        out = "With %s, no unit counts could be measured." % what
    else:
        out = "With %s, the units that become affected are: %s." % (what, ", ".join(
            "%s under %s" % ("not measured" if u is None else len(u), w) for w, u in got["units_settled"].items()))
    if got["errors"]:
        out += " Errors: %s." % "; ".join(got["errors"])
    return out + (" The audit gives no number for this, so the units are not scored; an error, or a `verify` that does "
                  "not exit 0, still counts as a failure.")


def report(r, manifest):
    w_all = r["withdrawals"]
    pairs = len(w_all) * len(analysis.UNITS)
    wrong = wrong_predictions(r, manifest)
    tool = r["measured_with"]
    out = ["# Case study 2: places, versions and gaps on a pipeline run by real tools", "",
           "<!-- Generated by `python3 case-study-2/evaluate.py`. Do not edit by hand. -->", "",
           "A small pipeline run by Airflow and dbt on Postgres, with their own OpenLineage integrations, signed "
           "training steps, and a ground truth made by running it again without each source. The design and the "
           "predictions were reviewed and committed before the pipeline was built: "
           "[design](../case-study-2/DESIGN.md), [predictions](../case-study-2/PREDICTIONS.md).", "",
           "Measured with origin-trace `%s`, commit `%s`%s. CI runs the analysis again on the committed records and "
           "fails on any difference. It does not repeat the pipeline or the ground truth, and it does not check the "
           "version and the commit given here." % (
               tool["version"], tool["commit"], ", in [this run](%s)" % tool["run"] if tool.get("run") else ""), "",
           "## Answers", "",
           "1. When a source is withdrawn, is every truly affected output reported as `affected` or `needs_review`? "
           + answer(r["question_1"]),
           "2. When the record a gap names is added, does the next run settle exactly the findings the gap listed? "
           + answer(r["question_2"]), "",
           "Both answers are about the main arm of this one pipeline. " + without_uri(r), "",
           "%s from the predictions; see [wrong predictions](#wrong-predictions)." % (
               "Nothing that the report compares differs" if not wrong else
               plural(len(wrong), "result differs", "results differ")), "",
           "## What was reported", "",
           "Counts are over the 21 units of the design: 11 tables and 10 files. The predicted number is in "
           "parentheses.", ""]
    rows = []
    for w, e in w_all.items():
        rows.append([w + " " + WITHDRAWN[w]] + ["%d (%d)" % (count(e["main"][c]), p)
                                                for c, p in zip(COLUMNS, PREDICTED_UNITS[w])])
    rows.append(["**Total** (of %d)" % pairs] + ["%d (%d)" % (total(r, "main", c),
                                                            sum(p[i] for p in PREDICTED_UNITS.values()))
                                                for i, c in enumerate(COLUMNS)])
    out += table(["Withdrawn", "Truly affected", "Tool: affected", "Tool: needs review", "Over-marked", "Missed"], rows)
    failed = [w for w, e in w_all.items() if e["impact_exit"] is None]
    if failed:
        out += ["**`impact` gave no usable answer** under %s. By the design, every truly affected unit then counts as "
                "missed, also by digest alone." % ", ".join(failed), ""]
    out += [cleared_note(r), ""]
    out += ["**Over-marked** units are not truly affected, but the tool lists them:", ""]
    notes = [line for w, e in w_all.items() for line in over_marked(w, e)]
    out += (notes or ["- none"]) + [""]
    for w, e in w_all.items():
        if e["main"]["missed"]:
            out += ["**Missed** under %s: %s." % (w, units(e["main"]["missed"])), ""]
    place = sorted({u for e in w_all.values() for u in e["by_place_only"]})
    out += ["Found only by their place, in at least one withdrawal: %s. A place does not say which day's content is "
            "meant." % units(place), ""]
    differ = ["%s: %s" % (w, units(e["criteria_differ"])) for w, e in w_all.items() if e["criteria_differ"]]
    out += ["The two criteria of the ground truth (the content changes; the manifest names the source) %s." % (
        "agree on every unit" if not differ else "differ on " + "; ".join(differ)), ""]

    out += ["## Gaps", "",
            "To fill a gap, the original event is imported again into a copy of the graph, with the digest added. This "
            "is tried for each gap the audit ranks, alone, and for the combination the audit suggests. A gap that no "
            "record of the study fills is listed with the reason. \"Predicted\" and \"settled\" count "
            "findings that go from needs review to affected. A hit needs exactly the predicted findings (for the "
            "suggestion, their number) and no other change.", ""]
    rows = fill_rows(r, manifest)
    out += table(["Withdrawn", "Filled", "Predicted", "Settled", "Units settled", "New findings", "Result"], rows) \
        if rows else ["No gap was filled.", ""]
    hits = sum(f.get("hit") is True for e in w_all.values() for f in e["fills"])
    scored = sum("hit" in f for e in w_all.values() for f in e["fills"])
    out += ["Hits: %d of %d." % (hits, scored), ""]
    out += ["Counted by the audit as settling nothing on their own (`no_leverage`): %s." % ", ".join(
        "%s under %s" % ("no count" if e["gaps"]["no_leverage"] is None else e["gaps"]["no_leverage"], w)
        for w, e in w_all.items()), ""]
    unranked = [(w, e["names"].get(g["at"].get("artifact", ""), g["at"].get("artifact", "-")), g["gap"], g["reason"])
                for w, e in w_all.items() for g in e["gaps"]["not_ranked"]]
    if unranked:
        out += ["Not ranked by the audit, so without a prediction and not scored:", ""]
        out += table(["Withdrawn", "At", "Gap", "Reason given"], unranked)
    gone = removed(r)
    if gone:
        out += ["**A fill took findings away**, which no prediction foresaw. They are no longer listed, or are "
                "`cleared`:", ""] + gone + [""]
    worse = newly_wrong(r)
    if worse:
        out += [("" if gone else "**Filling a gap does not remove over-marking, and can make it look more certain.** "
                 "An import only adds records. ") + "These units are not truly affected, and a fill moved them from "
                "needs review to affected:", ""]
        out += ["- **%s**: %s." % (w, units(u)) for w, u in worse.items()] + [""]
    out += [all_digests(r), ""]

    out += ["## Without the uri", "",
            "The same records, but the signed attestations name their input by file name and digest only "
            "(`predicate slsa -dep-file`). No attestation then links the exported file, recorded by its path alone, "
            "to the content the model was trained on. This arm does not decide the answers.", ""]
    out += table(["Withdrawn", "Affected", "Needs review", "Over-marked", "Missed"],
                 [(w, "not run", "-", "-", "-") if e["no_uri_exit"] is None else
                  (w, e["no_uri"]["affected"], e["no_uri"]["needs_review"], len(e["no_uri"]["over_marked"]),
                   "%d%s" % (len(e["no_uri"]["missed"]),
                             ": " + units(e["no_uri"]["missed"]) if e["no_uri"]["missed"] else ""))
                  for w, e in w_all.items()])
    if r["errors"]["no-uri"]:
        out += ["Errors in this arm: %s." % "; ".join(r["errors"]["no-uri"]), ""]
    out += ["## Wrong predictions", ""]
    if wrong:
        out += table(["What", "Predicted", "Measured"], [(a, show(b), show(c)) for a, b, c in wrong])
        out += ["A wrong prediction is a failure of the tool only where the design says so; those are in the answers "
                "above.", ""]
    else:
        out += ["None: every number in the tables of PREDICTIONS.md, and every count given there in words that the "
                "generator compares, was measured as predicted.", ""]
    out += ["## Limits", "",
            "- One small pipeline on example-scale data, on one machine. It is not a pilot, and no real user took part.",
            "- The same author wrote the pipeline, the producer for four of the seven kinds of step, the signed "
            "attestations, the ground truth and the tool. Only the Airflow and dbt records come from integrations the "
            "author did not write.",
            "- The missing digests and the exclusion list were placed on purpose. The study does not say how often "
            "they occur in practice.",
            "- The %d pairs depend on each other, so the counts carry no confidence interval and no claim beyond this "
            "pipeline." % pairs,
            "- The ground truth says what changes in this pipeline. It is not a legal judgement on what a withdrawal "
            "requires.",
            "- Lineage that no step recorded is outside the question, except for the no-uri arm, which leaves one such "
            "link out on purpose.", "",
            "The [design](../case-study-2/DESIGN.md#limits) has the full list, and any change of plan.", ""]
    return "\n".join(out)


def show(value):
    if value is None:
        return "none"
    if isinstance(value, (list, tuple)):
        return ", ".join(show(v) for v in value) or "none"
    return str(value)


# --- command line ------------------------------------------------------------

def dump(value):
    return json.dumps(value, indent=1, sort_keys=True) + "\n"


COMMAND = "github.com/Vdtry-06/origin-trace/cmd/origin-trace"


def built_from(binary):
    """(commit, were there local changes) from the build information Go puts into a binary.

    The commit is None if the binary is not the origin-trace command."""
    out = subprocess.run(["go", "version", "-m", binary], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8")
    info = dict(line.split("\t")[2].split("=", 1) for line in out.splitlines() if line.startswith("\tbuild\t"))
    if "\tpath\t" + COMMAND not in out.splitlines():
        return None, True
    return info.get("vcs.revision"), info.get("vcs.modified") != "false"


def write(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def compare_file(path, new):
    with open(path, encoding="utf-8", newline="") as f:
        old = f.read()
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines(), path, "generated", lineterm="", n=1))
    for line in diff[:60]:
        print(line, file=sys.stderr)
    return old == new


def main(argv):
    p = argparse.ArgumentParser(description="Measure case study 2 and write its report.")
    p.add_argument("--bin", required=True, help="the origin-trace binary")
    p.add_argument("--check", action="store_true", help="fail if the committed results or report would change")
    p.add_argument("--commit", help="the full SHA of the commit the binary was built from (needed to measure)")
    p.add_argument("--run", default="", help="where it was measured, as a link")
    a = p.parse_args(argv)
    if a.check == bool(a.commit):
        p.error("give either --check or --commit")
    results = os.path.join(RESULTS, "results.json")
    there = [os.path.exists(x) for x in (RESULTS, REPORT)]
    if a.check and not any(there):
        print("case study 2: nothing has been measured yet, nothing to check")
        return 0
    if a.check and not (all(there) and os.path.exists(results)):
        print("case study 2: the results and the report must be committed together", file=sys.stderr)
        return 1
    if not a.check and (os.path.exists(results) or there[1]):
        print("case study 2: already measured; the design measures once", file=sys.stderr)
        return 1
    if not a.check and built_from(a.bin) != (a.commit, False):
        print("not measured: by its build information, the binary is not a clean build of origin-trace "
              "at %s" % a.commit, file=sys.stderr)
        return 1
    if not a.check:  # before the analysis: nothing that can fail comes between it and its results
        version = subprocess.run([a.bin, "version"], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8")
    directory = os.path.join(RESULTS, "records")
    try:
        r = analysis.measure(a.bin, directory)
    except analysis.Refused as e:
        print("not measured: %s" % e, file=sys.stderr)
        return 1
    if a.check:
        with open(results, encoding="utf-8") as f:
            r["measured_with"] = json.load(f)["measured_with"]
    else:
        r["measured_with"] = {"version": version.strip(), "commit": a.commit, "run": a.run}
        write(results, dump(r))  # before the report: a crash there must not cost the measurement
    with open(os.path.join(directory, "manifest.json"), encoding="utf-8") as f:
        text = report(r, json.load(f))
    if a.check:
        same = [compare_file(results, dump(r)), compare_file(REPORT, text)]
        print("case study 2: %s" % ("reproduced" if all(same) else "DIFFERENT from the committed results"))
        return 0 if all(same) else 1
    write(REPORT, text)
    print("question 1: %s; question 2: %s" % (r["question_1"][0], r["question_2"][0]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
