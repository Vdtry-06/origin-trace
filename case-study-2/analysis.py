"""Run origin-trace on the records of case study 2 and score it against the ground truth.

The rules are those of DESIGN.md, "Analysis" and "Metrics and failure". No
number is typed here: everything comes from the records, the ground truth and
the tool's JSON output. measure() refuses records of any period but the one
the design measures, so it cannot run on the development months. An error of
the tool is a result, not a reason to stop: it is kept with its message, and the
question it belongs to is answered with no. Standard library only.
"""

import collections
import copy
import json
import os
import tempfile

import check_events
import graph
import groundtruth
import producer

FACET = check_events.FACET
WITHDRAWALS = groundtruth.WITHDRAWALS
UNITS = groundtruth.UNITS
FLAGGED = ("affected", "needs_review")
STRENGTH = {None: 0, "cleared": 1, "needs_review": 2, "affected": 3}
WEATHER_EXPORT = "weather_features.csv"
# The withdrawals whose gaps question 2 needs, and those under which the
# weather export the suggestion leaves out is filled as well (DESIGN.md).
GAPS_EXPECTED = ("F1", "F2", "W", "X")
FILL_LEFT_OUT = ("F2", "W")


class Refused(Exception):
    """The records may not be measured."""


# --- records without a digest ------------------------------------------------

# One dataset that an event names without its digest, and the digest it had.
Missing = collections.namedtuple("Missing", "run side name place sha256")


def place(dataset):
    """The artifact ID origin-trace gives a dataset named without a digest."""
    namespace, name = dataset["namespace"], dataset["name"]
    if namespace == "file":
        return "file://" + name
    return "%s/%s" % (namespace.rstrip("/"), name.strip("/"))


def event_digests(events, manifest):
    """{(run ID, dataset name): sha256}, from the manifest steps of the producer's runs."""
    steps = check_events.step_digests(manifest)
    out = {}
    for ev in events:
        run = ev["run"]["runId"]
        for d in (ev.get("inputs") or []) + (ev.get("outputs") or []):
            sha = steps.get(run, {}).get(d["name"].split("/")[-1])
            if sha:
                out[(run, d["name"])] = sha
    return out


def missing_digests(events, digests):
    """Every dataset of digests that an event names without the facet, once per run."""
    found = set()
    for ev in events:
        for side in ("inputs", "outputs"):
            for d in ev.get(side) or []:
                key = (ev["run"]["runId"], d["name"])
                if key in digests and FACET not in (d.get("facets") or {}):
                    found.add(Missing(key[0], side, d["name"], place(d), digests[key]))
    return sorted(found)


def with_digests(events, fills):
    """The events of the runs in fills again, same run, with the missing facets added."""
    want = {(m.run, m.side, m.name): m.sha256 for m in fills}
    runs = {m.run for m in fills}
    out = []
    for ev in events:
        if ev["run"]["runId"] not in runs:
            continue
        ev = copy.deepcopy(ev)
        for side in ("inputs", "outputs"):
            for d in ev.get(side) or []:
                sha = want.get((ev["run"]["runId"], side, d["name"]))
                if sha:
                    d.setdefault("facets", {})[FACET] = {
                        "_producer": producer.PRODUCER, "_schemaURL": producer.origin_trace_facet.SCHEMA_URL,
                        "sha256": sha}
        out.append(ev)
    return out


# --- the tool's reports ------------------------------------------------------

def _get(part, key, kind=object):
    """part[key] of a JSON report. A report without it, or with another type there, cannot be used."""
    if not isinstance(part, dict) or key not in part:
        raise graph.ToolError("the report has no %s where the study reads it" % key)
    if not isinstance(part[key], kind):
        raise graph.ToolError("%s in the report has the wrong type" % key)
    return part[key]


def _list(part, key, of=object):
    """A list in a JSON report. The tool writes an empty one as null."""
    items = _get(part, key, (list, type(None))) or []
    if not all(isinstance(i, of) for i in items):
        raise graph.ToolError("%s in the report has an entry of the wrong type" % key)
    return items


def _statuses(result):
    return {_get(f, "artifact", str): _get(f, "status") for f in _list(result, "findings")}


# Where a gap sits: the keys records_for reads, by kind of gap. The tool leaves out the empty ones.
GAP_AT = {"version_unknown": ("artifact", "version"), "by_name": ("run", "input")}


def _gap(gap, ranked):
    kind, at = _get(gap, "gap", str), _get(gap, "at", dict)
    for key in set(at) | set(GAP_AT.get(kind, ()) if ranked else ()):
        _get(at, key, str)


def _only(out, key):
    """The one entry of a list in a JSON report."""
    try:
        report = json.loads(out)
    except ValueError:
        raise graph.ToolError("the output is not JSON") from None
    items = _list(report, key)
    if len(items) != 1:
        raise graph.ToolError("the report has %d %s, want 1 (the default policy)" % (len(items), key))
    return items[0]


def cleared(statuses):
    return sorted(a for a, s in statuses.items() if s == "cleared")


def impact(w, event, name=graph.GRAPH):
    """({artifact: status}, exit code) of `impact` on a graph."""
    rc, out = w.run(["impact", "-g", name, "-e", event, "-trust", graph.TRUST, "-format", "json"], allowed=(0, 3))
    statuses = _statuses(_only(out, "results"))
    unknown = sorted({str(s) for s in statuses.values()} - {"cleared", "needs_review", "affected"})
    if unknown:
        raise graph.ToolError("impact gives a status the study does not know: %s" % ", ".join(unknown))
    return statuses, rc


def no_gaps(error):
    """What stands for the gap report when there is none."""
    return {"ranked": [], "no_leverage": None, "not_ranked": [], "suggestion": None, "error": error}


def audit_gaps(w, event, statuses):
    """The gap report of `audit`, which must list the findings impact lists."""
    # It exits 4, with a whole report, when its own verify finds a discrepancy. That verify is scored on its own.
    _, out = w.run(["audit", "-g", graph.GRAPH, "-e", event, "-trust", graph.TRUST, "-format", "json"],
                   allowed=(0, 3, 4))
    policy = _only(out, "policies")
    if _statuses(policy) != statuses:
        raise graph.ToolError("audit and impact give different findings for %s" % event)
    # The tool leaves out "gaps", and in it "not_ranked" and "suggestion", when there is nothing to say.
    gaps = policy.get("gaps", {"ranked": None, "no_leverage": 0})
    ranked = _list(gaps, "ranked")
    for g in ranked:
        _gap(g, ranked=True)
        # The list is cut at 20; a cut list could not be checked.
        g["findings"] = _list(g, "findings", str)
        if len(g["findings"]) != _get(g, "settles_if_confirmed"):
            raise graph.ToolError("a gap lists %d findings of %s" % (len(g["findings"]), g["settles_if_confirmed"]))
    not_ranked = _list(gaps, "not_ranked") if "not_ranked" in gaps else []
    for g in not_ranked:
        _gap(g, ranked=False)
        _get(g, "reason", str)
    suggestion = gaps.get("suggestion")
    if suggestion is not None:
        _get(suggestion, "settles", int)
        chosen = _list(suggestion, "gaps", int)
        if not chosen or not all(0 <= i < len(ranked) for i in chosen):
            raise graph.ToolError("the suggestion names no gap, or one that is not in the list")
    return {"ranked": ranked, "no_leverage": _get(gaps, "no_leverage", int), "not_ranked": not_ranked,
            "suggestion": suggestion}


# --- units -------------------------------------------------------------------

def table_prefix(events):
    """What comes before "landing.flights" in the IDs of the study's tables."""
    found = {place(d)[:-len("landing.flights")] for ev in events for d in ev.get("outputs") or []
             if d["name"].endswith(".landing.flights")}
    if len(found) != 1:
        raise Refused("the events name %d databases, want 1" % len(found))
    return found.pop()


def unit_places(original, prefix):
    """{unit: artifact ID of its place}."""
    paths = {}
    for s in original["steps"]:
        for e in s["inputs"]:
            paths[os.path.basename(e["path"])] = e["path"]
    # No step reads the scores: they lie next to the models.
    models = os.path.dirname(os.path.dirname(paths["plane.model"]))
    paths["scores.csv"] = models + "/scores/scores.csv"
    return {u: "file://" + paths[u.split("/")[1]] if "/" in u else prefix + u for u in UNITS}


def match(original, places, ids, statuses):
    """{unit: {status, by}}: the stronger of the status by digest and the one by place."""
    out = {}
    for u in UNITS:
        by_place = statuses.get(places[u])
        by_digest = None
        if "/" in u:
            by_digest = statuses.get(ids.get(original["units"][u]["sha256"]))
        status = max(by_digest, by_place, key=STRENGTH.get)
        if status is None:
            how = None
        elif "/" not in u:
            how = "name"
        elif by_digest is None:
            how = "place"
        else:
            how = "digest"
        out[u] = {"status": status, "by": how, "by_digest": by_digest if "/" in u else by_place}
    return out


def score(matched, truth, field="status"):
    """Count the units of one withdrawal. A unit the tool does not list is missed."""
    got = {u: m[field] for u, m in matched.items()}
    return {
        "truly_affected": sum(truth.values()),
        "affected": sum(s == "affected" for s in got.values()),
        "needs_review": sum(s == "needs_review" for s in got.values()),
        "missed": [u for u in UNITS if truth[u] and got[u] not in FLAGGED],
        "wrong_cleared": [u for u in UNITS if truth[u] and got[u] == "cleared"],
        "over_marked": [u for u in UNITS if not truth[u] and got[u] in FLAGGED],
    }


# --- gaps --------------------------------------------------------------------

def records_for(gap, missing, digest_of):
    """(the missing digests a gap asks for, None), or ([], why none can be added)."""
    at = gap["at"]
    if gap["gap"] == "version_unknown":
        found = [m for m in missing if m.place == at["artifact"] and m.sha256 == digest_of.get(at["version"])]
    elif gap["gap"] == "by_name":
        found = [m for m in missing if m.run == at["run"] and m.place == at["input"]]
        if found and at.get("written_by"):
            found += [m for m in missing if m.run == at["written_by"] and m.place == at["input"]
                      and m.sha256 == found[0].sha256]
    else:
        return [], "the study has no record that fills a gap of kind %s" % gap["gap"]
    if not found:
        return [], "by the manifests, no run that left out its digest wrote or read this version"
    return found, None


def changes(before, after):
    """({finding: [before, after]} for the findings there before, {new finding: status})."""
    return ({a: [s, after.get(a)] for a, s in sorted(before.items()) if after.get(a) != s},
            {a: s for a, s in sorted(after.items()) if a not in before})


def taken_away(changed):
    """The findings that are no longer listed, or are cleared."""
    return [a for a, (_, after) in changed.items() if after in (None, "cleared")]


def settled(changed):
    """The findings that went from needs_review to affected, or None if any changed in another way."""
    if any(c != ["needs_review", "affected"] for c in changed.values()):
        return None
    return sorted(changed)


def hit(changed, findings=None, settles=None):
    """Is the change exactly what was predicted: these findings, or this number of them?"""
    got = settled(changed)
    if got is None:
        return False
    return got == sorted(findings) if findings is not None else len(got) == settles


def question_2(events):
    """(answer, why) from {withdrawal: event result}, and the left-out edges of the graph."""
    fills = [(w, f) for w, e in events["withdrawals"].items() for f in e["fills"]]
    everything = events["all_digests"]
    reasons = ["%s, audit: %s" % (w, e["gaps"]["error"]) for w, e in events["withdrawals"].items()
               if "error" in e["gaps"]]
    reasons += ["%s, %s: %s" % (w, f["what"], f.get("error", "the prediction does not hold"))
                for w, f in fills if f.get("hit") is False]
    reasons += ["%s, %s: verify exits %d" % (w, f["what"], f["verify"]) for w, f in fills if f.get("verify")]
    reasons += ["every digest added: " + error for error in everything["errors"]]
    if everything["verify"]:
        reasons.append("every digest added: verify exits %d" % everything["verify"])
    if reasons:
        return "no", reasons
    left = [("", events), ("every digest added: ", everything)] + [("%s, %s: " % (w, f["what"]), f) for w, f in fills]
    reasons = ["%s%d edges are in left_out_edges" % (what, x["left_out_edges"]) for what, x in left
               if x.get("left_out_edges")]
    for w in GAPS_EXPECTED:
        e = events["withdrawals"][w]
        if not e["gaps"]["ranked"]:
            reasons.append("%s: the audit ranks no gap" % w)
        elif not any(f.get("hit") for f in e["fills"] if f["ranked"]):
            reasons.append("%s: no ranked gap could be filled" % w)
    if reasons:
        return "not answered", reasons
    ranked = [f for _, f in fills if f["ranked"]]
    untested = sum("not_filled" in f for f in ranked)
    if untested:
        return "yes", ["but %d of the audit's %d predictions could not be tested" % (untested, len(ranked))]
    return "yes", []


def question_1(result):
    """(answer, why), from the main arm with files matched by digest or place."""
    reasons = list(result["errors"]["main"])
    reasons += ["%s: %s missed%s" % (w, u, ", and cleared" if u in e["main"]["wrong_cleared"] else "")
                for w, e in result["withdrawals"].items() for u in e["main"]["missed"]]
    if result["verify"]["main"]:  # None: not run, and the reason is among the errors
        reasons.append("verify exits %d" % result["verify"]["main"])
    return ("no", reasons) if reasons else ("yes", [])


# --- the measurement ---------------------------------------------------------

def _load(directory, name):
    with open(os.path.join(directory, name), encoding="utf-8") as f:
        return json.load(f)


def _events(directory):
    with open(os.path.join(directory, "events-producer.jsonl"), encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class Names:
    """Readable names for the artifact IDs of the graph."""

    def __init__(self, original, places, ids):
        self.names = {p: u if "/" not in u else os.path.basename(u) for u, p in places.items()}
        for d, e in original["deliveries"].items():
            self.names[ids.get(e["sha256"])] = "%s (delivery %s)" % (os.path.basename(e["file"]), d)
        for u in UNITS:
            if "/" in u:
                self.names[ids.get(original["units"][u]["sha256"])] = u

    def __call__(self, artifact):
        return self.names.get(artifact, artifact)


def fill(w, name, event, before, fills, producer_events, unit_status):
    """Import the records of fills into a copy of the graph and run impact on it again."""
    g = w.fill(with_digests(producer_events, fills), name)
    after, _ = impact(w, event, g)
    changed, new = changes(before, after)
    filled = w.graph(g)
    units = unit_status(filled, after)
    old = unit_status(w.graph(), before)
    return {
        "changed": changed, "new": new, "cleared": cleared(after), "verify": w.verify(g),
        "left_out_edges": graph.left_out(filled),
        "units_settled": [u for u in UNITS if (old[u]["status"], units[u]["status"]) == ("needs_review", "affected")],
    }


def try_impact(w, event, errors, what, name=graph.GRAPH):
    """impact(), or no findings at all and its message in errors: every truly affected unit is then missed."""
    try:
        return impact(w, event, name)
    except graph.ToolError as e:
        errors.append("%s: %s" % (what, e))
        return {}, None


def measure_withdrawal(w, withdrawal, original, truth, producer_events, missing, unit_status, errors):
    event = "dataset_right_revoked:sha256:" + original["deliveries"][withdrawal]["sha256"]
    before, rc = try_impact(w, event, errors, withdrawal)
    result = {"event": event, "impact_exit": rc, "truth": [u for u in UNITS if truth[u]],
              "units": unit_status(w.graph(), before), "fills": [], "cleared": {"main arm": cleared(before)}}
    if rc is None:
        result["gaps"] = no_gaps("not run, because impact failed")
        return before, result
    try:
        gaps = audit_gaps(w, event, before)
    except graph.ToolError as e:
        gaps = no_gaps(str(e))
    digest_of = {i: s for s, i in graph.by_digest(w.graph()).items()}
    fills = result["fills"]

    def add(what, records, why, ranked, predicted, **judge):
        entry = {"what": what, "ranked": ranked, "predicted": predicted,
                 "records": [{"run": m.run, "place": m.place, "sha256": m.sha256} for m in records]}
        if why:
            entry["not_filled"] = why
        else:
            try:
                entry.update(fill(w, "%s-%d" % (withdrawal, len(fills)), event, before, records, producer_events,
                                  unit_status))
                entry["hit"] = hit(entry["changed"], **judge)
            except graph.ToolError as e:
                entry.update(error=str(e), hit=False)
        fills.append(entry)

    asked = []  # the records of each ranked gap
    for i, g in enumerate(gaps["ranked"]):
        records, why = records_for(g, missing, digest_of)
        asked.append(records)
        add("gap %d" % (i + 1), records, why, True, len(g["findings"]), findings=g["findings"])
    suggestion = gaps["suggestion"]
    if suggestion:
        chosen = [asked[i] for i in suggestion["gaps"]]
        why = None if all(chosen) else "one of its gaps cannot be filled"
        add("suggestion", sorted({m for c in chosen for m in c}), why, True, suggestion["settles"],
            settles=suggestion["settles"])
    if withdrawal in FILL_LEFT_OUT and "error" not in gaps:
        # A gap the audit counts under no_leverage, without naming it, lists nothing: no status may change.
        # One under not_ranked carries no prediction, so it is not filled either.
        named = {digest_of.get(g["at"].get("version")) for g in gaps["ranked"] + gaps["not_ranked"]}
        named |= {m.sha256 for records in asked for m in records}
        for m in missing:
            if os.path.basename(m.name) == WEATHER_EXPORT and m.sha256 not in named:
                add("not named by the audit", [m], None, False, 0, findings=[])
    result["gaps"] = gaps
    return before, result


def workspace(binary, directory, arm, path):
    try:
        return graph.Workspace(binary, directory, arm, path)
    except graph.ToolError as e:
        return graph.Broken(e)


def measure(binary, directory):
    """Everything DESIGN.md asks for, from a records directory (records.py)."""
    original, truth = _load(directory, "manifest.json"), _load(directory, "ground-truth.json")
    for what, m in (("manifest", original), ("ground truth", truth)):
        if m["period"] != "study":
            raise Refused("the %s is of period %r: no impact and no audit on it (DESIGN.md, \"Order of work\")"
                          % (what, m["period"]))
    if truth["manifest"] != groundtruth.fingerprint(original):
        raise Refused("the ground truth and the manifest are not of one run")
    producer_events = _events(directory)
    places = unit_places(original, table_prefix(producer_events))
    missing = missing_digests(producer_events, event_digests(producer_events, original))

    def unit_status(g, statuses):
        return match(original, places, graph.by_digest(g), statuses)

    result = {"errors": {}, "verify": {}, "withdrawals": {}}
    with tempfile.TemporaryDirectory() as main_dir, tempfile.TemporaryDirectory() as other_dir:
        w = workspace(binary, directory, "main", main_dir)
        other = workspace(binary, directory, "no-uri", other_dir)
        for arm, space in (("main", w), ("no-uri", other)):
            result["errors"][arm] = [str(space.error)] if isinstance(space, graph.Broken) else [
                p for p in graph.check(space.graph(), original, arm)
                # In the main arm they belong to question 2.
                if arm != "main" or "left_out_edges" not in p]
            result["verify"][arm] = space.verify()
        result["left_out_edges"] = graph.left_out(w.graph())
        names = Names(original, places, graph.by_digest(w.graph()))
        everything = result["all_digests"] = {"records": len(missing), "verify": None, "left_out_edges": 0,
                                              "errors": [], "units_settled": {d: None for d in WITHDRAWALS},
                                              "taken_away": {d: [] for d in WITHDRAWALS}}
        try:
            all_graph = w.fill(with_digests(producer_events, missing), "all")
            everything.update(verify=w.verify(all_graph), left_out_edges=graph.left_out(w.graph(all_graph)))
        except graph.ToolError as e:
            all_graph = None
            everything["errors"].append(str(e))
        for d in WITHDRAWALS:
            affected = {u: truth["withdrawals"][d]["units"][u]["affected"] for u in UNITS}
            before, e = measure_withdrawal(w, d, original, affected, producer_events, missing, unit_status,
                                           result["errors"]["main"])
            e["main"] = score(e["units"], affected)
            e["digest_only"] = score(e["units"], affected, "by_digest")
            e["by_place_only"] = [u for u in UNITS if e["units"][u]["by"] == "place"]
            e["criteria_differ"] = truth["withdrawals"][d]["criteria_differ"]
            found, e["no_uri_exit"] = try_impact(other, e["event"], result["errors"]["no-uri"], d)
            e["cleared"]["no-uri arm"] = cleared(found)
            e["no_uri_units"] = unit_status(other.graph(), found)
            e["no_uri"] = score(e["no_uri_units"], affected)
            if all_graph:
                found, rc = try_impact(w, e["event"], everything["errors"], d, all_graph)
                e["cleared"]["every digest added"] = cleared(found)
                after = unit_status(w.graph(all_graph), found)
                if None not in (rc, e["impact_exit"]):
                    everything["units_settled"][d] = [u for u in UNITS if (
                        e["units"][u]["status"], after[u]["status"]) == ("needs_review", "affected")]
                    # Not scored, but a sentence of the report would be false without it.
                    everything["taken_away"][d] = taken_away(changes(before, found)[0])
            # Names for the report: the artifacts that are neither a unit nor a delivery keep their ID.
            shown = set(before) | {a for f in e["fills"] for a in f.get("new", {})}
            shown |= {g["at"][k] for g in e["gaps"]["ranked"] + e["gaps"]["not_ranked"]
                      for k in ("artifact", "version", "input") if k in g["at"]}
            e["names"] = {a: names(a) for a in sorted(shown)}
            result["withdrawals"][d] = e
    result["question_1"] = question_1(result)
    result["question_2"] = question_2(result)
    return json.loads(json.dumps(result))  # tuples become lists, as in the committed file
