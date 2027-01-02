"""What each output was built from, for the ground truth of case study 2.

For every output: the sha256 of its content, and for each delivery the rows
that went into it (a count and one hash over their sorted row hashes). For the
tables, which Airflow and dbt write, this module asks the database with
queries of its own: they join the output to the delivered rows, kept in
schema `truth`, and never read a record. Standard library only, and nothing
from origin-trace.
"""

import hashlib
import os
import subprocess

TABLES = ["landing.flights", "landing.exclusions", "landing.planes", "landing.weather",
          "raw.flights", "raw.exclusions", "raw.planes", "raw.weather",
          "analytics.stg_flights", "analytics.plane_features", "analytics.weather_features"]

# The landing table of each delivery.
_LANDING = {"F1": "landing.flights", "F2": "landing.flights", "P": "landing.planes",
            "W": "landing.weather", "X": "landing.exclusions"}

_FLIGHT_KEY = ["year", "month", "day", "hour", "carrier", "flight", "origin"]
_HOUR_KEY = ["origin", "year", "month", "day", "hour"]


def psql(command):
    """Run one psql command and return its output as bytes."""
    r = subprocess.run(
        ["psql", "-h", os.environ["CS2_PG_HOST"], "-p", "5432", "-U", "e2e", "-d", "shop",
         "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", command],
        env=dict(os.environ, PGPASSWORD="e2e"), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise RuntimeError("psql failed: %s\n%s" % (command[:200], r.stderr.decode("utf-8", "replace")))
    return r.stdout


def row_hash(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def rows_digest(hashes):
    """One hash over the sorted row hashes, and their number."""
    joined = "".join(h + "\n" for h in sorted(hashes))
    return {"rows": len(hashes), "rows_sha256": hashlib.sha256(joined.encode("ascii")).hexdigest()}


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def table_sha256(table):
    """The sha256 of the table's rows in sorted order, and their number."""
    lines = sorted(psql("COPY (SELECT * FROM %s) TO STDOUT (FORMAT csv)" % table).splitlines())
    return hashlib.sha256(b"".join(line + b"\n" for line in lines)).hexdigest(), len(lines)


def _truth(delivery):
    return "truth." + delivery.lower()


def keep_delivery(name, rows, tmp):
    """Put the delivered rows, with their hashes, where the queries find them.

    The columns have the types of the landing table: the data writes the same
    number in two ways (a pressure of 1e3), and the database stores one.
    """
    psql("DROP TABLE IF EXISTS %s; CREATE TABLE %s (LIKE %s); ALTER TABLE %s ADD COLUMN row_hash text NOT NULL"
         % (_truth(name), _truth(name), _LANDING[name], _truth(name)))
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write("%s,%s\n" % (r, row_hash(r)))
    psql("\\copy %s FROM '%s' (FORMAT csv, NULL 'NA')" % (_truth(name), tmp))
    os.remove(tmp)


def _columns(table):
    schema, name = table.split(".")
    return psql("SELECT column_name FROM information_schema.columns WHERE table_schema = '%s'"
                " AND table_name = '%s' ORDER BY ordinal_position" % (schema, name)).decode().split()


def _key(alias, cols):
    return "ROW(%s)::text" % ", ".join("%s.%s" % (alias, c) for c in cols)


def _in(delivery_cols, table, table_cols=None):
    """SQL: the delivered row d has its key in the table. Compared as text, in which two nulls are equal."""
    return "%s IN (SELECT %s FROM %s t)" % (_key("d", delivery_cols), _key("t", table_cols or delivery_cols), table)


def _queries(table):
    """delivery -> the condition under which a delivered row d went into the table."""
    flights = _in(_FLIGHT_KEY, "analytics.stg_flights")
    # An excluded tail number counts as used if it dropped at least one flight. A flight
    # without an arrival delay is dropped for that, whatever its tail number. One whose
    # plane or hour has no data still counts for the feature table, on purpose: the
    # exclusion removed it first.
    dropped = _in(["tailnum"], "(SELECT tailnum FROM raw.flights WHERE arr_delay IS NOT NULL)")
    if table == "analytics.stg_flights":
        return {"F1": flights, "F2": flights, "X": dropped}
    if table == "analytics.plane_features":
        used = "%s AND %s" % (flights, _in(["tailnum"], table))
        return {"F1": used, "F2": used, "P": _in(["tailnum"], table), "X": dropped}
    if table == "analytics.weather_features":
        used = "%s AND %s" % (flights, _in(_HOUR_KEY, table))
        return {"F1": used, "F2": used, "W": _in(_HOUR_KEY, table), "X": dropped}
    # A landing or raw table holds the delivered rows themselves: whole rows.
    whole = _in(_columns(table), table)
    return {n: whole for n, landing in _LANDING.items() if landing.split(".")[1] == table.split(".")[1]}


def _check_count(table, used):
    """Stop if the queries and the output disagree on how many delivered rows it holds."""
    if table.endswith("_features"):  # one row per plane or hour, which counts its flights
        counts = [("coalesce(sum(n_flights), 0)", ("F1", "F2")),
                  ("count(*)", ("P",) if table == "analytics.plane_features" else ("W",))]
    elif table == "analytics.stg_flights":
        counts = [("count(*)", ("F1", "F2"))]
    else:  # landing and raw tables hold delivered rows and nothing else
        counts = [("count(*)", tuple(_LANDING))]
    for want, names in counts:
        holds = int(psql("SELECT %s FROM %s" % (want, table)))
        found = sum(len(used.get(d, ())) for d in names)
        if holds != found:
            raise RuntimeError("%s holds %d delivered rows of %s, the manifest queries found %d" % (
                table, holds, " and ".join(names), found))


def table_entry(table):
    """Return ({sha256, rows}, {delivery: set of row hashes}) for a table as it is now."""
    used = {}
    for delivery, condition in _queries(table).items():
        out = psql("SELECT d.row_hash FROM %s d WHERE %s" % (_truth(delivery), condition)).decode().split()
        if len(out) != len(set(out)):
            raise RuntimeError("%s: a delivered row of %s was counted twice" % (table, delivery))
        if out:
            used[delivery] = set(out)
    _check_count(table, used)
    sha, rows = table_sha256(table)
    return {"sha256": sha, "rows": rows}, used


def union(sets):
    """Join the {delivery: row hashes} of several inputs."""
    out = {}
    for s in sets:
        for delivery, hashes in s.items():
            out[delivery] = out.get(delivery, set()) | hashes
    return out


def summary(used):
    return {d: rows_digest(h) for d, h in sorted(used.items())}
