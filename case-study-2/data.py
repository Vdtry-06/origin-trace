"""The public dataset of case study 2, and the deliveries cut from it.

The archive is the nycflights13 0.0.3 source distribution on PyPI (CC0). It is
read as data and never installed. The download stops unless its sha256 is the
one PyPI publishes, which DESIGN.md fixes.

Two periods exist. `study` is the one DESIGN.md measures; `dev` (March and
April) is the one the code is written and tested on. Standard library only.
"""

import csv
import hashlib
import io
import os
import tarfile
import urllib.request
import zipfile

URL = ("https://files.pythonhosted.org/packages/a1/6a/"
       "ce6fe2de399a54e1fc4c4b60c61987854974b936bab6d0f6444bc76939db/nycflights13-0.0.3.tar.gz")
SHA256 = "d9ef2f5cf1bebca7e30b4daf69dcd7a8fd71f25b7196f5dc489879ad7e3e8a37"
ARCHIVE = "nycflights13-0.0.3.tar.gz"
_DIR = "nycflights13-0.0.3/nycflights13/data/"

# period -> (month of F1, month of F2), and the rows each must have.
PERIODS = {"dev": (3, 4), "study": (1, 2)}
FLIGHT_ROWS = {1: 27004, 2: 24951, 3: 28834, 4: 28330}
PLANE_ROWS, WEATHER_ROWS, EXCLUSION_ROWS = 3322, 26115, 20

EXCLUSIONS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exclusions.csv")

# delivery -> (file name in inbox/, day it arrives)
DELIVERIES = {
    "F1": ("flights.csv", 1),
    "F2": ("flights.csv", 2),
    "P": ("planes.csv", 1),
    "W": ("weather.csv", 1),
    "X": ("exclusions.csv", 1),
}


class DataError(Exception):
    pass


class Delivery:
    """One delivered file: its header line and its row lines, without newlines."""

    def __init__(self, header, rows):
        self.header, self.rows = header, rows

    def content(self):
        return "".join(line + "\n" for line in [self.header] + self.rows).encode("utf-8")

    def withdrawn(self):
        return Delivery(self.header, [])


def check_sha256(data, want):
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise DataError("sha256 is %s, want %s" % (got, want))


def download(path):
    """Put the archive at path, unless it is there; its sha256 is always checked."""
    if not os.path.exists(path):
        with urllib.request.urlopen(URL, timeout=120) as r:
            body = r.read()
        check_sha256(body, SHA256)
        with open(path, "wb") as f:
            f.write(body)
    with open(path, "rb") as f:
        check_sha256(f.read(), SHA256)


def _lines(raw):
    lines = raw.decode("utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    for line in lines:
        # A row is one line and a field is one comma-free string: the row
        # hashes of the manifests and the SQL loads both rely on it.
        if '"' in line or "\r" in line:
            raise DataError("quoted field or carriage return in the data")
    return lines[0], lines[1:]


def column(delivery, name):
    i = delivery.header.split(",").index(name)
    return [next(csv.reader([row]))[i] for row in delivery.rows]


def deliveries(archive, period):
    """Return {delivery name: Delivery} for a period, with every row count checked."""
    first, second = PERIODS[period]
    with tarfile.open(archive) as t:
        planes = Delivery(*_lines(t.extractfile(_DIR + "planes.csv").read()))
        weather = Delivery(*_lines(t.extractfile(_DIR + "weather.csv").read()))
        zipped = t.extractfile(_DIR + "flights.csv.zip").read()
    with zipfile.ZipFile(io.BytesIO(zipped)) as z:
        flights = Delivery(*_lines(z.read("flights.csv")))
    with open(EXCLUSIONS, "rb") as f:
        exclusions = Delivery(*_lines(f.read()))

    known = set(column(flights, "tailnum")) | set(column(planes, "tailnum"))
    found = known & set(exclusions.rows)
    if found:
        raise DataError("excluded tail numbers occur in the data: %s" % sorted(found))

    months = column(flights, "month")
    out = {"P": planes, "W": weather, "X": exclusions}
    for name, month in (("F1", first), ("F2", second)):
        out[name] = Delivery(flights.header, [r for r, m in zip(flights.rows, months) if m == str(month)])
    want = {"F1": FLIGHT_ROWS[first], "F2": FLIGHT_ROWS[second], "P": PLANE_ROWS, "W": WEATHER_ROWS,
            "X": EXCLUSION_ROWS}
    for name, n in want.items():
        rows = out[name].rows
        if len(rows) != n or len(set(rows)) != n:
            raise DataError("%s has %d rows, %d distinct, want %d" % (name, len(rows), len(set(rows)), n))
    return out
