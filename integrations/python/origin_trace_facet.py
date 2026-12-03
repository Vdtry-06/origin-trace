"""Build the originTrace_digest OpenLineage dataset facet for a file.

Standard library only (Python 3.8+). It follows the same rules as
`origin-trace facet digest`:

- the digest is of the bytes read from one open file descriptor, hashed as a
  stream, never from reading the file a second time;
- symbolic links are refused unless follow_symlinks=True; directories and
  special files (devices, FIFOs, sockets) are refused;
- the file that is opened must be the one that was checked;
- the size and modification time of the open file are compared before and
  after hashing. This is best effort: a change that keeps the size and falls
  within the file system's mtime resolution is not detected.

Use it in a producer or a custom extractor, to add the facet to a dataset:

    from origin_trace_facet import digest_facets
    dataset["facets"].update(digest_facets("data/train.parquet"))

or from the command line, which prints a JSON object mapping each path to
its facets, as `origin-trace facet digest` does:

    python origin_trace_facet.py data/train.parquet

_producer is the origin-trace repository URL, without a tag or commit: this
file cannot know which revision it is (`origin-trace facet digest` writes
the release tag, or the commit a development build came from). Pass
producer= to digest_facets to name your own producer instead.

Schema: docs/facets/originTrace_digest/1-0-0.json in the origin-trace
repository. OpenLineage BaseFacet requires _producer and _schemaURL
(https://openlineage.io/spec/2-0-2/OpenLineage.json, checked 2026-12-03).
"""

import argparse
import hashlib
import json
import os
import stat
import sys

NAME = "originTrace_digest"

# The same value as SchemaURL in pkg/facet/facet.go; a Go test compares them.
SCHEMA_URL = "https://raw.githubusercontent.com/Vdtry-06/origin-trace/main/docs/facets/originTrace_digest/1-0-0.json#/$defs/OriginTraceDigestDatasetFacet"

# _producer: the repository URL. Unlike `origin-trace facet digest`, which
# names the release tag or the commit it was built from, this file does not
# know which revision it is: pass producer= to name your own producer, as
# OpenLineage intends (the code that emits the facet).
PRODUCER = "https://github.com/Vdtry-06/origin-trace"

_CHUNK = 1 << 20

# Test hooks: _before_open runs between the check of the path and its open;
# _after_read(path) runs after the last byte is read, before the second check.
_before_open = None
_after_read = None


class FileChangedError(Exception):
    """The file changed, or was replaced, while it was hashed."""


def _check_regular(path, st):
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(
            "%s is a directory: hash one file (to record a directory, pack it first, for example with tar)" % path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("%s is not a regular file: refused" % path)


def sha256_file(path, follow_symlinks=False):
    """Return (lowercase hex sha256, bytes read) of the regular file at path."""
    want = os.lstat(path)
    if stat.S_ISLNK(want.st_mode):
        if not follow_symlinks:
            raise ValueError(
                "%s is a symbolic link: refused (hash its target with follow_symlinks=True, or name the target)" % path)
        want = os.stat(path)
    _check_regular(path, want)
    if _before_open is not None:
        _before_open()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if (before.st_dev, before.st_ino) != (want.st_dev, want.st_ino):
            raise FileChangedError(
                "%s: file changed while hashing (it was replaced between checking and opening it)" % path)
        _check_regular(path, before)
        h = hashlib.sha256()
        n = 0
        while True:
            chunk = f.read(_CHUNK)
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
        if _after_read is not None:
            _after_read(path)
        after = os.fstat(f.fileno())
    if n != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
        raise FileChangedError("%s: file changed while hashing" % path)
    return h.hexdigest(), n


def digest_facets(path, follow_symlinks=False, producer=PRODUCER):
    """Return the dataset facets {"originTrace_digest": {...}} of one file."""
    digest, _ = sha256_file(path, follow_symlinks=follow_symlinks)
    return {NAME: {"_producer": producer, "_schemaURL": SCHEMA_URL, "sha256": digest}}


def facets_for_files(paths, follow_symlinks=False, producer=PRODUCER):
    """Return {path: facets} for each path; a path given twice is an error."""
    out = {}
    for p in paths:
        if p in out:
            raise ValueError("%s is given twice" % p)
        out[p] = digest_facets(p, follow_symlinks=follow_symlinks, producer=producer)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Print the originTrace_digest facet of each file.")
    parser.add_argument("files", nargs="+")
    parser.add_argument("--follow-symlinks", action="store_true", help="hash the target of a symbolic link")
    args = parser.parse_args(argv)
    try:
        out = facets_for_files(args.files, follow_symlinks=args.follow_symlinks)
    except (OSError, ValueError, FileChangedError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    json.dump(out, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
