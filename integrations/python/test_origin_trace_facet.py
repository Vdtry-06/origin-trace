"""Tests for origin_trace_facet. Run: python -m unittest discover -s integrations/python

If ORIGIN_TRACE_BIN names an origin-trace binary, the facets are also
compared with `origin-trace facet digest` (all but _producer).
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import origin_trace_facet as otf  # noqa: E402


class FacetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        otf._before_open = None
        otf._after_read = None

    def tearDown(self):
        otf._before_open = None
        otf._after_read = None
        self.tmp.cleanup()

    def write(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_digest(self):
        for data in (b"", b"a", b"0123456789" * 300000):
            p = self.write("f", data)
            facets = otf.digest_facets(p)
            self.assertEqual(facets, {"originTrace_digest": {
                "_producer": otf.PRODUCER,
                "_schemaURL": otf.SCHEMA_URL,
                "sha256": hashlib.sha256(data).hexdigest(),
            }})

    def test_producer_is_the_repository(self):
        self.assertEqual(otf.PRODUCER, "https://github.com/Vdtry-06/origin-trace")
        p = self.write("f", b"x")
        mine = otf.digest_facets(p, producer="https://example.com/pipeline")
        self.assertEqual(mine["originTrace_digest"]["_producer"], "https://example.com/pipeline")

    def test_empty_file(self):
        p = self.write("empty", b"")
        self.assertEqual(otf.sha256_file(p),
                         ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0))

    def test_directory(self):
        with self.assertRaisesRegex(IsADirectoryError, "tar"):
            otf.sha256_file(self.dir)

    def test_symlink(self):
        target = self.write("target", b"content")
        link = os.path.join(self.dir, "link")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError) as e:
            self.skipTest("cannot create a symbolic link here: %s" % e)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            otf.sha256_file(link)
        self.assertEqual(otf.sha256_file(link, follow_symlinks=True)[0],
                         hashlib.sha256(b"content").hexdigest())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs here")
    def test_fifo(self):
        p = os.path.join(self.dir, "fifo")
        os.mkfifo(p)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            otf.sha256_file(p)

    def test_changed_while_hashing(self):
        def append(path):
            with open(path, "ab") as w:
                w.write(b"more")

        def truncate(path):
            os.truncate(path, 2)

        def touch(path):
            st = os.stat(path)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 3600 * 10**9))

        for change in (append, truncate, touch):
            with self.subTest(change.__name__):
                p = self.write("f", b"content")
                otf._after_read = change
                with self.assertRaises(otf.FileChangedError):
                    otf.sha256_file(p)

    def test_replaced_before_open(self):
        p = self.write("f", b"content")
        other = self.write("other", b"content")
        otf._before_open = lambda: os.replace(other, p)
        with self.assertRaisesRegex(otf.FileChangedError, "replaced"):
            otf.sha256_file(p)

    def test_given_twice(self):
        p = self.write("f", b"x")
        with self.assertRaisesRegex(ValueError, "twice"):
            otf.facets_for_files([p, p])

    def test_main(self):
        p = self.write("f", b"x")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(otf.main([p]), 0)
        self.assertEqual(json.loads(out.getvalue()), {p: otf.digest_facets(p)})
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(otf.main([self.dir]), 1)
        self.assertIn("is a directory", err.getvalue())

    @unittest.skipUnless(os.environ.get("ORIGIN_TRACE_BIN"), "ORIGIN_TRACE_BIN not set")
    def test_same_as_go(self):
        paths = [self.write("a", b""), self.write("b", b"some bytes\n")]
        r = subprocess.run([os.path.abspath(os.environ["ORIGIN_TRACE_BIN"]), "facet", "digest"] + paths,
                           capture_output=True, check=True)
        go = json.loads(r.stdout)
        py = otf.facets_for_files(paths)
        for d in (go, py):
            for facets in d.values():
                del facets["originTrace_digest"]["_producer"]
        self.assertEqual(go, py)


if __name__ == "__main__":
    unittest.main()
