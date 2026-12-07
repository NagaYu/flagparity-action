"""J-81 (BZ-21, BZ-22): the paths the Action writes into the SARIF file, the JUnit file and the annotations use `/` on
every runner.

The detector's verdict paths come from os.path.relpath, so on Windows they use `\\` (measured on windows-latest,
BZ-17). Measured in code scanning (BZ-21): a SARIF uri `tests%5Cfixtures%5C...` is recorded as the path
`tests\\fixtures\\...`, which matches no file in the repository, and the same finding gets a second alert next to the
Linux one (the fingerprint differed too). wrapper/render.out_path replaces the platform's separator with `/`; the verdict
JSON itself stays the detector's bytes.

These tests stand in for Windows by setting render.SEP to `\\` and giving the wrapper the verdict the detector writes
on Windows (the same verdict with `\\` in each file path). The outputs must then be the same as on Linux, byte for byte.
On Linux and macOS (render.SEP `/`) a backslash is an ordinary file-name character and must be kept.
"""
import contextlib
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import quote

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import test_action as TA  # noqa: E402
from test_action import VENDOR, WS  # noqa: E402
from wrapper import outputs, render  # noqa: E402

FILES = ["flags/flagd-0003.json", "flags/flagd-0372.json", "flags/flipt-0077.yaml", "flags/flipt-0594.yaml",
         "flags/goff-0191.yaml", "flags/goff-0410.yaml"]
FAIL_ON = ["F1", "F2", "F3"]


@contextlib.contextmanager
def windows_sep():
    old = render.SEP
    render.SEP = "\\"
    try:
        yield
    finally:
        render.SEP = old


def windows_form(verdicts):
    """The verdict as the detector writes it on Windows: the same document with `\\` as the separator in each path."""
    w = copy.deepcopy(verdicts)
    for f in w["files"]:
        f["path"] = f["path"].replace("/", "\\")
    return w


class J81Paths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "verdicts.json")
            subprocess.run([TA.action_python(), "-E", "-s", "-m", "flagparity", "check"]
                           + [os.path.join(WS, f) for f in FILES] + ["--root", WS, "--out", out],
                           cwd=VENDOR, check=True, capture_output=True)
            with open(out, encoding="utf-8") as fh:
                cls.posix = json.load(fh)
        cls.win = windows_form(cls.posix)
        assert any("\\" in f["path"] for f in cls.win["files"])

    def test_out_path(self):
        self.assertEqual(render.SEP, os.sep)
        with windows_sep():
            self.assertEqual(render.out_path("tests\\fixtures\\flags\\a.json"), "tests/fixtures/flags/a.json")
            self.assertEqual(render.out_path("flags/a.json"), "flags/a.json")
        old = render.SEP
        render.SEP = "/"
        try:  # Linux and macOS: a backslash is part of the file name and is kept
            self.assertEqual(render.out_path("flags/a\\b.json"), "flags/a\\b.json")
        finally:
            render.SEP = old

    def test_sarif_same_as_linux(self):
        want = outputs.dumps_sarif(outputs.sarif(self.posix, FAIL_ON, WS))
        with windows_sep():
            doc = outputs.sarif(self.win, FAIL_ON, WS)
            got = outputs.dumps_sarif(doc)
        self.assertEqual(got, want)
        results = doc["runs"][0]["results"]
        self.assertGreater(len(results), 40)
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
        for u in uris:
            self.assertNotIn("%5C", u)
            self.assertNotIn("\\", u)
            self.assertIn(u, FILES)
        # the line search found every flag key through the Windows path (location_found), as on Linux
        self.assertTrue(all(r["properties"]["location_found"] for r in results))

    def test_fingerprints_same_as_linux(self):
        want = [r["partialFingerprints"] for r in outputs.sarif(self.posix, FAIL_ON, WS)["runs"][0]["results"]]
        with windows_sep():
            got = [r["partialFingerprints"] for r in outputs.sarif(self.win, FAIL_ON, WS)["runs"][0]["results"]]
        self.assertEqual(got, want)

    def test_junit_same_as_linux(self):
        # plus a file that is itself not judgeable (no flags): its one testcase `(file)` carries the path too
        posix = copy.deepcopy(self.posix)
        posix["files"].append({"path": "flags/broken.json", "format": "flagd", "status": "not-judgeable",
                               "reason": "test", "flags": []})
        want = outputs.junit(posix, FAIL_ON, True)
        self.assertIn('classname="flags/broken.json" name="(file)"', want)
        with windows_sep():
            got = outputs.junit(windows_form(posix), FAIL_ON, True)
        self.assertEqual(got, want)
        names = re.findall(r'(?:testsuite name|classname)="([^"]*)"', got)
        self.assertTrue(names)
        self.assertEqual({n for n in names if n not in FILES}, {"flags/broken.json"})

    def test_annotations_same_as_linux(self):
        for mode in ("free", "paid"):
            want = render.annotations(self.posix, mode, FAIL_ON)
            with windows_sep():
                got = render.annotations(self.win, mode, FAIL_ON)
            self.assertEqual(got, want, mode)
            self.assertTrue(got[0])
            for _, path, _, _ in got[0]:
                self.assertIn(path, FILES)

    def test_linux_keeps_backslash_in_file_names(self):
        """On Linux a file may be called `a\\b.json`: its uri keeps the backslash (percent-encoded), as before."""
        v = copy.deepcopy(self.posix)
        for f in v["files"]:
            f["path"] = f["path"].replace("flags/", "flags/odd\\")
        doc = outputs.sarif(v, FAIL_ON, None)
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in doc["runs"][0]["results"]}
        self.assertTrue(uris)
        for u in uris:
            self.assertTrue(u.startswith("flags/odd%5C"), u)
        self.assertEqual(quote("flags/odd\\x", safe="/"), "flags/odd%5Cx")

    def test_verdict_json_not_rewritten(self):
        """The verdict file is copied byte for byte (the detector's bytes, `\\` on Windows): out_path is not applied."""
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src.json")
            raw = json.dumps(self.win, indent=1).encode("utf-8")
            with open(src, "wb") as fh:
                fh.write(raw)
            sel = {"files": FILES, "skipped": [], "input_errors": [], "config_errors": [], "fail_on": FAIL_ON,
                   "fail_on_not_judgeable": False}
            with windows_sep():
                paths = outputs.write_all(os.path.join(tmp, "out"), src, self.win, sel, WS)
            with open(paths["verdict-path"], "rb") as fh:
                self.assertEqual(fh.read(), raw)


if __name__ == "__main__":
    unittest.main()
