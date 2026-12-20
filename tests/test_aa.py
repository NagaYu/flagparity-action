"""AA-1 to AA-6: the Action-layer defects found by the adversarial audit of 2026-12-19, fixed in the wrapper (the
bundled detector is unchanged: it stays byte-identical to the published v1.0).

  AA-1  one crafted flag file (a key written in JSON as "\\ud800", JSON nested 100,000 deep, a POSIX file name that
        is not UTF-8) made the detector process fail, so every file's verdict was lost and the paid gate exited 0
  AA-2  an out-dir inside the workspace followed symbolic links of the checked-out content
  AA-3  a glob that is not a valid pattern was an internal error (exit 0) instead of an input error (exit 2)
  AA-4  an out-dir with a line break: the gate failed but the step exited 0
  AA-5  a glob in `files` that matched nothing passed silently
  AA-6  repeated `**/` made glob matching take exponential time

Paid runs use the copy of the Action from licence_harness (fake Polar server on 127.0.0.1, dummy key).
"""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import run_local  # noqa: E402
from test_action import ACTION, VENDOR, action_python  # noqa: E402
from wrapper import detect, gh, outputs, render, selection  # noqa: E402
from wrapper import __main__ as M  # noqa: E402
from wrapper import licence_state  # noqa: E402
from wrapper import workdir as W  # noqa: E402

TEMP = []

# One F3 detection (variant "never" is never produced) on the flag whose key is given as JSON text.
F3 = """{
 "flags": {
  %s: {
   "state": "ENABLED",
   "variants": {"on": true, "off": false, "never": false},
   "defaultVariant": "on",
   "targeting": {"if": [{"==": [{"var": "tier"}, "gold"]}, "off", "on"]}
  }
 }
}
"""
SURROGATE = F3 % '"evil\\ud800key"'
PLAIN = F3 % '"plain-key"'
DEEP = '{"flags":' + "[" * 100000 + "]" * 100000 + "}"


def tmpdir(prefix="fp-aa-"):
    d = tempfile.mkdtemp(prefix=prefix)
    TEMP.append(d)
    return d


def workspace(files):
    d = tmpdir("fp-aa-ws-")
    for rel, data in files.items():
        p = os.path.join(d, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data.encode("utf-8") if isinstance(data, str) else data)
    return d


def read_bytes(p):
    with open(p, "rb") as fh:
        return fh.read()


def cli(ws, files, out):
    """The published CLI form (`-m flagparity check ... --out`): (returncode, bytes of out or None)."""
    p = subprocess.run([action_python(), "-E", "-s", "-m", "flagparity", "check"]
                       + [os.path.join(ws, *f.split("/")) for f in files] + ["--root", ws, "--out", out],
                       cwd=VENDOR, capture_output=True)
    return p.returncode, (read_bytes(out) if p.returncode == 0 else None)


def paid_run(ws, inputs):
    return run_local.run(ws, action_python(), inputs, **H.scenario("paid-verified"))


def free_run(ws, inputs):
    return run_local.run(ws, action_python(), inputs)


def messages(rep, level=None):
    return [a["message"] for a in rep["annotations"] if level is None or a["level"] == level]


def needs_python(cls):
    @classmethod
    def setUpClass(k):
        if not action_python():
            raise unittest.SkipTest("no Python 3.12 (FLAGPARITY_TEST_PYTHON)")
    cls.setUpClass = setUpClass
    return cls


def tearDownModule():
    for d in TEMP:
        shutil.rmtree(d, ignore_errors=True)
    H.cleanup()


# ------------------------------------------------------------------------------------------------ AA-1 detector
@needs_python
class AA1Detector(unittest.TestCase):
    def test_surrogate_key_written_as_json_escape(self):
        """The CLI v1.0 cannot write the verdict (unchanged); through the launcher it is valid JSON with the escape,
        and the key reads back as the same string."""
        ws = workspace({"flags/a.json": SURROGATE})
        rc, _ = cli(ws, ["flags/a.json"], os.path.join(tmpdir(), "ref.json"))
        self.assertEqual(rc, 1)  # the bundled detector is not changed
        work = tmpdir()
        out = os.path.join(work, "verdicts.json")
        ok, msg = detect.run(VENDOR, ["flags/a.json"], ws, out, python=action_python(), environ={})
        self.assertTrue(ok, msg)
        raw = read_bytes(out)
        self.assertIn(b'"evil\\ud800key"', raw)
        v = json.loads(raw.decode("utf-8"))
        fl = v["files"][0]["flags"][0]
        self.assertEqual((fl["flag"], fl["classes"]["F3"]["status"]), ("evil\ud800key", "detected"))
        self.assertEqual(os.listdir(work), ["verdicts.json"])

    def test_launcher_bytes_equal_cli_for_ordinary_text(self):
        """Non-ASCII keys and paths: the launcher's file is the CLI's, byte for byte."""
        ws = workspace({"flags/a.json": PLAIN, "flags/日本.json": F3 % '"café-日本→"'})
        files = ["flags/a.json", "flags/日本.json"]
        rc, ref = cli(ws, files, os.path.join(tmpdir(), "ref.json"))
        self.assertEqual(rc, 0)
        out = os.path.join(tmpdir(), "verdicts.json")
        self.assertEqual(detect.run(VENDOR, files, ws, out, python=action_python(), environ={}), (True, None))
        self.assertEqual(read_bytes(out), ref)

    def test_one_bad_file_is_left_out(self):
        """A file that makes the detector fail is found and left out; the verdict is the detector's own output for
        the other files (byte-identical to the CLI on them)."""
        ws = workspace({"flags/a.json": PLAIN, "flags/b.json": DEEP, "flags/c.json": F3 % '"other"',
                        "flags/d.json": PLAIN})
        files = ["flags/a.json", "flags/b.json", "flags/c.json", "flags/d.json"]
        rc, _ = cli(ws, files, os.path.join(tmpdir(), "x.json"))
        self.assertEqual(rc, 1)
        work = tmpdir()
        out = os.path.join(work, "verdicts.json")
        ok, msg, left = detect.run_isolated(VENDOR, files, ws, out, python=action_python(), environ={})
        self.assertTrue(ok, msg)
        self.assertEqual([f for f, _ in left], ["flags/b.json"])
        self.assertIn("RecursionError", left[0][1])
        _, ref = cli(ws, ["flags/a.json", "flags/c.json", "flags/d.json"], os.path.join(tmpdir(), "ref.json"))
        self.assertEqual(read_bytes(out), ref)
        self.assertEqual(os.listdir(work), ["verdicts.json"])  # no probe file, no argument file

    def test_two_bad_files(self):
        ws = workspace({"flags/a.json": DEEP, "flags/b.json": PLAIN, "flags/c.json": PLAIN, "flags/z.json": DEEP})
        files = ["flags/a.json", "flags/b.json", "flags/c.json", "flags/z.json"]
        out = os.path.join(tmpdir(), "verdicts.json")
        ok, msg, left = detect.run_isolated(VENDOR, files, ws, out, python=action_python(), environ={})
        self.assertTrue(ok, msg)
        self.assertEqual([f for f, _ in left], ["flags/a.json", "flags/z.json"])
        self.assertEqual([f["path"] for f in json.loads(read_bytes(out))["files"]], ["flags/b.json", "flags/c.json"])

    def test_nothing_checkable_keeps_the_first_failure(self):
        for files in (["flags/a.json"], ["flags/a.json", "flags/b.json"]):
            ws = workspace({"flags/a.json": DEEP, "flags/b.json": DEEP})
            work = tmpdir()
            out = os.path.join(work, "verdicts.json")
            ok, msg, left = detect.run_isolated(VENDOR, files, ws, out, python=action_python(), environ={})
            self.assertEqual((ok, left), (False, []))
            self.assertTrue(msg.startswith("detector exited with 1: RecursionError"), msg)
            self.assertEqual(os.listdir(work), [])  # no half-written verdict left behind

    def test_run_budget(self):
        """At most max_runs detector runs; when the budget runs out the first failure stands."""
        files = ["f%02d.json" % i for i in range(40)]
        calls = []

        def fake(vendor, group, ws, out, python=None, environ=None):
            calls.append(list(group))
            return False, "detector exited with 1: X"
        with mock.patch.object(detect, "run", fake):
            ok, msg, left = detect.run_isolated(VENDOR, files, "/w", "/w/v.json", max_runs=10)
        self.assertEqual((ok, msg, left), (False, "detector exited with 1: X", []))
        self.assertLessEqual(len(calls), 9)  # one run is kept for the final verdict
        calls.clear()

        def ok_run(vendor, group, ws, out, python=None, environ=None):
            calls.append(list(group))
            return True, None
        with mock.patch.object(detect, "run", ok_run):
            self.assertEqual(detect.run_isolated(VENDOR, files, "/w", "/w/v.json"), (True, None, []))
        self.assertEqual(len(calls), 1)  # no extra run when the detector succeeds

    def test_startup_failure_is_not_isolated(self):
        calls = []

        def fake(vendor, group, ws, out, python=None, environ=None):
            calls.append(group)
            return False, "detector could not be started (FileNotFoundError)"
        with mock.patch.object(detect, "run", fake):
            ok, msg, left = detect.run_isolated(VENDOR, ["a", "b", "c"], "/w", "/w/v.json")
        self.assertEqual((ok, left, len(calls)), (False, [], 1))


# ------------------------------------------------------------------------------------------------ AA-1 Action runs
@needs_python
class AA1Action(unittest.TestCase):
    def test_surrogate_key_paid(self):
        for on_error in ("warn", "fail"):
            ws = workspace({"flags/a.json": SURROGATE})
            rep = paid_run(ws, {"files": "flags/a.json", "on-error": on_error})
            o = rep["outputs"]
            self.assertEqual((rep["exit_code"], o["gate"], o["detected-count"]), (1, "fail", "1"), on_error)
            self.assertFalse([m for m in messages(rep) if "internal error" in m], messages(rep))
            self.assertIn("evil\\ud800key", " ".join(messages(rep, "error")))
            self.assertIn("| evil\\ud800key |", rep["summary"])  # escaped after md(): Markdown shows it as is
            s = json.loads(read_bytes(o["sarif-path"]).decode("utf-8"))
            self.assertEqual(s["runs"][0]["results"][0]["properties"]["flag"], "evil\ud800key")
            self.assertIn("evil\ufffdkey", read_bytes(o["junit-path"]).decode("utf-8"))  # XML cannot carry it
            json.loads(read_bytes(o["verdict-path"]).decode("utf-8"))

    def test_surrogate_file_next_to_ordinary_detection(self):
        ws = workspace({"flags/a.json": PLAIN, "flags/b.json": SURROGATE})
        rep = paid_run(ws, {"files": "flags/a.json\nflags/b.json"})
        self.assertEqual((rep["exit_code"], rep["outputs"]["gate"], rep["outputs"]["detected-count"]), (1, "fail", "2"))

    def test_surrogate_key_free(self):
        ws = workspace({"flags/a.json": SURROGATE})
        rep = free_run(ws, {"files": "flags/a.json"})
        self.assertEqual(rep["exit_code"], 0)
        self.assertIn("| evil\\ud800key |", rep["summary"])
        self.assertIn("F3", rep["summary"])
        self.assertFalse([m for m in messages(rep) if "internal error" in m])

    def test_deep_file_left_out_and_named(self):
        ws = workspace({"flags/a.json": PLAIN, "flags/deep.json": DEEP})
        rep = paid_run(ws, {"files": "flags/a.json\nflags/deep.json"})
        self.assertEqual((rep["exit_code"], rep["outputs"]["gate"], rep["outputs"]["detected-count"]), (1, "fail", "1"))
        internal = [m for m in messages(rep, "warning") if "internal error" in m]
        self.assertEqual(len(internal), 1, internal)
        self.assertIn("flags/deep.json, which was left out", internal[0])
        self.assertIn("flags/deep.json, which was left out", rep["summary"])
        v = json.loads(read_bytes(rep["outputs"]["verdict-path"]))
        self.assertEqual([f["path"] for f in v["files"]], ["flags/a.json"])
        rep = paid_run(ws, {"files": "flags/a.json\nflags/deep.json", "on-error": "fail"})
        self.assertEqual((rep["exit_code"], rep["outputs"]["gate"]), (2, "fail"))

    def test_deep_file_alone_is_not_evaluated(self):
        ws = workspace({"flags/deep.json": DEEP})
        rep = paid_run(ws, {"files": "flags/deep.json"})
        self.assertEqual((rep["exit_code"], rep["outputs"]["gate"], rep["outputs"]["verdict-path"]), (0, "", ""))
        self.assertIn("Gate: not evaluated", rep["summary"])


class AA1Undecodable(unittest.TestCase):
    """A POSIX file name that is not UTF-8 reaches the wrapper as a surrogate escape (os.fsdecode). macOS APFS cannot
    create one, so the wrapper's functions are given such a path directly."""
    NAME = os.fsdecode(b"flags/caf\xff.json") if os.name != "nt" else "flags/caf\udcff.json"

    def test_outputs(self):
        v = {"schema": "flagparity.verdict/v1", "tool": {"name": "flagparity", "version": "x"}, "files": [{
            "path": self.NAME, "sha256": "0" * 64, "format": "flagd", "status": "judged",
            "flags": [{"flag": "k\ud800", "classes": {"F3": {"status": "detected", "findings": []}}}]}]}
        s = outputs.sarif(v, ["F3"])
        res = s["runs"][0]["results"][0]
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "flags/caf%FF.json" if os.name != "nt" else "flags/caf%ED%B3%BF.json")
        text = outputs.dumps_sarif(s)
        self.assertEqual(json.loads(outputs._utf8(text).decode("utf-8")), json.loads(text))
        out = tmpdir()
        sel = {"files": [self.NAME], "fail_on": ["F3"], "inputs": {"files": [self.NAME]}}
        vp = os.path.join(tmpdir(), "v.json")
        with open(vp, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump(v, fh, ensure_ascii=False)
        paths = outputs.write_all(out, vp, v, sel, None)
        for k in ("sarif-path", "scan-manifest-path", "verdict-path"):
            json.loads(read_bytes(paths[k]).decode("utf-8"))
        self.assertEqual(json.loads(read_bytes(paths["scan-manifest-path"]))["selected"], [self.NAME])
        read_bytes(paths["junit-path"]).decode("utf-8")
        # the work directory's JSON round-trips; the summary and annotations are UTF-8
        work = tmpdir()
        W.write_json(work, W.SELECTION, sel)
        self.assertEqual(W.read_json(work, W.SELECTION), sel)
        self.assertEqual(gh.safe(self.NAME), "flags/caf\\udcff.json")
        self.assertEqual(gh.safe("é→日本"), "é→日本")
        summ = os.path.join(tmpdir(), "summary.md")
        lic = licence_state.make("PAID_VERIFIED", key_hash_prefix="0" * 8)
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": summ, "GITHUB_OUTPUT": summ + ".out"}), \
                mock.patch("sys.stdout", new=open(os.devnull, "w", encoding="utf-8")):
            render.emit(v, dict(sel, warnings=[], input_errors=[], config_errors=[]), lic, "paid", [],
                        gate=outputs.gate_items(v, ["F3"], False), outs=paths, counts={"gate": "fail"})
        self.assertIn("### flags/caf\\udcff.json", read_bytes(summ).decode("utf-8"))


# ------------------------------------------------------------------------------------------------ AA-2
@needs_python
class AA2OutDirLinks(unittest.TestCase):
    def test_file_link_replaced_not_followed(self):
        outside = tmpdir()
        victim = os.path.join(outside, "victim.txt")
        for name in ("verdicts.json", "flagparity.sarif.tmp", "junit.xml", "scan-manifest.json.tmp"):
            with open(victim, "w") as fh:
                fh.write("ORIGINAL CONTENT\n")
            ws = workspace({"flags/a.json": PLAIN, "reports/keep.txt": "x"})
            os.symlink(victim, os.path.join(ws, "reports", name))
            rep = paid_run(ws, {"files": "flags/a.json", "out-dir": "reports"})
            self.assertEqual((rep["exit_code"], rep["outputs"]["gate"]), (1, "fail"), name)
            self.assertEqual(read_bytes(victim), b"ORIGINAL CONTENT\n", name)
            for out in ("verdicts.json", "flagparity.sarif", "junit.xml", "scan-manifest.json"):
                p = os.path.join(ws, "reports", out)
                self.assertTrue(os.path.isfile(p) and not os.path.islink(p), (name, out))
            self.assertFalse([n for n in os.listdir(os.path.join(ws, "reports")) if n.endswith(".tmp")], name)

    def test_directory_link_is_an_input_error(self):
        for out_dir, link in (("reports", "reports"), ("a/b/c", "a/b"), ("a/b/c", "a")):
            outside = tmpdir()
            ws = workspace({"flags/a.json": PLAIN})
            os.makedirs(os.path.dirname(os.path.join(ws, *link.split("/"))), exist_ok=True)
            os.symlink(outside, os.path.join(ws, *link.split("/")))
            rep = paid_run(ws, {"files": "flags/a.json", "out-dir": out_dir})
            o = rep["outputs"]
            self.assertEqual((rep["exit_code"], o["gate"]), (2, "fail"), out_dir)
            self.assertEqual([o[k] for k in M.OUTPUT_PATHS], ["", "", "", ""])
            self.assertIn("`%s` is a symbolic link (not followed)" % link, " ".join(messages(rep, "error")))
            written = [os.path.join(d, n) for d, _, ns in os.walk(outside) for n in ns]
            self.assertEqual(written, [], out_dir)

    def test_previous_outputs_removed_not_their_targets(self):
        outside = tmpdir()
        victim = os.path.join(outside, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("ORIGINAL CONTENT\n")
        out = tmpdir()
        os.symlink(victim, os.path.join(out, "junit.xml"))
        outputs.write_all(out, None, None, {"files": []}, None)
        self.assertFalse(os.path.lexists(os.path.join(out, "junit.xml")))
        self.assertEqual(read_bytes(victim), b"ORIGINAL CONTENT\n")

    def test_outside_workspace_and_default_unaffected(self):
        ws = workspace({"x": ""})
        outputs.check_out_dir(os.path.join(tmpdir(), "elsewhere"), ws)  # an absolute out-dir elsewhere
        outputs.check_out_dir(os.path.join(ws, "reports", "sub"), ws)   # inside, no links
        outputs.check_out_dir(ws, ws)                                    # the workspace itself


# ------------------------------------------------------------------------------------------------ AA-3
class AA3BadGlobs(unittest.TestCase):
    def test_invalid_class_is_a_config_error(self):
        ws = workspace({"flags/a.json": PLAIN})
        for inputs, name in (({"files": "flags/[].json\nflags/a.json"}, "files"),
                             ({"files": "flags/[z-a].json\nflags/a.json"}, "files"),
                             ({"files": "flags/a.json", "exclude": "[z-a]"}, "exclude"),
                             ({"files": "flags/a.json", "scan": "repo", "include": "[]"}, "include"),
                             ({"files": "flags/[!].json\nflags/a.json"}, "files")):
            doc = selection.select("paid", ws, inputs)
            self.assertEqual(doc["files"], ["flags/a.json"], inputs)
            self.assertEqual(len(doc["config_errors"]), 1, inputs)
            self.assertTrue(doc["config_errors"][0].startswith("`%s` glob " % name), doc["config_errors"])
            self.assertIn("is not a valid pattern", doc["config_errors"][0])
        with self.assertRaises(selection.GlobError):
            selection.Glob("[]")

    @unittest.skipUnless(action_python(), "no Python 3.12")
    def test_action_exit_2(self):
        ws = workspace({"flags/a.json": PLAIN})
        rep = paid_run(ws, {"files": "flags/[z-a].json\nflags/a.json"})
        o = rep["outputs"]
        self.assertEqual((rep["exit_code"], o["gate"], o["detected-count"]), (2, "fail", "1"))
        self.assertFalse([m for m in messages(rep) if "internal error" in m])


# ------------------------------------------------------------------------------------------------ AA-4
class AA4OutDirLineBreak(unittest.TestCase):
    def test_selection(self):
        ws = workspace({"flags/a.json": PLAIN})
        for raw in ("reports\nmore", "reports\r\nmore", "a\rb"):
            doc = selection.select("paid", ws, {"files": "flags/a.json", "out_dir": raw})
            self.assertIsNone(doc["out_dir"])
            self.assertEqual(len(doc["config_errors"]), 1)
            self.assertIn("is not a single line", doc["config_errors"][0])
        doc = selection.select("paid", ws, {"files": "flags/a.json", "out_dir": "  reports  \n"})
        self.assertEqual((doc["out_dir"], doc["config_errors"]), ("reports", []))

    @unittest.skipUnless(action_python(), "no Python 3.12")
    def test_action_exit_2_and_outputs(self):
        ws = workspace({"flags/a.json": PLAIN})
        rep = paid_run(ws, {"files": "flags/a.json", "out-dir": "reports\nmore"})
        o = rep["outputs"]
        self.assertEqual((rep["exit_code"], o["gate"], o["detected-count"]), (2, "fail", "1"))
        self.assertTrue(o["verdict-path"].startswith(os.path.join(rep["runner_temp"], "flagparity-out")))
        self.assertFalse(os.path.exists(os.path.join(ws, "reports\nmore")))


# ------------------------------------------------------------------------------------------------ AA-5
class AA5UnmatchedGlobs(unittest.TestCase):
    def test_warnings(self):
        ws = workspace({"flags/[prod].json": PLAIN, "flags/p.json": PLAIN})
        doc = selection.select("paid", ws, {"files": "flag/*.json"})
        self.assertEqual((doc["files"], doc["config_errors"]), ([], []))
        self.assertEqual(doc["warnings"], ["glob 'flag/*.json' in `files` matches no file"])
        doc = selection.select("paid", ws, {"files": "flags/[prod].json"})
        self.assertEqual(doc["files"], ["flags/p.json"])  # `[prod]` is a class: p, r, o or d
        self.assertEqual(len(doc["warnings"]), 1)
        self.assertIn("does not match the file with exactly this name (it matches 1 file(s))", doc["warnings"][0])
        self.assertIn("`[[]`", doc["warnings"][0])
        doc = selection.select("paid", ws, {"files": "flags/[[]prod].json"})
        self.assertEqual((doc["files"], doc["warnings"]), (["flags/[prod].json"], []))
        doc = selection.select("paid", ws, {"files": "flags/*.json"})
        self.assertEqual((len(doc["files"]), doc["warnings"]), (2, []))

    @unittest.skipUnless(action_python(), "no Python 3.12")
    def test_action_warns_exit_unchanged(self):
        ws = workspace({"flags/a.json": PLAIN})
        rep = paid_run(ws, {"files": "flag/*.json"})
        self.assertEqual((rep["exit_code"], rep["outputs"]["gate"]), (0, "pass"))
        self.assertIn("glob 'flag/*.json' in `files` matches no file", messages(rep, "warning"))


# ------------------------------------------------------------------------------------------------ AA-6
def reference_regex(pattern):
    """The v1 translation to a regular expression (before AA-6), kept here as the reference grammar."""
    pat = pattern.strip()
    while pat.startswith("./"):
        pat = pat[2:]
    out = []
    i, n = 0, len(pat)
    empty = False
    while i < n:
        if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pat.startswith("**", i) and (i == 0 or pat[i - 1] == "/") and i + 2 == n:
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = pat.find("]", i + 2 if pat.startswith("[!", i) or pat.startswith("[^", i) else i + 1)
            if j == -1:
                out.append(re.escape("["))
                i += 1
            else:
                body = pat[i + 1:j]
                if body[:1] in ("!", "^"):
                    body = "^" + body[1:]
                empty = empty or body in ("", "^")
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$"), empty


class AA6GlobTime(unittest.TestCase):
    def test_repeated_double_star_is_fast(self):
        path = "/".join("d%d" % i for i in range(30)) + "/y.json"
        for k in (9, 16, 64):  # v1: about 8 s at 9 (x5.6 per step from 0.27 s at 7), minutes at 16
            g = selection.glob_regex("**/" * k + "x.json")
            t = time.perf_counter()
            self.assertFalse(g.match(path))
            self.assertTrue(g.match(path[:-6] + "x.json"))
            self.assertLess(time.perf_counter() - t, 0.5, k)
        t = time.perf_counter()
        self.assertFalse(selection.Glob("*a" * 12 + "*b").match("a" * 255))
        self.assertLess(time.perf_counter() - t, 0.5)

    def test_same_matches_as_v1(self):
        """Seeded random patterns and paths over the grammar's characters: the same answer as the v1 regular
        expression, except that an empty class (`[]`, `[!]`) is now always invalid (v1 compiled it when a later
        class closed it)."""
        rnd = random.Random(20261220)
        alpha, palpha = "ab/.*?[]!^-\\", "ab/.[]\\-^!"
        pairs = changed = 0
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for _ in range(6000):
                p = "".join(rnd.choice(alpha) for _ in range(rnd.randint(0, 10)))
                try:
                    old, empty = reference_regex(p)
                except re.error:
                    self.assertRaises(selection.GlobError, selection.Glob, p)
                    continue
                if empty:
                    self.assertRaises(selection.GlobError, selection.Glob, p)
                    changed += 1
                    continue
                g = selection.Glob(p)
                for _ in range(10):
                    s = "".join(rnd.choice(palpha) for _ in range(rnd.randint(0, 9)))
                    pairs += 1
                    self.assertEqual(g.match(s), bool(old.match(s)), (p, s))
        self.assertGreater(pairs, 40000)
        self.assertGreater(changed, 0)


# ------------------------------------------------------------------------------------------------ BZ-25
CLEAN = '{"flags": {"plain": {"state": "ENABLED", "variants": {"on": true}, "defaultVariant": "on"}}}'


class _BrokenStdout:
    def write(self, s):
        raise UnicodeEncodeError("cp1252", str(s), 0, 1, "character maps to <undefined>")

    def flush(self):
        pass


@needs_python
class BZ25RenderSafeguard(unittest.TestCase):
    """BZ-25 (owner decision, 2026-12-20): when render cannot write its messages, the exit code is still decided by
    the gate, the input errors and `on-error` (before, any exception in render exited 0 with `on-error: warn`; the
    other half of AA-4's cause, and J-80's symptom)."""

    def render(self, files, inputs=None, paid=True, stdout=None):
        ws = workspace(files)
        inputs = dict({"files": "\n".join(sorted(files))}, **(inputs or {}))
        rep = run_local.run(ws, action_python(), inputs, stop_after="detect",
                            **(H.scenario("paid-verified") if paid else {}))
        work = os.path.join(tmpdir("fp-aa-work-"), "work")
        shutil.copytree(rep["work"], work)
        rt = tmpdir("fp-aa-rt-")
        env = {"GITHUB_WORKSPACE": ws, "RUNNER_TEMP": rt, "GITHUB_OUTPUT": os.path.join(rt, "out"),
               "GITHUB_STEP_SUMMARY": os.path.join(rt, "summary"),
               "FP_ON_ERROR": (inputs.get("on-error") or "warn")}
        out = stdout if stdout is not None else __import__("io").StringIO()
        boom = UnicodeEncodeError("cp1252", "\u2192", 0, 1, "character maps to <undefined>")
        with mock.patch.dict(os.environ, env), mock.patch.object(render, "emit", side_effect=boom), \
                mock.patch("sys.stdout", out):
            code = M.main(["render", "--work", work])
        return code, (out.getvalue() if stdout is None else ""), [e for e in W.errors(work) if e["step"] == "render"]

    def test_gate_failure_exits_1(self):
        code, out, errs = self.render({"flags/a.json": PLAIN})
        self.assertEqual(code, 1)
        self.assertEqual(len(errs), 1)
        self.assertIn("UnicodeEncodeError", errs[0]["message"])
        self.assertIn("::warning title=FlagParity::FlagParity internal error in render: UnicodeEncodeError", out)

    def test_on_error_fail_exits_2(self):
        self.assertEqual(self.render({"flags/a.json": PLAIN}, {"on-error": "fail"})[0], 2)

    def test_input_error_exits_2(self):
        code, out, errs = self.render({"flags/a.json": PLAIN}, {"files": "flags/a.json\nflags/missing.json"})
        self.assertEqual(code, 2)

    def test_nothing_detected_exits_0(self):
        self.assertEqual(self.render({"flags/a.json": CLEAN})[0], 0)

    def test_free_exits_0(self):
        self.assertEqual(self.render({"flags/a.json": PLAIN}, paid=False)[0], 0)

    def test_stdout_itself_broken(self):
        """The warning about the failure cannot be written either (J-80's stdout): the gate still decides."""
        code, out, errs = self.render({"flags/a.json": PLAIN}, stdout=_BrokenStdout())
        self.assertEqual((code, len(errs)), (1, 1))


# ------------------------------------------------------------------------------------------------ documents
class AADocuments(unittest.TestCase):
    def test_readme(self):
        with open(os.path.join(ACTION, "README.md"), encoding="utf-8") as fh:
            readme = " ".join(fh.read().split())
        for claim in ("A glob that is not a valid pattern", "matches no file gets a warning", "`[[]`",
                      "must be a single line", "a symbolic link, is an input error",
                      "which was left out", "as a JSON escape", "never exits 0 because a message could not be"):
            self.assertIn(claim, readme)


if __name__ == "__main__":
    unittest.main()
