"""J-75 and J-76 (business Phase 2, part 7; DECISIONS.md BZ-8; record: BUSINESS-PHASE2-7.md).

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v

  TJ75Launcher    the detector's file list goes through <work>/detector-args.json, not the command line: the list
                  holds exactly the old arguments (paths only, no key), the executed command line is fixed and short,
                  the file is removed when the detector ends; the launcher gives the module the same sys.argv,
                  sys.path[0], __name__ and exit code as `-m` (a probe module, every interpreter under test)
  TJ75ArgvLong    `argv-long` (5,000 files, relative paths 230-232 bytes; over this host's ARG_MAX with the old
                  command line): the detector starts, a verdict is written, and it is byte-identical to the published
                  v1.0 CLI `check` (I-1)
  TJ76InputErrors 20,000 `files` entries that do not exist (BUSINESS-PHASE2-6.md §5.2 c): the summary is under
                  1,000,000 bytes and lists the first 20 input errors and a count; 20 input-error annotations and one
                  count annotation; the exit code stays 2; scan-manifest.json keeps all 20,000
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import t6_scale as T  # noqa: E402
from test_action import FIVE, VENDOR, WS, action_python, cli_reference  # noqa: E402
from wrapper import detect, licence_state, render  # noqa: E402

_DIRS = []
SENTINEL = "fp-test-key-j75-0123456789abcdef"


def tearDownModule():
    for d in _DIRS:
        shutil.rmtree(d, ignore_errors=True)
    H.cleanup()


def tmpdir(prefix="fp-t7j-"):
    d = tempfile.mkdtemp(prefix=prefix)
    _DIRS.append(d)
    return d


def pythons():
    """The Action's Python, then the extra interpreters of the cross-version check (if set)."""
    py = action_python()
    if not py:
        raise unittest.SkipTest("no Python 3.12 (FLAGPARITY_TEST_PYTHON)")
    extra = [p for p in os.environ.get("FLAGPARITY_TEST_EXTRA_PYTHONS", "").split(os.pathsep) if p]
    return [py] + extra


def cli_reference_short(files, ws, out):
    """The published v1.0 CLI, `python3 -m flagparity check FILE... --root WS --out OUT`, run from the deepest
    directory that holds every file, with the files given relative to it, so that its own command line fits this
    host's ARG_MAX. The labels in the verdict are os.path.relpath(FILE, WS), so they are the same as with absolute
    paths (WS is given as its real path: os.getcwd() returns real paths). The published tree is put on sys.path
    with PYTHONPATH (it is not the working directory here)."""
    T.need_stage()
    real_ws = os.path.realpath(ws)
    absf = [os.path.join(real_ws, *f.split("/")) for f in files]
    base = os.path.commonpath([os.path.dirname(p) for p in absf])
    args = [os.path.relpath(p, base) for p in absf]
    env = dict(os.environ, PYTHONPATH=T.STAGE)
    cmd = [T.ref_python(), "-m", "flagparity", "check"] + args + ["--root", real_ws, "--out", out]
    p = subprocess.run(cmd, cwd=base, env=env, capture_output=True)
    if p.returncode != 0:
        raise AssertionError("reference CLI failed: %r" % p.stderr[-300:])
    return T.read_bytes(out), T.argv_bytes(cmd, env)["total"]


PROBE = r'''
import json, os, sys
print(json.dumps({"argv1": sys.argv[1:], "argv0": sys.argv[0], "path0": sys.path[0], "name": __name__,
                  "package": __package__, "cwd": os.getcwd()}))
sys.stdout.flush()
mode = sys.argv[1] if len(sys.argv) > 1 else ""
if mode == "raise":
    raise ValueError("boom")
if mode.startswith("exit"):
    sys.exit(int(mode[4:]))
'''


class TJ75Launcher(unittest.TestCase):
    def test_args_file_is_the_old_arguments_paths_only_and_removed(self):
        files = sorted(FIVE)
        work = tmpdir()
        out = os.path.join(work, "verdicts.json")
        seen = {}
        real = subprocess.run

        def spy(cmd, *a, **k):
            seen["cmd"] = list(cmd)
            seen["env"] = dict(k.get("env") or {})
            with open(cmd[-1], "rb") as fh:
                seen["raw"] = fh.read()
            return real(cmd, *a, **k)
        env = dict(os.environ, FP_LICENCE_KEY=SENTINEL, FLAGPARITY_TEST_KEY_SENTINEL=SENTINEL)
        with mock.patch.object(detect.subprocess, "run", spy):
            ok, msg = detect.run(VENDOR, files, WS, out, python=action_python(), environ=env)
        self.assertTrue(ok, msg)
        cmd = seen["cmd"]
        # the executed command line: fixed, short, no file names in it
        self.assertEqual(cmd, detect.launch_command(action_python(), os.path.join(work, detect.ARGS_FILE)))
        self.assertEqual(cmd[1:5], ["-E", "-s", "-c", detect.LAUNCHER])
        self.assertFalse([c for c in cmd if any(f.split("/")[-1] in c for f in files)])
        self.assertNotIn('"', detect.LAUNCHER)
        self.assertNotIn("\n", detect.LAUNCHER)
        # the list: exactly the old arguments after `-m flagparity`, in the work directory, ASCII JSON
        self.assertEqual(os.path.dirname(cmd[-1]), work)
        args = json.loads(seen["raw"].decode("ascii"))
        self.assertEqual(args, detect.command(action_python(), files, WS, out)[5:])
        self.assertEqual(args, ["check"] + [os.path.join(WS, f) for f in files] + ["--root", WS, "--out", out])
        # paths only: no key, no licence state, no environment
        self.assertNotIn(SENTINEL.encode(), seen["raw"])
        self.assertFalse([k for k in seen["env"] if k.startswith(("FP_", "FLAGPARITY_"))])
        for a in args:
            self.assertTrue(a in ("check", "--root", "--out") or os.path.isabs(a), a)
        # removed when the detector ends; the verdict is the CLI's
        self.assertEqual(sorted(os.listdir(work)), ["verdicts.json"])
        self.assertEqual(T.read_bytes(out), cli_reference(files, os.path.join(tmpdir(), "ref.json")))

    def test_args_file_removed_when_detector_fails(self):
        work = tmpdir()
        out = os.path.join(work, "verdicts.json")
        ok, msg = detect.run(VENDOR, ["does/not/exist.json"], WS, out, python=action_python(), environ={})
        self.assertFalse(ok)
        self.assertTrue(msg.startswith("detector exited with 1: FileNotFoundError"), msg)
        self.assertEqual(os.listdir(work), [])

    def test_launcher_is_like_dash_m(self):
        """A probe module named `flagparity`: sys.argv (both [0] and [1:]), sys.path[0], __name__, __package__,
        the working directory, stdout, the exit code and the last stderr line are the same as with `-m`."""
        vendor = tmpdir()
        os.mkdir(os.path.join(vendor, "flagparity"))
        open(os.path.join(vendor, "flagparity", "__init__.py"), "w").close()
        with open(os.path.join(vendor, "flagparity", "__main__.py"), "w", encoding="utf-8") as fh:
            fh.write(PROBE)
        argsdir = tmpdir()
        cases = [["exit0", "a b", "--root", "/x y"], ["exit2"], ["exit7", "é", "日本"], ["raise"], []]
        for py in pythons():
            for case in cases:
                a = subprocess.run([py, "-E", "-s", "-m", "flagparity"] + case, cwd=vendor, capture_output=True)
                af = os.path.join(argsdir, "args.json")
                detect.write_args(af, case)
                b = subprocess.run(detect.launch_command(py, af), cwd=vendor, capture_output=True)
                self.assertEqual(b.returncode, a.returncode, (py, case))
                self.assertEqual(json.loads(b.stdout), json.loads(a.stdout), (py, case))
                self.assertEqual(b.stdout, a.stdout, (py, case))
                last = [p.stderr.decode().strip().splitlines()[-1:] for p in (a, b)]
                self.assertEqual(last[1], last[0], (py, case))

    def test_real_detector_usage_error_is_the_same(self):
        """The bundled detector's own usage error (`check` without files): exit 2 and the same stderr."""
        af = os.path.join(tmpdir(), "args.json")
        detect.write_args(af, ["check"])
        for py in pythons():
            a = subprocess.run([py, "-E", "-s", "-m", "flagparity", "check"], cwd=VENDOR, capture_output=True)
            b = subprocess.run(detect.launch_command(py, af), cwd=VENDOR, capture_output=True)
            self.assertEqual((b.returncode, b.stdout, b.stderr), (a.returncode, a.stdout, a.stderr), py)
            self.assertEqual(a.returncode, 2)

    def test_malformed_args_file_is_an_error(self):
        af = os.path.join(tmpdir(), "args.json")
        with open(af, "w", encoding="utf-8") as fh:
            json.dump({"check": 1}, fh)
        p = subprocess.run(detect.launch_command(action_python(), af), cwd=VENDOR, capture_output=True)
        self.assertEqual(p.returncode, 1)
        self.assertIn(b"not a list of strings", p.stderr)

    def test_undecodable_name_round_trips(self):
        """A POSIX file name that is not UTF-8 (a surrogate escape in Python) is written as an ASCII escape and comes
        back as the same string."""
        af = os.path.join(tmpdir(), "args.json")
        name = os.fsdecode(b"flags/caf\xe9.json")
        detect.write_args(af, ["check", name])
        with open(af, "rb") as fh:
            raw = fh.read()
        raw.decode("ascii")
        self.assertEqual(json.loads(raw.decode("utf-8")), ["check", name])


class TJ75ArgvLong(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not action_python():
            raise unittest.SkipTest("no Python 3.12 (FLAGPARITY_TEST_PYTHON)")
        root = tmpdir("fp-t7j-argv-")
        cls.ws = os.path.join(root, "ws")
        cls.desc = T.build("argv-long", cls.ws)
        cls.rep = T.timed_run(cls.ws, {"scan": "repo"})
        cls.sel = T.read_json(os.path.join(cls.rep["work_snapshot"], "selection.json"))

    def test_corpus_is_the_t6_one(self):
        self.assertTrue(self.desc["corpus_digest"].startswith("7c372e95ef0f"), self.desc["corpus_digest"])
        self.assertEqual(len(self.sel["files"]), 5000)

    def test_old_command_line_would_not_fit(self):
        old = detect.command(action_python(), self.sel["files"], self.ws, "/x/verdicts.json")
        self.assertGreater(T.argv_bytes(old, {})["total"], os.sysconf("SC_ARG_MAX"))
        new = detect.launch_command(action_python(), os.path.join(self.rep["work"], detect.ARGS_FILE))
        self.assertLess(T.argv_bytes(new, {})["total"], 4096)

    def test_detector_started_and_verdict_written(self):
        self.assertFalse([a for a in self.rep["annotations"] if "internal error" in a.get("message", "")],
                         self.rep["annotations"][:3])
        self.assertEqual(self.rep["exit_code"], 0)
        self.assertEqual(self.rep["outputs"]["gate"], "pass")
        self.assertEqual(self.rep["outputs"]["detected-count"], "0")
        v = T.read_json(self.rep["outputs"]["verdict-path"])
        self.assertEqual([f["path"] for f in v["files"]], self.sel["files"])
        self.assertTrue(os.path.isfile(self.rep["outputs"]["sarif-path"]))

    def test_args_file_gone_and_work_dir_cleaned(self):
        self.assertFalse(os.path.exists(os.path.join(self.rep["work_snapshot"], detect.ARGS_FILE)))
        self.assertFalse(os.path.exists(self.rep["work"]))

    def test_verdict_byte_identical_to_cli(self):
        ref, size = cli_reference_short(self.sel["files"], self.ws, os.path.join(tmpdir(), "ref.json"))
        self.assertLess(size, os.sysconf("SC_ARG_MAX"))
        self.assertEqual(T.read_bytes(self.rep["outputs"]["verdict-path"]), ref)

    def test_reference_method_equals_plain_cli(self):
        """The reference above (run from the common directory) gives the same bytes as the plain CLI with absolute
        paths, on the first 300 files (which fit on the plain command line)."""
        part = self.sel["files"][:300]
        a, _ = cli_reference_short(part, self.ws, os.path.join(tmpdir(), "a.json"))
        b, _ = T.cli_reference(part, self.ws, os.path.join(tmpdir(), "b.json"))
        self.assertEqual(a, b)


def _flag_file(ws):
    os.makedirs(os.path.join(ws, "flags"), exist_ok=True)
    with open(os.path.join(ws, "flags", "a.json"), "w", encoding="utf-8") as fh:
        json.dump({"flags": dict([T.flag_x("x-1")])}, fh)


class TJ76InputErrors(unittest.TestCase):
    N = 20000
    MISSING = "\n".join("%04x" % i for i in range(N))

    def _input_anns(self, rep):
        return [a for a in rep["annotations"] if a.get("title") == "FlagParity input"]

    def _check(self, rep, level, manifest):
        s = rep["summary"]
        self.assertLess(len(s.encode("utf-8")), render.SUMMARY_LIMIT_BYTES)
        self.assertEqual(s.count(" skipped: "), 20)
        self.assertIn("- input 0013 skipped: ", s)          # the 20th (0x13)
        self.assertNotIn("- input 0014 skipped: ", s)
        more = "- **%d more input error(s)** not listed here (first 20 shown)." % (self.N - 20)
        self.assertIn(more + (" All %d are in `scan-manifest.json` (`input_errors`)." % self.N if manifest else "\n"), s)
        anns = self._input_anns(rep)
        self.assertEqual(len(anns), 21)
        self.assertEqual({a["level"] for a in anns}, {level})
        self.assertEqual(anns[-1]["message"], "%d more input error(s) are not annotated (first 20 shown); see the job "
                         "summary%s" % (self.N - 20, " and scan-manifest.json" if manifest else ""))

    def test_paid_no_checkable_file(self):
        """§5.2 (c) exactly: paid, 20,000 missing paths and nothing else."""
        rep = T.timed_run(tmpdir(), {"files": self.MISSING})
        self.assertEqual(rep["exit_code"], 2)
        self._check(rep, "error", True)
        self.assertIn("**Input error**", rep["summary"])
        man = T.read_json(rep["outputs"]["scan-manifest-path"])
        self.assertEqual(len(man["input_errors"]), self.N)
        self.assertEqual(man["counts"]["input_errors"], self.N)
        self.assertEqual(man["input_errors"][-1]["entry"], "%04x" % (self.N - 1))
        self.assertFalse([a for a in rep["annotations"] if "internal error" in a.get("message", "")])

    def test_paid_with_one_checkable_file(self):
        """The same 20,000 plus one flag file: the verdict, the gate and the file section are there (nothing else
        had to be left out); exit 2."""
        ws = tmpdir()
        _flag_file(ws)
        rep = T.timed_run(ws, {"files": self.MISSING + "\nflags/a.json", "fail-on": "F1"})
        self.assertEqual(rep["exit_code"], 2)
        self._check(rep, "error", True)
        self.assertEqual(rep["outputs"]["gate"], "fail")
        self.assertEqual(rep["outputs"]["detected-count"], "2")
        v = T.read_json(rep["outputs"]["verdict-path"])
        self.assertEqual([f["path"] for f in v["files"]], ["flags/a.json"])
        self.assertIn("### flags/a.json", rep["summary"])
        self.assertIn("<summary>Evidence", rep["summary"])  # nothing else had to be left out
        self.assertEqual(len(T.read_json(rep["outputs"]["scan-manifest-path"])["input_errors"]), self.N)

    def test_free_tier(self):
        ws = tmpdir()
        _flag_file(ws)
        rep = T.timed_run(ws, {"files": self.MISSING + "\nflags/a.json"}, licence=None)
        self.assertEqual(rep["outputs"]["licence-state"], "FREE_NO_KEY")
        self.assertEqual(rep["exit_code"], 0)
        self._check(rep, "warning", False)

    def test_twenty_or_fewer_are_unchanged(self):
        sel = {"files": [], "warnings": [], "config_errors": [],
               "input_errors": [{"entry": "e%02d" % i, "reason": "not found"} for i in range(20)]}
        notes = render._notes(sel, "paid", {"scan-manifest-path": "/o/scan-manifest.json"})
        self.assertEqual(notes, "".join("- input e%02d skipped: not found\n" % i for i in range(20)) + "\n")
        buf = io.StringIO()
        old = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(tmpdir(), "s.md")
        try:
            with contextlib.redirect_stdout(buf):
                render.emit(None, sel, licence_state.free_no_key(), "free", [])
        finally:
            if old is None:
                del os.environ["GITHUB_STEP_SUMMARY"]
            else:
                os.environ["GITHUB_STEP_SUMMARY"] = old
        self.assertEqual(buf.getvalue().count("skipped: not found"), 20)
        self.assertNotIn("more input error", buf.getvalue())

    def test_twenty_one(self):
        sel = {"input_errors": [{"entry": "e%02d" % i, "reason": "not found"} for i in range(21)]}
        notes = render._notes(sel, "paid", {})
        self.assertEqual(notes.count("skipped: not found"), 20)
        self.assertIn("- **1 more input error(s)** not listed here (first 20 shown).\n", notes)


if __name__ == "__main__":
    unittest.main()
