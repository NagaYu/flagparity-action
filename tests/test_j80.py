"""J-80 (DECISIONS.md BZ-19; BUSINESS-VERIFY-3RUNNER.md §4.1-§4.2, BUSINESS-VERIFY-3RUNNER-FIX.md): on GitHub's
Windows runner the step's stdout is a cp1252 pipe, and action.yml started the wrapper with `-E -s` only (-E ignores
PYTHONUTF8 / PYTHONIOENCODING). An annotation with a character outside cp1252 (a flag key with U+2192 or Japanese)
raised UnicodeEncodeError in render, which became an internal error: with the default `on-error: warn` a failed paid
gate (1) or an input error (2) exited 0 and no step output was set. U+2014 came out as byte 0x97. Text mode also
wrote CRLF.

The fix is in the wrapper only: every `"$FP_PY"` line of action.yml runs `-E -s -X utf8 -m wrapper`, and
`python -m wrapper` sets stdout's newline to LF. The detector and its launch (wrapper/detect.py) are unchanged.

Windows' stdio is reproduced here as in GrantLock's and IsoCheck's TestWindowsStdio: a non-UTF-8 locale
(en_US.ISO8859-1: U+2192, Japanese and U+2014 are all outside it, as U+2192 and Japanese are outside cp1252) for the
code page, and stdout set to CRLF before the wrapper for text mode. Each test first shows that the reproduction
fails without the fix (a control), then that the fix gives the result of a normal run. Since BZ-25 (2026-12-20,
owner decision) a failure in render no longer makes the exit code 0: the control's exit code is decided by the gate,
and what still shows the failure is the internal error and the missing step outputs. The trees are written here
(no bench/, so the tests also run in the copy of the Action alone).

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import run_local  # noqa: E402
import test_action as TA  # noqa: E402
from test_action import ACTION, action_python  # noqa: E402

LOCALE = "en_US.ISO8859-1"
_DIRS = []

# BUSINESS-VERIFY-3RUNNER.md §2.1 s-f3-ja-arrow: F3 (unused variant), the key has U+2192 and Japanese, the unused
# variant U+2014 and Japanese; the annotation text carries both.
ARROW = {"flags": {"新機能→β": {"state": "ENABLED", "variants": {"オン": True, "オフ": False, "未使用—v2": True},
                                "defaultVariant": "オフ",
                                "targeting": {"if": [{"==": [{"var": "region"}, "jp"]}, "オン", "オフ"]}}}}
# its ASCII control (s-f3-ascii)
ASCII = {"flags": {"new-feature": {"state": "ENABLED", "variants": {"on": True, "off": False, "unused-v2": True},
                                   "defaultVariant": "off",
                                   "targeting": {"if": [{"==": [{"var": "region"}, "jp"]}, "on", "off"]}}}}
CLEAN = {"flags": {"plain": {"state": "ENABLED", "variants": {"on": True}, "defaultVariant": "on"}}}
MISSING = "flags/存在しない.json"  # s-input-missing-ja: an input error whose warning carries the file name


def tearDownModule():
    for d in _DIRS:
        shutil.rmtree(d, ignore_errors=True)
    TA.tearDownModule()


def tmpdir(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _DIRS.append(d)
    return d


def workspace():
    ws = os.path.join(tmpdir("fp-j80-ws-"), "ws")
    for rel, doc in (("flags/arrow.json", ARROW), ("flags/ascii.json", ASCII), ("flags/clean.json", CLEAN)):
        p = os.path.join(ws, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return ws


def locale_env(test):
    env = {"LC_ALL": LOCALE, "LANG": LOCALE}
    probe = subprocess.run([action_python(), "-E", "-s", "-c", "import sys; print(sys.stdout.encoding)"],
                           capture_output=True, text=True, env=dict(os.environ, **env))
    if probe.stdout.strip().lower().replace("-", "").replace("_", "") not in ("iso88591", "latin1"):
        test.skipTest("locale %s is not available here (stdout encoding %r)" % (LOCALE, probe.stdout.strip()))
    return env


def without_utf8_mode():
    """A copy of the Action (licence_config at the fake server) whose action.yml is as before J-80."""
    d = H.make_copy(tmpdir("fp-j80-copy-"))
    p = os.path.join(d, "action.yml")
    with open(p, encoding="utf-8") as fh:
        src = fh.read()
    old = src
    src = src.replace('"$FP_PY" -E -s -X utf8 -m wrapper', '"$FP_PY" -E -s -m wrapper')
    if src == old:
        raise AssertionError("control: action.yml has no -X utf8 to remove")
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)
    return d


def internal_errors(rep):
    return [a["message"] for a in rep["annotations"] if "internal error" in a.get("message", "")]


def read_bytes(p):
    with open(p, "rb") as fh:
        return fh.read()


class J80ActionYml(unittest.TestCase):
    def test_every_wrapper_step_runs_in_utf8_mode(self):
        sys.path.insert(0, TA.VENDOR)
        import yaml
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            meta = yaml.safe_load(fh)
        launched = []
        for s in meta["runs"]["steps"]:
            calls = re.findall(r'"\$FP_PY"[^;&|\n]*', s.get("run", ""))
            for c in calls:
                self.assertTrue(c.startswith('"$FP_PY" -E -s -X utf8 -m wrapper ' + s["id"] + " --work "), c)
            if calls:
                launched.append(s["id"])
        self.assertEqual(launched, ["init", "licence-prep", "licence", "select", "detect", "render", "cleanup"])

    def test_detector_launch_is_unchanged(self):
        """The detector's process is not changed by J-80 (it writes only to its --out file, UTF-8)."""
        from wrapper import detect
        self.assertEqual(detect.launch_command("py", "a.json"), ["py", "-E", "-s", "-c", detect.LAUNCHER, "a.json"])


class J80NonUtf8Stdout(unittest.TestCase):
    """The whole Action (run_local) with the step's stdout in a code page that lacks the annotation's characters."""

    @classmethod
    def setUpClass(cls):
        cls.ws = workspace()

    def act(self, files, licence="paid-verified", env=None, action_dir=None):
        args = H.scenario(licence) if licence else {}
        if action_dir:
            args["action_dir"] = action_dir
        return run_local.run(self.ws, action_python(), {"files": "\n".join(files)}, extra_env=env, **args)

    def check(self, files, licence, code):
        env = locale_env(self)
        normal = self.act(files, licence)
        self.assertEqual(normal["exit_code"], code, normal["annotations"])
        self.assertEqual(internal_errors(normal), [])
        control = self.act(files, licence, env, without_utf8_mode())
        errs = internal_errors(control)
        self.assertTrue(errs and "UnicodeEncodeError" in errs[0], "control: the locale did not reproduce J-80")
        # BZ-25: the exit code is decided by the gate even when render fails (before BZ-25 the control exited 0);
        # the step outputs are still not set, as the failure is in writing the messages
        self.assertEqual((control["exit_code"], control["outputs"]["licence-state"]), (code, ""))
        fixed = self.act(files, licence, env)
        self.assertEqual(fixed["exit_code"], code, fixed["annotations"])
        self.assertEqual(internal_errors(fixed), [])
        self.assertEqual(fixed["annotations"], normal["annotations"])
        for k in ("licence-state", "gate", "detected-count"):
            self.assertEqual(fixed["outputs"][k], normal["outputs"][k], k)
        for k in ("verdict-path", "sarif-path", "junit-path", "scan-manifest-path"):
            self.assertEqual(bool(fixed["outputs"][k]), bool(normal["outputs"][k]), k)
            if normal["outputs"][k]:
                self.assertEqual(read_bytes(fixed["outputs"][k]), read_bytes(normal["outputs"][k]), k)
        return normal, control, fixed

    def test_paid_gate_failure(self):
        """BUSINESS-VERIFY-3RUNNER.md §3.2 s-f3-ja-arrow: paid 0 (expected 1) before the fix; the control exits 1
        since BZ-25 (the render safeguard), without the step outputs."""
        normal, control, fixed = self.check(["flags/arrow.json"], "paid-verified", 1)
        self.assertEqual((fixed["outputs"]["gate"], fixed["outputs"]["licence-state"]), ("fail", "PAID_VERIFIED"))
        self.assertTrue(any("新機能→β" in a["message"] for a in fixed["annotations"]))
        self.assertEqual(control["outputs"]["gate"], "")

    def test_paid_input_error(self):
        """s-input-missing-ja: paid 0 (expected 2) before the fix; the control exits 2 since BZ-25."""
        normal, control, fixed = self.check(["flags/clean.json", MISSING], "paid-verified", 2)
        self.assertTrue(any(MISSING in a["message"] for a in fixed["annotations"]))

    def test_free_licence_state(self):
        """Free tier: exit 0 either way, but before the fix licence-state was not set and later annotations were lost."""
        normal, control, fixed = self.check(["flags/arrow.json", "flags/ascii.json"], None, 0)
        self.assertEqual(fixed["outputs"]["licence-state"], "FREE_NO_KEY")
        self.assertLess(len(control["annotations"]), len(normal["annotations"]))

    def test_ascii_is_not_affected(self):
        """The ASCII control passes without the fix too (the defect is in the characters, not in the locale)."""
        env = locale_env(self)
        control = self.act(["flags/ascii.json"], "paid-verified", env, without_utf8_mode())
        self.assertEqual((control["exit_code"], control["outputs"]["gate"]), (1, "fail"))
        self.assertEqual(internal_errors(control), [])


class J80WrapperStdoutLF(unittest.TestCase):
    """Text mode on Windows writes CRLF; `python -m wrapper` writes LF whatever stdout's newline was."""
    CRLF = "import sys; sys.stdout.reconfigure(newline=chr(13) + chr(10)); "

    @classmethod
    def setUpClass(cls):
        ws = workspace()
        cls.ws = ws
        # paid, stopped before render: the work directory with licence, selection and verdicts
        cls.rep = run_local.run(ws, action_python(), {"files": "flags/arrow.json\nflags/ascii.json"},
                                stop_after="detect", **H.scenario("paid-verified"))

    def render(self, code=None):
        work = os.path.join(tmpdir("fp-j80-work-"), "work")
        shutil.copytree(self.rep["work"], work)
        rt = tmpdir("fp-j80-rt-")
        env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
        env.update(GITHUB_WORKSPACE=self.ws, RUNNER_TEMP=rt, GITHUB_OUTPUT=os.path.join(rt, "out"),
                   GITHUB_STEP_SUMMARY=os.path.join(rt, "summary"), FP_ON_ERROR="warn", FP_WORK=work)
        head = [action_python(), "-E", "-s", "-X", "utf8"]
        cmd = head + (["-m", "wrapper"] if code is None else ["-c", code]) + ["render", "--work", work]
        p = subprocess.run(cmd, cwd=ACTION, env=env, capture_output=True, stdin=subprocess.DEVNULL)
        out = p.stdout.replace(rt.encode(), b"<RT>").replace(os.path.realpath(rt).encode(), b"<RT>")
        # the summary's Outputs line has the out-dir path Markdown-escaped: keep only the file names
        summary = re.sub(rb"\S*flagparity-out/", b"<OUT>/", read_bytes(env["GITHUB_STEP_SUMMARY"]))
        return p.returncode, out, read_bytes(env["GITHUB_OUTPUT"]).replace(rt.encode(), b"<RT>"), summary

    def test_stdout_is_lf(self):
        code, normal, outs, summary = self.render()
        self.assertEqual(code, 1)
        self.assertIn(b"::error file=flags/arrow.json", normal)
        self.assertNotIn(b"\r", normal)
        control = self.render(self.CRLF + "sys.argv[0] = 'wrapper'; from wrapper.__main__ import main; "
                                          "sys.exit(main(sys.argv[1:]))")
        self.assertIn(b"\r\n", control[1], "control: CRLF was not reproduced")
        fixed = self.render(self.CRLF + "import runpy; runpy.run_module('wrapper', run_name='__main__', "
                                        "alter_sys=True)")
        self.assertEqual(fixed, (code, normal, outs, summary))

    # Windows' text mode: a file opened without `newline` writes CRLF. Reproduced by giving every text-mode write
    # without `newline` the newline "\r\n" (the wrapper's own files: GITHUB_OUTPUT, the summary, the work directory).
    CRLF_FILES = ("import builtins; _o = builtins.open\n"
                  "def _crlf(f, mode='r', buffering=-1, encoding=None, errors=None, newline=None, *a, **k):\n"
                  "    if 'b' not in mode and newline is None and ('w' in mode or 'a' in mode):\n"
                  "        newline = chr(13) + chr(10)\n"
                  "    return _o(f, mode, buffering, encoding, errors, newline, *a, **k)\n"
                  "builtins.open = _crlf\n")

    def test_outputs_and_summary_are_lf(self):
        """BZ-19 follow-up: GITHUB_OUTPUT and the summary are LF on every runner (run 2's Windows wrote CRLF)."""
        code, normal, outs, summary = self.render()
        self.assertTrue(outs and summary)
        self.assertNotIn(b"\r", outs + summary)
        probe = os.path.join(tmpdir("fp-j80-probe-"), "p.txt")
        write = "fh = open(%r, 'a', encoding='utf-8'); fh.write('a=b' + chr(10)); fh.close()" % probe
        control = subprocess.run([action_python(), "-E", "-s", "-X", "utf8", "-c", self.CRLF_FILES + write],
                                 capture_output=True)
        self.assertEqual(control.returncode, 0, control.stderr)
        self.assertEqual(read_bytes(probe), b"a=b\r\n", "control: CRLF text mode was not reproduced")
        fixed = self.render(self.CRLF_FILES + "import runpy; runpy.run_module('wrapper', run_name='__main__', "
                                              "alter_sys=True)")
        self.assertEqual(fixed, (code, normal, outs, summary))


if __name__ == "__main__":
    unittest.main()
