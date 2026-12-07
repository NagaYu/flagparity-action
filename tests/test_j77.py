"""J-77 (business Phase 2, part 7 follow-up; DECISIONS.md BZ-10): the free tier's "glob ... is ignored in the free
tier" warnings are cut to the first 20 and a count, in the summary and as annotations (as J-76 does for input errors).

The 20,000-glob run is the BZ-9 measurement (`BUSINESS-PHASE2-7.md` §6): free, FREE_NO_KEY, `files` = `*0000` ..
`*4e1f` (119,999 bytes). Before J-77: summary 1,440,566 bytes, 20,000 input annotations, exit 0.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import licence_harness as H  # noqa: E402
import t6_scale as T  # noqa: E402
from test_action import WS  # noqa: E402
from wrapper import gh, licence_state, render, selection  # noqa: E402

_TMP = []


def tearDownModule():
    for d in _TMP:
        shutil.rmtree(d, ignore_errors=True)
    H.cleanup()


def tmpdir(prefix="fp-j77-"):
    d = tempfile.mkdtemp(prefix=prefix)
    _TMP.append(d)
    return d


def _flag_file(ws):
    os.makedirs(os.path.join(ws, "flags"), exist_ok=True)
    with open(os.path.join(ws, "flags", "a.json"), "w", encoding="utf-8") as fh:
        json.dump({"flags": dict([T.flag_x("x-1")])}, fh)


def _emit(sel, mode="free"):
    buf = io.StringIO()
    old = os.environ.get("GITHUB_STEP_SUMMARY")
    path = os.path.join(tmpdir(), "s.md")
    os.environ["GITHUB_STEP_SUMMARY"] = path
    try:
        with contextlib.redirect_stdout(buf):
            render.emit(None, sel, licence_state.free_no_key(), mode, [])
    finally:
        if old is None:
            del os.environ["GITHUB_STEP_SUMMARY"]
        else:
            os.environ["GITHUB_STEP_SUMMARY"] = old
    return buf.getvalue()


class TJ77GlobWarnings(unittest.TestCase):
    N = 20000
    GLOBS = "\n".join("*%04x" % i for i in range(N))
    MORE = "- **%d more glob(s)** in `files` are ignored in the free tier and not listed here (first 20 shown)."
    MORE_ANN = "%d more glob(s) in `files` are ignored in the free tier and not annotated (first 20 shown); see the job " \
               "summary"

    def _input_anns(self, rep):
        return [a for a in rep["annotations"] if a.get("title") == "FlagParity input"]

    def _check(self, rep):
        s = rep["summary"]
        self.assertEqual(rep["outputs"]["licence-state"], "FREE_NO_KEY")
        self.assertEqual(rep["exit_code"], 0)
        self.assertLess(len(s.encode("utf-8")), render.SUMMARY_LIMIT_BYTES)
        self.assertEqual(s.count(" is ignored in the free tier: list file paths explicitly"), 20)
        self.assertIn("- glob '\\*0013' is ignored", s)     # the 20th (0x13)
        self.assertNotIn("'\\*0014'", s)
        self.assertIn(self.MORE % (self.N - 20) + "\n", s)
        anns = self._input_anns(rep)
        self.assertEqual(len(anns), 21)
        self.assertEqual({a["level"] for a in anns}, {"warning"})
        self.assertEqual(anns[0]["message"], "glob '*0000' is ignored in the free tier: list file paths explicitly")
        self.assertEqual(anns[19]["message"], "glob '*0013' is ignored in the free tier: list file paths explicitly")
        self.assertEqual(anns[-1]["message"], self.MORE_ANN % (self.N - 20))
        self.assertFalse([a for a in rep["annotations"] if "internal error" in a.get("message", "")])
        return s

    def test_bz9_input(self):
        """BZ-9 exactly: free, 20,000 globs and nothing else."""
        self.assertEqual(len(self.GLOBS.encode("utf-8")), 119999)
        rep = T.timed_run(tmpdir(), {"files": self.GLOBS}, licence=None)
        self._check(rep)

    def test_with_one_flag_file(self):
        """The same 20,000 plus one flag file: the file is checked and its section is in the summary."""
        ws = tmpdir()
        _flag_file(ws)
        rep = T.timed_run(ws, {"files": self.GLOBS + "\nflags/a.json"}, licence=None)
        s = self._check(rep)
        self.assertIn("### flags/a.json", s)
        self.assertIn("<summary>Evidence", s)  # nothing else had to be left out

    def test_selection_keeps_every_glob(self):
        doc = selection.select("free", WS, {"files": "a/*.json\nflags/flagd-0003.json\nb/**\na/*.json"})
        self.assertEqual(doc["ignored_globs"], ["a/*.json", "b/**", "a/*.json"])  # one per entry, as before
        self.assertEqual(doc["files"], ["flags/flagd-0003.json"])
        self.assertFalse([w for w in doc["warnings"] if w.startswith("glob ")])
        self.assertNotIn("ignored_globs", selection.select("paid", WS, {"files": "flags/*.json"}))

    def test_twenty_or_fewer_are_unchanged(self):
        """Up to 20 the summary lines and annotations are the ones from before J-77, in the same order (after the
        other ignored-input warnings, before the input errors)."""
        sel = {"files": [], "config_errors": [], "input_errors": [{"entry": "m", "reason": "not found"}],
               "warnings": ["`scan` is ignored in the free tier (paid: repository scan, include/exclude globs)"],
               "ignored_globs": ["g%02d/*" % i for i in range(20)]}
        notes = render._notes(sel, "free")
        old_warnings = sel["warnings"] + ["glob %r is ignored in the free tier: list file paths explicitly" % g
                                          for g in sel["ignored_globs"]]  # what selection put in `warnings` before
        self.assertEqual(notes, "".join("- %s\n" % gh.md(w) for w in old_warnings) + "- input m skipped: not found\n\n")
        out = _emit(sel)
        self.assertEqual(out.count("is ignored in the free tier: list file paths explicitly"), 20)
        self.assertNotIn("more glob", out)
        self.assertLess(out.index("`scan` is ignored"), out.index("glob 'g00/*'"))
        self.assertLess(out.index("glob 'g19/*'"), out.index("input 'm' skipped"))

    def test_twenty_one(self):
        sel = {"ignored_globs": ["g%02d/*" % i for i in range(21)]}
        notes = render._notes(sel, "free")
        self.assertEqual(notes.count("list file paths explicitly"), 20)
        self.assertIn(self.MORE % 1 + "\n", notes)
        out = _emit(dict(sel, files=[], warnings=[], input_errors=[], config_errors=[]))
        self.assertEqual(out.count("list file paths explicitly"), 20)
        self.assertIn(self.MORE_ANN % 1, out)
        self.assertNotIn("g20/*", out)

    def test_old_selection_without_the_key(self):
        """A selection document without `ignored_globs` (the fallback in __main__.cmd_render) still renders."""
        self.assertEqual(render._notes({"warnings": ["w"]}, "free"), "- w\n\n")


if __name__ == "__main__":
    unittest.main()
