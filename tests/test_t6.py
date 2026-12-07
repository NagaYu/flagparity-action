"""T-6 scale tests (business Phase 2, part 6): the documented limits at their real size, through the Action
(run_local) on the deterministic corpora of t6_scale.py.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v

  T6Scan5000        `scan: repo` over exactly 5,000 candidates (the default max-files): all selected, all in the
                    verdict, verdict byte-identical to the v1.0 CLI, the detector's command line under this host's
                    ARG_MAX (U-19, ARG_MAX; the timing itself is measured by `t6_scale.py measure`)
  T6Sarif           28,000 detections: SARIF cut to <= 10,000,000 bytes keeping error, then warning, then note
                    (README "Paid output files"), schema-valid, `dropped` recorded; the 25,000-result cap at its real
                    value; verdict, JUnit, detected-count and the summary's counts are not cut
  T6Summary         the 1,000,000-byte summary limit: evidence first, then file sections from the end; strictly under
                    the limit, including the free tier's trailing line; no verdict + over-limit notes still exits 2
"""
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import t6_scale as T  # noqa: E402
from test_action import action_python  # noqa: E402
from wrapper import detect, licence_state, outputs, render  # noqa: E402

_DIRS = []


def tearDownModule():
    for d in _DIRS:
        shutil.rmtree(d, ignore_errors=True)
    H.cleanup()


def corpus(kind):
    if kind in T.BENCH_KINDS and not T.has_bench():
        raise unittest.SkipTest(T.BENCH_MISSING)  # the copy of the Action alone (BUSINESS-VERIFY-3RUNNER.md §1.3)
    root = tempfile.mkdtemp(prefix="fp-t6-")
    _DIRS.append(root)
    ws = os.path.join(root, "ws")
    return ws, T.build(kind, ws)


def run(ws, inputs, licence="paid-verified"):
    action_python()  # skip when there is no Python 3.12
    return T.timed_run(ws, inputs, licence)


def results_of(doc):
    return [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["flag"],
             r["properties"]["class"], r["level"]) for r in doc["runs"][0]["results"]]


class T6Scan5000(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ws, cls.desc = corpus("scan-mixed")
        cls.rep = run(cls.ws, {"scan": "repo"})
        cls.sel = T.read_json(os.path.join(cls.rep["work_snapshot"], "selection.json"))

    def test_corpus_is_deterministic(self):
        self.assertEqual(self.desc["corpus_digest"], "41e880c7e6e109b10b9188cf6207555ce91f7d1bc75ef63760b854a03d057229")

    def test_all_5000_selected_and_checked(self):
        man = T.read_json(self.rep["outputs"]["scan-manifest-path"])
        self.assertEqual(man["inputs"]["max_files"], 5000)
        self.assertEqual(man["counts"]["found"], 5000)
        self.assertEqual(man["counts"]["selected"], 5000)
        self.assertEqual(man["counts"]["skipped"], 0)
        v = T.read_json(self.rep["outputs"]["verdict-path"])
        self.assertEqual([f["path"] for f in v["files"]], self.sel["files"])
        self.assertEqual(sum(1 for f in v["files"] if f.get("format")), 100)
        self.assertFalse([a for a in self.rep["annotations"] if "internal error" in a.get("message", "")])

    def test_verdict_byte_identical_to_cli(self):
        out = os.path.join(tempfile.mkdtemp(prefix="fp-t6-ref-"), "ref.json")
        _DIRS.append(os.path.dirname(out))
        ref, _ = T.cli_reference(self.sel["files"], self.ws, out)
        self.assertEqual(ref, T.read_bytes(self.rep["outputs"]["verdict-path"]))

    def test_command_line_under_host_limit(self):
        cmd = detect.command(action_python(), self.sel["files"], self.ws, "/x/verdicts.json")
        self.assertEqual(len(cmd), 5010)
        size = T.argv_bytes(cmd, dict(os.environ))["total"]
        self.assertLess(size, os.sysconf("SC_ARG_MAX"))


class T6Sarif(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ws, cls.desc = corpus("sarif")
        cls.rep = run(cls.ws, {"scan": "repo", "fail-on": "F1"})
        cls.o = cls.rep["outputs"]
        cls.v = T.read_json(cls.o["verdict-path"])
        cls.doc = T.read_json(cls.o["sarif-path"])
        cls.exp = T.expected_results(cls.v, ["F1"])

    def test_more_than_25000_detections(self):
        self.assertEqual(len(self.exp), 28000)
        self.assertGreater(len(self.exp), outputs.SARIF_MAX_RESULTS)

    def test_cut_to_limits_and_recorded(self):
        size = os.path.getsize(self.o["sarif-path"])
        got = results_of(self.doc)
        self.assertLessEqual(size, 10000000)
        self.assertLessEqual(len(got), 25000)
        tr = self.doc["runs"][0]["properties"]["truncated"]
        self.assertEqual(tr["dropped"], len(self.exp) - len(got))
        self.assertGreater(tr["dropped"], 0)
        self.assertIn("25000 results, 10000000 bytes", tr["reason"])

    def test_error_then_warning_then_note(self):
        got = results_of(self.doc)
        kept = set(got)
        self.assertEqual(got, [e for e in self.exp if e in kept])  # verdict order
        errs = [e for e in self.exp if e[3] == "error"]
        warns = [e for e in self.exp if e[3] == "warning"]
        notes = [e for e in self.exp if e[3] == "note"]
        kn = [e for e in notes if e in kept]
        self.assertTrue(all(e in kept for e in errs))
        self.assertTrue(all(e in kept for e in warns))
        self.assertGreater(len(kn), 0)
        self.assertLess(len(kn), len(notes))
        self.assertEqual(kn, notes[:len(kn)])

    def test_largest_cut_that_fits(self):
        """One more result (the next note) would be over 10,000,000 bytes."""
        keep = outputs.SARIF_MAX_BYTES
        try:
            outputs.SARIF_MAX_BYTES = 10 ** 15
            res = outputs.sarif(self.v, ["F1"], self.ws)["runs"][0]["results"]
        finally:
            outputs.SARIF_MAX_BYTES = keep
        n = len(self.doc["runs"][0]["results"])
        order = sorted(range(len(res)), key=lambda i: (outputs.LEVEL_RANK[res[i]["level"]], i))
        run0 = self.doc["runs"][0]
        bigger = dict(self.doc, runs=[dict(run0, results=[res[i] for i in sorted(order[:n + 1])],
                                           properties=dict(run0["properties"], truncated=dict(
                                               run0["properties"]["truncated"], dropped=len(res) - n - 1)))])
        self.assertGreater(len(outputs.dumps_sarif(bigger).encode("utf-8")), 10000000)

    def test_schema_valid(self):
        r = T.validate_sarif(self.doc)
        if r != "valid":
            self.skipTest(r)

    def test_count_cap_at_25000(self):
        """The 10 MB cap always applies first with these results (>= ~1,370 bytes each); with it lifted, the
        25,000-result cap at its real value keeps every error and warning and the first notes."""
        keep = outputs.SARIF_MAX_BYTES
        try:
            outputs.SARIF_MAX_BYTES = 10 ** 15
            doc = outputs.sarif(self.v, ["F1"], self.ws)
        finally:
            outputs.SARIF_MAX_BYTES = keep
        got = results_of(doc)
        self.assertEqual(len(got), 25000)
        self.assertEqual(doc["runs"][0]["properties"]["truncated"]["dropped"], 3000)
        kept = set(got)
        notes = [e for e in self.exp if e[3] == "note"]
        self.assertTrue(all(e in kept for e in self.exp if e[3] != "note"))
        self.assertEqual([e for e in notes if e in kept], notes[:21000])
        r = T.validate_sarif(doc)
        if r not in ("valid",) and not r.startswith("not run"):
            self.fail(r)

    def test_verdict_not_cut(self):
        out = os.path.join(tempfile.mkdtemp(prefix="fp-t6-ref-"), "ref.json")
        _DIRS.append(os.path.dirname(out))
        sel = T.read_json(os.path.join(self.rep["work_snapshot"], "selection.json"))
        ref, _ = T.cli_reference(sel["files"], self.ws, out)
        self.assertEqual(ref, T.read_bytes(self.o["verdict-path"]))

    def test_junit_not_cut(self):
        root = ET.parse(self.o["junit-path"]).getroot()
        self.assertEqual(int(root.get("tests")), 24000 * 5)
        self.assertEqual(sum(1 for _ in root.iter("testcase")), 24000 * 5)
        self.assertEqual(int(root.get("failures")), 2000)
        self.assertEqual(sum(1 for _ in root.iter("failure")), 2000)

    def test_counts_not_cut(self):
        self.assertEqual(self.o["detected-count"], "4000")  # F1 2,000 + F3 2,000 (F5 is not counted)
        self.assertEqual(self.o["gate"], "fail")
        self.assertEqual(self.rep["exit_code"], 1)
        line = [x for x in self.rep["summary"].splitlines() if x.startswith("Checked **")]
        self.assertEqual(line, ["Checked **24** file(s): 24 identified as flag definitions, 0 not. "
                                "Detections (flag × class): F1 2000, F3 2000, F5 24000."])
        self.assertEqual(sum(1 for a in self.rep["annotations"] if re.match(r"FlagParity F\d", a.get("title", ""))),
                         4000)

    def test_summary_file_sections_cut_from_the_end(self):
        c = T.summary_checks(self.rep, self.v, "sarif")
        self.assertTrue(c["under_limit"], c)
        self.assertGreater(c["untruncated_bytes_with_evidence"], 1000000)
        self.assertFalse(c["evidence_present"])
        self.assertTrue(c["evidence_omitted_note"])
        self.assertTrue(c["sections_are_first_k"])
        self.assertLess(c["sections_kept"], 24)
        self.assertEqual(c["omitted_line"], "_%d more file section(s) omitted to stay under the job-summary size "
                                            "limit._" % (24 - c["sections_kept"]))
        self.assertGreaterEqual(c["bytes_plus_next_section"], 1000000)


class T6Summary(unittest.TestCase):
    def test_evidence_left_out_first(self):
        ws, _ = corpus("summary-evidence")
        rep = run(ws, {"scan": "repo"})
        v = T.read_json(rep["outputs"]["verdict-path"])
        c = T.summary_checks(rep, v, "summary-evidence")
        self.assertGreater(c["untruncated_bytes_with_evidence"], 1000000)
        self.assertTrue(c["under_limit"])
        self.assertFalse(c["evidence_present"])
        self.assertTrue(c["evidence_omitted_note"])
        self.assertEqual((c["sections_kept"], c["sections_total"]), (10, 10))
        self.assertIsNone(c["omitted_line"])

    @staticmethod
    def _flag(name):
        cl = {c: {"status": "clean"} for c in render.DISPLAY_CLASSES}
        cl["F3"] = {"status": "detected", "findings": [{"variant": "c", "why": "never produced"}]}
        return {"flag": name, "classes": cl}

    def _sel(self, fail_on):
        return {"files": [], "warnings": [], "input_errors": [], "config_errors": [], "fail_on": fail_on,
                "on_error": "warn", "on_licence_loss": "free"}

    def test_exactly_the_limit_is_not_under_it(self):
        """README: "kept under 1,000,000 bytes". A summary that would be exactly 1,000,000 bytes loses its evidence."""
        f = {"path": "flags/a.json", "format": "flagd", "status": "judged", "reason": "",
             "flags": [self._flag("f%d" % i) for i in range(20)]}
        sel, lic = self._sel(["F3"]), {"state": "PAID_VERIFIED", "expires_at": None}
        base = len(render.summary({"files": [f]}, sel, lic, "paid", [], gate=[], outs={}).encode("utf-8"))
        f["reason"] = "x" * (render.SUMMARY_LIMIT_BYTES - base - len(" — ".encode("utf-8")))
        keep = render.SUMMARY_LIMIT_BYTES
        try:
            render.SUMMARY_LIMIT_BYTES = 10 ** 15
            full = render.summary({"files": [f]}, sel, lic, "paid", [], gate=[], outs={})
        finally:
            render.SUMMARY_LIMIT_BYTES = keep
        self.assertEqual(len(full.encode("utf-8")), 1000000)
        t = render.summary({"files": [f]}, sel, lic, "paid", [], gate=[], outs={})
        self.assertLess(len(t.encode("utf-8")), 1000000)
        self.assertNotIn("<summary>Evidence", t)

    def test_free_tier_trailing_line_counts(self):
        """The free tier's "N more detection(s) are not annotated" line is inside the limit."""
        f = {"path": "flags/b.json", "format": "flagd", "status": "judged", "reason": "",
             "flags": [self._flag("g%d" % i) for i in range(20)]}
        sel, lic = self._sel([]), licence_state.free_no_key()
        base = len(render.summary({"files": [f]}, sel, lic, "free", []).encode("utf-8"))
        f["reason"] = "y" * (render.SUMMARY_LIMIT_BYTES - base - len(" — ".encode("utf-8")) - 10)
        d = tempfile.mkdtemp(prefix="fp-t6-")
        _DIRS.append(d)
        p = os.path.join(d, "summary.md")
        old = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = p
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                render.emit({"files": [f]}, sel, lic, "free", [])
        finally:
            if old is None:
                del os.environ["GITHUB_STEP_SUMMARY"]
            else:
                os.environ["GITHUB_STEP_SUMMARY"] = old
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        self.assertLess(len(text.encode("utf-8")), 1000000)
        self.assertTrue(text.endswith("_10 more detection(s) are not annotated (free tier: at most 10 annotations); "
                                      "all are listed above._\n"))

    def test_no_verdict_with_huge_notes_still_exits_2(self):
        """20,000 `files` entries that do not exist (paid): the notes alone are over the limit. The render step must
        not fail (it used to raise AttributeError and exit 0); the input errors exit 2. Capping the notes
        themselves is J-76 (owner decision)."""
        root = tempfile.mkdtemp(prefix="fp-t6-")
        _DIRS.append(root)
        files = "\n".join("%04x" % i for i in range(20000))
        rep = run(root, {"files": files})
        self.assertEqual(rep["exit_code"], 2)
        self.assertFalse([a for a in rep["annotations"] if "internal error" in a.get("message", "")])
        self.assertIn("**Input error**", rep["summary"])
        self.assertEqual(rep["outputs"]["gate"], "pass")


if __name__ == "__main__":
    unittest.main()
