"""T-3 tests (business Phase 2, part 2): paid outputs in out-dir (verdict JSON, flagparity.scan-manifest/v1,
SARIF 2.1.0, JUnit XML), the paid step outputs, the gate exit codes (§4.4, R-5, R-7), and I-3.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v

Optional:
  FLAGPARITY_TEST_SARIF_SCHEMA  path to the OASIS SARIF 2.1.0 JSON schema (sarif-schema-2.1.0.json); with the
                                `jsonschema` package available, every SARIF file written is validated against it.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import test_action as TA  # noqa: E402  (helpers: act, lic, cli_reference, WS)
from test_action import WS, act, cli_reference  # noqa: E402
from wrapper import outputs  # noqa: E402

ALL6 = ("F1", "F2", "F3", "F4", "F7", "F5")
GATE = ("F1", "F2", "F3", "F4", "F7")
PAID_STATES = ("paid-verified", "paid-cached", "paid-expiry-grace", "paid-unverified")
FREE_STATES = (None, "free-invalid", "free-expired")
NJ_FLAGD = ('{"flags": {"nj-flag": {"state": "ENABLED", "variants": {"a": true, "b": false}, "defaultVariant": "a",\n'
            '  "targeting": {"if": [{"==": [{"fractional": [["a", 50], ["b", 50]]}, "a"]}, "a", "b"]}}}}\n')


def tearDownModule():
    TA.tearDownModule()


def read(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def out_paths(rep):
    return {k: rep["outputs"][k] for k in ("verdict-path", "sarif-path", "junit-path", "scan-manifest-path")}


def validate_sarif(test, doc):
    sp = os.environ.get("FLAGPARITY_TEST_SARIF_SCHEMA")
    if not sp:
        return False
    try:
        import jsonschema
    except ImportError:
        return False
    jsonschema.Draft4Validator(json.loads(read(sp))).validate(doc)
    return True


def token_line(text, key):
    """Independent re-implementation of §4.3's key text search for checking."""
    pat = re.compile(r"(?<![A-Za-z0-9_.\-])" + re.escape(key) + r"(?![A-Za-z0-9_.\-])")
    for n, line in enumerate(text.split("\n"), 1):
        if pat.search(line):
            return n
    return None


def expected_junit_counts(v, fail_on, nj):
    tests = failures = skipped = 0
    for f in v["files"]:
        if f.get("format") is None:
            continue
        if not f["flags"] and f["status"] == "not-judgeable":
            tests += 1
            if nj and fail_on:
                failures += 1
            else:
                skipped += 1
        for fl in f["flags"]:
            for c in GATE:
                st = fl["classes"][c]["status"]
                tests += 1
                if c in fail_on and (st == "detected" or (nj and st == "not-judgeable")):
                    failures += 1
                elif st in ("not-applicable", "not-judgeable"):
                    skipped += 1
    return tests, failures, skipped


class T3PaidScan(unittest.TestCase):
    """paid, `scan: repo`, default fail-on (F1,F2,F3,F4,F7), default out-dir."""

    @classmethod
    def setUpClass(cls):
        cls.rep = act({"scan": "repo"}, "paid-verified")
        cls.p = out_paths(cls.rep)
        cls.sel = json.loads(read(os.path.join(cls.rep["work_snapshot"], "selection.json")))
        cls.v = json.loads(read(cls.p["verdict-path"]))

    # ---- exit condition 1: verdict JSON in out-dir == published v1.0 CLI output
    def test_verdict_in_out_dir_byte_identical_to_cli(self):
        self.assertEqual(os.path.dirname(self.p["verdict-path"]), os.path.join(self.rep["runner_temp"], "flagparity-out"))
        with tempfile.TemporaryDirectory() as tmp:
            ref = cli_reference(self.sel["files"], os.path.join(tmp, "ref.json"))
        self.assertEqual(read(self.p["verdict-path"], "rb"), ref)

    # ---- step outputs
    def test_step_outputs(self):
        o = self.rep["outputs"]
        self.assertEqual(o["licence-state"], "PAID_VERIFIED")
        for k, path in self.p.items():
            self.assertTrue(os.path.isfile(path), k)
        n = sum(1 for f in self.v["files"] if f["format"] for fl in f["flags"] for c in GATE
                if fl["classes"][c]["status"] == "detected")
        self.assertEqual(o["detected-count"], str(n))
        self.assertEqual(o["detected-count"], str(len(TA.detection_annotations(self.rep))))
        self.assertEqual(o["gate"], "fail")
        self.assertEqual(self.rep["exit_code"], 1)
        self.assertIn("**Gate: fail**", self.rep["summary"])

    # ---- exit condition 3: SARIF
    def test_sarif_structure_counts_and_locations(self):
        doc = json.loads(read(self.p["sarif-path"]))
        validated = validate_sarif(self, doc)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(len(doc["runs"]), 1)
        run = doc["runs"][0]
        drv = run["tool"]["driver"]
        self.assertEqual(drv["name"], "FlagParity")
        self.assertEqual(drv["version"], self.v["tool"]["version"])
        self.assertEqual([r["id"] for r in drv["rules"]], ["FP-" + c for c in ALL6])
        want = [(f["path"], fl["flag"], c) for f in self.v["files"] if f["format"] for fl in f["flags"] for c in ALL6
                if fl["classes"][c]["status"] == "detected"]
        res = run["results"]
        self.assertEqual(len(res), len(want))
        self.assertEqual([(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["flag"],
                           r["properties"]["class"]) for r in res], want)
        texts = {}
        for r in res:
            c = r["properties"]["class"]
            self.assertEqual(r["ruleId"], "FP-" + c)
            self.assertEqual(drv["rules"][r["ruleIndex"]]["id"], r["ruleId"])
            self.assertEqual(r["level"], "note" if c == "F5" else "error")  # default fail-on = all gate classes
            uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            text = texts.setdefault(uri, read(os.path.join(WS, uri)))
            line = r["locations"][0]["physicalLocation"]["region"]["startLine"]
            self.assertEqual(r["properties"]["location_method"], "key-text-search")
            self.assertTrue(r["properties"]["location_found"])
            self.assertEqual(line, token_line(text, r["properties"]["flag"]))
            self.assertIn(r["properties"]["flag"], text.split("\n")[line - 1])
            self.assertTrue(r["message"]["text"].startswith("flag %r: " % r["properties"]["flag"]))
        fps = [r["partialFingerprints"][outputs.FINGERPRINT_KEY] for r in res]
        self.assertEqual(len(set(fps)), len(fps))
        self.assertEqual(run["properties"]["truncated"], {"dropped": 0})
        self.__class__.sarif_validated = validated

    def test_sarif_levels_follow_fail_on(self):
        rep = act({"scan": "repo", "fail-on": "F1,F4"}, "paid-verified")
        res = json.loads(read(rep["outputs"]["sarif-path"]))["runs"][0]["results"]
        levels = {(r["properties"]["class"], r["level"]) for r in res}
        self.assertEqual(levels, {("F1", "error"), ("F4", "error"), ("F2", "warning"), ("F3", "warning"),
                                  ("F7", "warning"), ("F5", "note")})

    # ---- exit condition 3: JUnit
    def test_junit_counts(self):
        root = ET.fromstring(read(self.p["junit-path"], "rb"))
        self.assertEqual(root.tag, "testsuites")
        t, f, s = expected_junit_counts(self.v, GATE, False)
        self.assertEqual((int(root.get("tests")), int(root.get("failures")), int(root.get("skipped")),
                          int(root.get("errors"))), (t, f, s, 0))
        cases = root.findall("./testsuite/testcase")
        self.assertEqual(len(cases), t)
        self.assertEqual(sum(1 for c in cases if c.find("failure") is not None), f)
        self.assertEqual(sum(1 for c in cases if c.find("skipped") is not None), s)
        self.assertEqual([x.get("name") for x in root.findall("testsuite")],
                         [x["path"] for x in self.v["files"] if x["format"]])
        for suite in root.findall("testsuite"):
            sc = suite.findall("testcase")
            self.assertEqual(int(suite.get("tests")), len(sc))
            self.assertEqual(int(suite.get("failures")), sum(1 for c in sc if c.find("failure") is not None))
        self.assertEqual(f, int(self.rep["outputs"]["detected-count"]))  # every gate class is in fail-on here
        self.assertEqual(outputs.junit_counts(self.v, list(GATE), False), (t, f, s))

    def test_junit_detected_outside_fail_on_passes_with_system_out(self):
        rep = act({"scan": "repo", "fail-on": "F4"}, "paid-verified")
        v = json.loads(read(rep["outputs"]["verdict-path"]))
        root = ET.fromstring(read(rep["outputs"]["junit-path"], "rb"))
        t, f, s = expected_junit_counts(v, ("F4",), False)
        self.assertEqual((int(root.get("tests")), int(root.get("failures")), int(root.get("skipped"))), (t, f, s))
        outs = [c for c in root.iter("testcase") if c.find("system-out") is not None]
        n_other = sum(1 for x in v["files"] if x["format"] for fl in x["flags"] for c in GATE
                      if c != "F4" and fl["classes"][c]["status"] == "detected")
        self.assertEqual(len(outs), n_other)
        self.assertTrue(all(c.find("failure") is None for c in outs))

    # ---- exit condition 3: scan manifest
    def test_scan_manifest_matches_selection(self):
        m = json.loads(read(self.p["scan-manifest-path"]))
        self.assertEqual(m["schema"], "flagparity.scan-manifest/v1")
        self.assertEqual(m["scan"], "repo")
        self.assertEqual(m["selected"], self.sel["files"])
        self.assertEqual(m["skipped"], self.sel["skipped"])
        self.assertEqual(m["input_errors"], self.sel["input_errors"])
        self.assertEqual(m["counts"]["selected"], len(self.sel["files"]))
        self.assertEqual(m["counts"]["found"], m["counts"]["selected"] + m["counts"]["skipped"])
        self.assertEqual(m["default_excluded_dirs"], [".git", "node_modules", "vendor", "dist"])
        self.assertEqual([f["path"] for f in self.v["files"]], m["selected"])  # what the detector got

    def test_scan_manifest_skips_with_reasons(self):
        rep = act({"files": "flags/*.yaml\nflags/flagd-0003.json\nmissing.json", "exclude": "flags/goff-*",
                   "max-files": "2"}, "paid-cached")
        sel = json.loads(read(os.path.join(rep["work_snapshot"], "selection.json")))
        m = json.loads(read(rep["outputs"]["scan-manifest-path"]))
        self.assertEqual(m["selected"], sel["files"])
        self.assertEqual(m["skipped"], sel["skipped"])
        self.assertEqual(m["counts"]["skipped_by_reason"], {"exclude": 2, "limit": 1})
        self.assertEqual(m["input_errors"], [{"entry": "missing.json", "reason": "not found (or not a regular file)"}])
        self.assertEqual(m["default_excluded_dirs"], [])
        self.assertEqual(rep["exit_code"], 2)  # the missing path is an input error


class T3Gate(unittest.TestCase):
    """exit condition 2: fail-on hit -> 1, no hit -> 0, input error -> 2, free -> always 0."""

    def test_fail_on_hit_is_1(self):
        for lic in PAID_STATES:
            rep = act({"files": "flags/flipt-0077.yaml", "fail-on": "F1"}, lic)
            self.assertEqual(rep["exit_code"], 1, lic)
            self.assertEqual(rep["outputs"]["gate"], "fail", lic)

    def test_no_hit_is_0(self):
        cases = [({"scan": "repo", "fail-on": "none"}, "fail-on none"),
                 ({"files": "flags/flagd-0003.json"}, "only F5 (informational) is detected"),
                 ({"files": "flags/flagd-0372.json\nflags/flagd-0003.json", "fail-on": "F7"}, "F7 not applicable to flagd")]
        for inputs, why in cases:
            rep = act(inputs, "paid-verified")
            self.assertEqual(rep["exit_code"], 0, why)
            self.assertEqual(rep["outputs"]["gate"], "pass", why)
            self.assertIn("**Gate: pass**", rep["summary"])

    def test_input_errors_are_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            a_file = os.path.join(tmp, "not-a-dir")
            open(a_file, "w").close()
            cases = [({"files": "flags/flagd-0003.json\nmissing.json"}, "missing path"),
                     ({"files": "flags/flagd-0003.json\n../outside.json"}, "outside the workspace"),
                     ({"files": "flags/flagd-0003.json", "fail-on": "F1,F9"}, "unknown fail-on class"),
                     ({"files": "flags/flagd-0003.json", "fail-on": "F1;F4"}, "malformed fail-on"),
                     ({"files": "flags/flagd-0003.json", "max-files": "many"}, "max-files"),
                     ({"files": "flags/flagd-0003.json", "scan": "everything"}, "scan"),
                     ({"files": "flags/flagd-0003.json", "fail-on-not-judgeable": "yes"}, "fail-on-not-judgeable"),
                     ({"files": "flags/flagd-0003.json", "on-licence-loss": "crash"}, "on-licence-loss"),
                     ({"files": "flags/flagd-0003.json", "on-error": "explode"}, "on-error"),
                     ({"files": "flags/flagd-0003.json", "out-dir": os.path.join(a_file, "sub")}, "out-dir unusable"),
                     ({"files": "flags/flipt-0077.yaml\nmissing.json", "fail-on": "F1"}, "input error and gate hit")]
            for inputs, why in cases:
                rep = act(inputs, "paid-verified")
                self.assertEqual(rep["exit_code"], 2, why)
                self.assertIn("**Input error**", rep["summary"], why)
                self.assertTrue(any(a["level"] == "error" and a.get("title") == "FlagParity input"
                                    for a in rep["annotations"]), why)

    def test_free_is_always_0(self):
        hard = {"files": "\n".join(TA.FIVE + ["missing.json", "flags/*.json"]), "fail-on": "F1,F9",
                "on-error": "fail", "fail-on-not-judgeable": "true", "max-files": "x", "scan": "everything",
                "out-dir": "o"}
        for lic in FREE_STATES:
            for inputs in ({"files": "flags/flipt-0077.yaml", "fail-on": "F1"}, hard):
                rep = act(inputs, lic)
                self.assertEqual(rep["exit_code"], 0, (lic, inputs))
                self.assertTrue(all(a["level"] == "warning" for a in rep["annotations"]), lic)

    def test_on_licence_loss(self):
        # R-7 default `free`: covered by test_free_is_always_0. `fail`: a lost licence fails the step (§2.6) ...
        for lic in ("free-invalid", "free-expired"):
            rep = act({"files": "flags/flagd-0003.json", "on-licence-loss": "fail"}, lic)
            self.assertEqual(rep["exit_code"], 1, lic)
            self.assertTrue(any(a["level"] == "error" and a.get("title") == "FlagParity licence"
                                for a in rep["annotations"]))
            self.assertEqual({k: v for k, v in rep["outputs"].items() if v}, {"licence-state": rep["outputs"]["licence-state"]})
        # ... but no key at all (or a pull request from a fork) is not a lost licence
        rep = act({"files": "flags/flagd-0003.json", "on-licence-loss": "fail"})
        self.assertEqual(rep["exit_code"], 0)
        # paid states are not a loss either
        rep = act({"files": "flags/flagd-0003.json", "on-licence-loss": "fail"}, "paid-unverified")
        self.assertEqual(rep["exit_code"], 0)

    def test_fail_on_not_judgeable(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            os.makedirs(ws)
            with open(os.path.join(ws, "nj.json"), "w", encoding="utf-8") as fh:
                fh.write(NJ_FLAGD)
            py = TA.action_python()
            r0 = TA.run_local.run(ws, py, {"files": "nj.json"}, **TA.lic("paid-verified"))
            r1 = TA.run_local.run(ws, py, {"files": "nj.json", "fail-on-not-judgeable": "true"}, **TA.lic("paid-verified"))
            r2 = TA.run_local.run(ws, py, {"files": "nj.json", "fail-on-not-judgeable": "true", "fail-on": "F2"},
                                  **TA.lic("paid-verified"))
            TA._RUNNER_TEMPS.extend([r0["runner_temp"], r1["runner_temp"], r2["runner_temp"]])
            v = json.loads(read(r1["outputs"]["verdict-path"]))
            st = {c: v["files"][0]["flags"][0]["classes"][c]["status"] for c in GATE}
            self.assertEqual(st["F4"], "not-judgeable")  # the case really is not-judgeable
            self.assertEqual((r0["exit_code"], r0["outputs"]["gate"]), (0, "pass"))
            self.assertEqual((r1["exit_code"], r1["outputs"]["gate"]), (1, "fail"))
            self.assertEqual((r2["exit_code"], r2["outputs"]["gate"]), (0, "pass"))  # F2 is clean
            root = ET.fromstring(read(r1["outputs"]["junit-path"], "rb"))
            n_nj = sum(1 for c in GATE if st[c] == "not-judgeable")
            self.assertEqual(int(root.get("failures")), n_nj)
            self.assertEqual(expected_junit_counts(v, GATE, True),
                             (int(root.get("tests")), int(root.get("failures")), int(root.get("skipped"))))

    def test_internal_error_defaults(self):
        """R-7: on-error warn -> 0, fail -> 2 (paid); no verdict -> no verdict/SARIF/JUnit, gate not evaluated."""
        with tempfile.TemporaryDirectory() as tmp:
            dst = TA.copy_action(tmp)
            with open(os.path.join(dst, "vendor", "flagparity", "core.py"), "a", encoding="utf-8") as fh:
                fh.write("\n# tampered\n")
            warn = act({"files": "flags/flipt-0077.yaml", "fail-on": "F1"}, "paid-verified", action_dir=dst)
            fail = act({"files": "flags/flipt-0077.yaml", "fail-on": "F1", "on-error": "fail"}, "paid-verified",
                       action_dir=dst)
        self.assertEqual(warn["exit_code"], 0)
        self.assertEqual(fail["exit_code"], 2)
        for rep in (warn, fail):
            o = rep["outputs"]
            self.assertEqual((o["verdict-path"], o["sarif-path"], o["junit-path"], o["gate"], o["detected-count"]),
                             ("", "", "", "", ""))
            self.assertTrue(os.path.isfile(o["scan-manifest-path"]))
            self.assertIn("**Gate: not evaluated**", rep["summary"])

    def test_nothing_selected(self):
        rep = act({}, "paid-verified")
        o = rep["outputs"]
        self.assertEqual((rep["exit_code"], o["gate"], o["detected-count"], o["sarif-path"]), (0, "pass", "0", ""))
        m = json.loads(read(o["scan-manifest-path"]))
        self.assertEqual(m["counts"]["found"], 0)


class T3OutDir(unittest.TestCase):
    def test_relative_and_absolute_out_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            shutil.copytree(WS, ws)
            py = TA.action_python()
            rel = TA.run_local.run(ws, py, {"files": "flags/flagd-0372.json", "out-dir": "reports/fp"},
                                   **TA.lic("paid-verified"))
            ab = TA.run_local.run(ws, py, {"files": "flags/flagd-0372.json", "out-dir": os.path.join(tmp, "abs")},
                                  **TA.lic("paid-verified"))
            TA._RUNNER_TEMPS.extend([rel["runner_temp"], ab["runner_temp"]])
            self.assertEqual(os.path.dirname(rel["outputs"]["verdict-path"]), os.path.join(ws, "reports", "fp"))
            self.assertEqual(os.path.dirname(ab["outputs"]["verdict-path"]), os.path.join(tmp, "abs"))
            self.assertEqual(sorted(os.listdir(os.path.join(tmp, "abs"))),
                             ["flagparity.sarif", "junit.xml", "scan-manifest.json", "verdicts.json"])
            self.assertEqual(read(rel["outputs"]["verdict-path"], "rb"), read(ab["outputs"]["verdict-path"], "rb"))

    def test_free_ignores_out_dir_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            shutil.copytree(WS, ws)
            for lic in FREE_STATES:
                rep = TA.run_local.run(ws, TA.action_python(), {"files": "flags/flagd-0372.json", "out-dir": "fp-out"},
                                       **TA.lic(lic))
                TA._RUNNER_TEMPS.append(rep["runner_temp"])
                self.assertFalse(os.path.exists(os.path.join(ws, "fp-out")), lic)
                self.assertEqual([n for d, _, ns in os.walk(rep["runner_temp"]) for n in ns], [], lic)
                self.assertEqual({k: v for k, v in rep["outputs"].items() if v},
                                 {"licence-state": rep["outputs"]["licence-state"]})
                self.assertTrue(any("`out-dir` is ignored in the free tier" in a["message"] for a in rep["annotations"]))


class T3Invariants(unittest.TestCase):
    """I-1 (out-dir copy) and I-3: the derived outputs depend on the verdict and the gate settings only -- not on
    the licence state, the runner's temp directory or the out-dir location."""

    def test_i1_i3_same_bytes_across_paid_states_and_locations(self):
        seen = {}
        for lic in PAID_STATES:
            rep = act({"scan": "repo", "fail-on": "F1,F4"}, lic)
            seen[lic] = {k: read(p, "rb") for k, p in out_paths(rep).items()}
            for k, b in seen[lic].items():
                for needle in (b"licence", b"license", TA.kh8(lic).encode(), TA.H.SENTINEL.encode(), b"PAID_", b"FREE_",
                               b"2027-11-27",
                               rep["runner_temp"].encode(), os.path.realpath(WS).encode(), WS.encode()):
                    self.assertNotIn(needle, b, (lic, k, needle))
        first = seen[PAID_STATES[0]]
        for lic in PAID_STATES[1:]:
            self.assertEqual(seen[lic], first, lic)
        with tempfile.TemporaryDirectory() as tmp:
            sel = json.loads(read(os.path.join(rep["work_snapshot"], "selection.json")))
            self.assertEqual(first["verdict-path"], cli_reference(sel["files"], os.path.join(tmp, "ref.json")))

    def test_i3_gate_settings_change_only_gate_fields(self):
        a = act({"scan": "repo", "fail-on": "F1"}, "paid-verified")
        b = act({"scan": "repo", "fail-on": "F2"}, "paid-verified")
        self.assertEqual(read(a["outputs"]["verdict-path"], "rb"), read(b["outputs"]["verdict-path"], "rb"))
        self.assertEqual(read(a["outputs"]["scan-manifest-path"], "rb"), read(b["outputs"]["scan-manifest-path"], "rb"))
        self.assertNotEqual(read(a["outputs"]["sarif-path"], "rb"), read(b["outputs"]["sarif-path"], "rb"))


class T3Units(unittest.TestCase):
    """Pure-function checks of wrapper/outputs.py with synthetic verdicts."""

    def _verdict(self, flags, path="f.json", fmt="flagd", sha=None, status="judged"):
        return {"schema": "flagparity.verdict/v1", "tool": {"name": "flagparity", "version": "0.1.0-phase1"},
                "files": [{"path": path, "format": fmt, "sha256": sha, "status": status, "flags": flags}]}

    @staticmethod
    def _flag(name, **st):
        cls = {c: {"status": "clean"} for c in ALL6}
        for c, s in st.items():
            cls[c] = {"status": s, "reason": "r"} if s != "detected" else \
                {"status": "detected", "findings": [{"rule": "r1", "label": "l", "why": "w"}]}
        return {"flag": name, "classes": cls}

    def test_key_line_token_boundaries(self):
        text = 'x\n"flag-10": {}\n  "flag-1": {\n'
        self.assertEqual(outputs.key_line(text, "flag-1"), 3)
        self.assertEqual(outputs.key_line(text, "flag-10"), 2)
        self.assertIsNone(outputs.key_line(text, "flag"))
        self.assertEqual(outputs.key_line("flag-1:\n", "flag-1"), 1)

    def test_location_fallback_line_1(self):
        with tempfile.TemporaryDirectory() as ws:
            body = b'{\n "flags": {\n  "k": {}\n }\n}\n'
            with open(os.path.join(ws, "f.json"), "wb") as fh:
                fh.write(body)
            good = self._verdict([self._flag("k", F1="detected")], sha=hashlib.sha256(body).hexdigest())
            stale = self._verdict([self._flag("k", F1="detected")], sha="0" * 64)
            r = outputs.sarif(good, ["F1"], ws)["runs"][0]["results"][0]
            self.assertEqual((r["locations"][0]["physicalLocation"]["region"]["startLine"],
                              r["properties"]["location_found"]), (3, True))
            for doc, w in ((stale, ws), (good, None)):
                r = outputs.sarif(doc, ["F1"], w)["runs"][0]["results"][0]
                self.assertEqual((r["locations"][0]["physicalLocation"]["region"]["startLine"],
                                  r["properties"]["location_found"]), (1, False))

    def test_sarif_truncation_keeps_heaviest(self):
        flags = [self._flag("a%d" % i, F2="detected", F1="detected") for i in range(5)]
        doc = self._verdict(flags)
        old = outputs.SARIF_MAX_RESULTS
        outputs.SARIF_MAX_RESULTS = 6
        try:
            run = outputs.sarif(doc, ["F1"])["runs"][0]
        finally:
            outputs.SARIF_MAX_RESULTS = old
        self.assertEqual(len(run["results"]), 6)
        self.assertEqual(sum(1 for r in run["results"] if r["level"] == "error"), 5)  # all F1 (error) kept
        self.assertEqual(run["properties"]["truncated"]["dropped"], 4)

    def test_identified_file_not_judgeable(self):
        doc = self._verdict([], status="not-judgeable")
        doc["files"][0]["reason"] = "definition too deeply nested"
        self.assertEqual(outputs.gate_items(doc, list(GATE), False), [])
        self.assertEqual(len(outputs.gate_items(doc, list(GATE), True)), 1)
        self.assertEqual(outputs.junit_counts(doc, list(GATE), False), (1, 0, 1))
        self.assertEqual(outputs.junit_counts(doc, list(GATE), True), (1, 1, 0))
        root = ET.fromstring(outputs.junit(doc, list(GATE), True).encode())
        self.assertEqual(root.find("./testsuite/testcase").get("name"), "(file)")
        # files not identified as flag definitions never count
        doc["files"][0]["format"] = None
        self.assertEqual(outputs.gate_items(doc, list(GATE), True), [])
        self.assertEqual(outputs.junit_counts(doc, list(GATE), True), (0, 0, 0))

    def test_xml_and_json_escaping_of_customer_text(self):
        evil = 'k\x00\x1b]]><x a="1">&\'\n::error::'
        doc = self._verdict([self._flag(evil, F1="detected", F3="detected")])
        root = ET.fromstring(outputs.junit(doc, ["F1"], False).encode("utf-8"))
        names = [c.get("name") for c in root.iter("testcase")]
        self.assertTrue(all(n.startswith('k��]]><x a="1">&\'\n::error::') for n in names))
        s = outputs.dumps_sarif(outputs.sarif(doc, ["F1"]))
        self.assertEqual(json.loads(s)["runs"][0]["results"][0]["properties"]["flag"], evil)

    def test_exit_code_table(self):
        sel = {"input_errors": [], "config_errors": [], "on_error": "warn", "on_licence_loss": "free"}
        ec = outputs.exit_code
        self.assertEqual(ec("paid", "PAID_VERIFIED", sel, [], []), 0)
        self.assertEqual(ec("paid", "PAID_VERIFIED", sel, [], [("p", None, "F1", "detected")]), 1)
        self.assertEqual(ec("paid", "PAID_VERIFIED", dict(sel, config_errors=["x"]), [], []), 2)
        self.assertEqual(ec("paid", "PAID_VERIFIED", sel, [{"step": "detect"}], None), 0)
        self.assertEqual(ec("paid", "PAID_VERIFIED", dict(sel, on_error="fail"), [{"step": "detect"}], None), 2)
        for st in ("FREE_NO_KEY", "FREE_INVALID", "FREE_EXPIRED"):
            self.assertEqual(ec("free", st, dict(sel, config_errors=["x"], on_error="fail"), [{"step": "x"}],
                                [("p", None, "F1", "detected")]), 0)
        self.assertEqual(ec("free", "FREE_INVALID", dict(sel, on_licence_loss="fail"), [], None), 1)
        self.assertEqual(ec("free", "FREE_NO_KEY", dict(sel, on_licence_loss="fail"), [], None), 0)


if __name__ == "__main__":
    unittest.main()
