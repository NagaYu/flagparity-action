"""Local tests for the Action (business Phase 2, parts 1-2): T-1 (layout, vendor/), T-2 (select, render; free and
paid), T-3 (out-dir outputs, scan manifest, SARIF, JUnit, gate exit codes; test_t3.py), and the part of T-6 that
this build can check (I-1 byte identity, a first look at I-2 and I-3, Python versions).

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v

Environment:
  FLAGPARITY_TEST_PYTHON      interpreter the Action runs with (stands in for setup-python; default: python3.12)
  FLAGPARITY_TEST_REF_PYTHON  interpreter for the reference CLI run (needs PyYAML; default: first python3 with it)
  FLAGPARITY_TEST_EXTRA_PYTHONS  os.pathsep-separated interpreters for the cross-version check (optional)
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
PROJECT = os.path.dirname(ACTION)
VENDOR = os.path.join(ACTION, "vendor")
WS = os.path.join(TESTS, "fixtures", "workspace")
STAGE = os.path.join(PROJECT, "publish", "stage")
EXPORT_MANIFEST = os.path.join(PROJECT, "publish", "EXPORT_MANIFEST.json")
sys.path.insert(0, TESTS)
sys.path.insert(0, ACTION)
import licence_harness as H  # noqa: E402
import run_local  # noqa: E402
from wrapper import vendor_check  # noqa: E402

GATE = ("F1", "F2", "F3", "F4", "F7")
FIVE = ["flags/goff-0410.yaml", "flags/flipt-0594.yaml", "flags/flagd-0372.json", "flags/goff-0191.yaml",
        "flags/flipt-0077.yaml"]


def _has_yaml(py):
    return subprocess.run([py, "-c", "import yaml"], capture_output=True).returncode == 0


def action_python():
    py = os.environ.get("FLAGPARITY_TEST_PYTHON") or shutil.which("python3.12")
    if not py:
        raise unittest.SkipTest("no Python 3.12 (set FLAGPARITY_TEST_PYTHON)")
    return py


def ref_python():
    py = os.environ.get("FLAGPARITY_TEST_REF_PYTHON")
    if py:
        return py
    for cand in [sys.executable] + [shutil.which(x) for x in ("python3", "python3.13", "python3.12", "python3.11")]:
        if cand and _has_yaml(cand):
            return cand
    raise unittest.SkipTest("no Python with PyYAML for the reference CLI (set FLAGPARITY_TEST_REF_PYTHON)")


_RUNNER_TEMPS = []


def tearDownModule():
    for d in _RUNNER_TEMPS:
        shutil.rmtree(d, ignore_errors=True)
    H.cleanup()


def lic(name):
    """run_local.run keyword arguments for a licence scenario (licence_harness.scenario); {} = no key."""
    return H.scenario(name) if name else {}


def act(inputs=None, licence=None, **kw):
    args = lic(licence)
    args.update(kw)
    return run_local.run(WS, action_python(), inputs or {}, **args)


def kh8(name):
    return H.khash(H.key(name))[:8]


def cli_reference(files, out, py=None):
    """The published v1.0 CLI as README documents it: `python3 -m flagparity check FILE... --root DIR --out F`,
    run from the published tree (publish/stage, byte-identical to the v1.0 release, DECISIONS.md P4-2)."""
    if not os.path.isdir(os.path.join(STAGE, "flagparity")):
        raise unittest.SkipTest("publish/stage (the published v1.0 tree) is not present")
    cmd = [py or ref_python(), "-m", "flagparity", "check"] + [os.path.join(WS, f) for f in files] + \
          ["--root", WS, "--out", out]
    subprocess.run(cmd, cwd=STAGE, check=True, capture_output=True)
    with open(out, "rb") as fh:
        return fh.read()


def detections_in(verdict_doc, classes=GATE):
    return sum(1 for f in verdict_doc["files"] for fl in f["flags"] for c in classes
               if fl["classes"].get(c, {}).get("status") == "detected")


def detection_annotations(rep):
    return [a for a in rep["annotations"] if re.match(r"FlagParity F\d", a.get("title", ""))]


def copy_action(tmp):
    """A copy of the Action for tampering tests (its licence_config points at the fake server, licence_harness)."""
    return H.make_copy(tmp)


class T1Layout(unittest.TestCase):
    def test_action_yml_composite_and_pins(self):
        sys.path.insert(0, VENDOR)
        import yaml
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            meta = yaml.safe_load(fh)
        self.assertEqual(meta["runs"]["using"], "composite")
        uses = [s["uses"] for s in meta["runs"]["steps"] if "uses" in s]
        self.assertEqual(len(uses), 3)
        self.assertRegex(uses[0], r"^actions/setup-python@[0-9a-f]{40}$")  # full commit SHA (R-1)
        # T-5: actions/cache restore and save, both pinned to the v6.1.0 commit (BUSINESS-PHASE2-4.md §1.3)
        self.assertEqual(uses[1:], ["actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
                                    "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"])
        py_step = [s for s in meta["runs"]["steps"] if "uses" in s][0]
        self.assertEqual(str(py_step["with"]["python-version"]), "3.12")
        # inputs reach scripts only through env, never by expression substitution into `run` text
        for s in meta["runs"]["steps"]:
            self.assertNotIn("${{", s.get("run", ""))
        self.assertEqual(set(meta["outputs"]), {"licence-state", "verdict-path", "sarif-path", "junit-path",
                                                "scan-manifest-path", "detected-count", "gate"})  # T-3: §3.2

    def test_vendor_matches_its_manifest(self):
        self.assertEqual(vendor_check.check(VENDOR), [])

    def test_vendor_detector_is_byte_identical_to_v1(self):
        if not os.path.isfile(EXPORT_MANIFEST):
            self.skipTest("publish/EXPORT_MANIFEST.json not present")
        with open(EXPORT_MANIFEST, encoding="utf-8") as fh:
            m = json.load(fh)
        want = {f["path"]: f["sha256"] for f in m["files"]
                if f["path"].startswith("flagparity/") or f["path"] == "vectors/fidelity.json"}
        have = {}
        with open(os.path.join(VENDOR, "MANIFEST.sha256"), encoding="utf-8") as fh:
            for line in fh:
                h, _, rel = line.rstrip("\n").partition("  ")
                if rel.startswith("flagparity/") or rel == "vectors/fidelity.json":
                    with open(os.path.join(VENDOR, rel), "rb") as f2:
                        self.assertEqual(hashlib.sha256(f2.read()).hexdigest(), h)
                    have[rel] = h
        self.assertEqual(have, want)
        self.assertEqual(len(want), 23)

    def test_bundled_pyyaml_is_pure_python_and_used(self):
        for d, _, names in os.walk(VENDOR):
            for n in names:
                self.assertFalse(n.endswith((".so", ".pyd", ".dylib")), n)
        p = subprocess.run([action_python(), "-E", "-s", "-c",
                            "import yaml;print(yaml.__file__);print(yaml.__with_libyaml__);print(yaml.__version__)"],
                           cwd=VENDOR, capture_output=True, text=True, check=True)
        f, libyaml, ver = p.stdout.split()
        self.assertTrue(os.path.realpath(f).startswith(os.path.realpath(VENDOR)))
        self.assertEqual((libyaml, ver), ("False", "6.0.3"))

    def test_tampered_vendor_is_reported_and_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_action(tmp)
            with open(os.path.join(dst, "vendor", "flagparity", "core.py"), "a", encoding="utf-8") as fh:
                fh.write("\n# tampered\n")
            free = act({"files": "flags/flagd-0372.json"}, action_dir=dst)
            paid_warn = act({"files": "flags/flagd-0372.json"}, "paid-verified", action_dir=dst)
            paid_fail = act({"files": "flags/flagd-0372.json", "on-error": "fail"}, "paid-verified", action_dir=dst)
            free_fail = act({"files": "flags/flagd-0372.json", "on-error": "fail"}, action_dir=dst)
        for rep in (free, paid_warn, paid_fail, free_fail):
            self.assertTrue(any("sha256 differs: flagparity/core.py" in a["message"] for a in rep["annotations"]))
            self.assertEqual(detection_annotations(rep), [])
        self.assertEqual(free["exit_code"], 0)
        self.assertEqual(paid_warn["exit_code"], 0)   # on-error: warn (R-7 default)
        self.assertEqual(paid_fail["exit_code"], 2)   # on-error: fail, paid (§4.4)
        self.assertEqual(free_fail["exit_code"], 0)   # free: always 0 (R-5)


class T2Free(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rep = act({"files": "\n".join(FIVE + ["flags/*.json", "missing.json", "../outside.json"]),
                       "fail-on": "F1", "on-error": "fail", "scan": "repo"})
        cls.first3 = sorted(FIVE)[:3]

    def test_exit_code_zero(self):
        self.assertEqual(self.rep["exit_code"], 0)
        self.assertTrue(all(s["outcome"] in ("simulated", "success") for s in self.rep["steps"]
                            if s["id"] not in ("cache-restore", "cache-save")))
        # no key: the cache steps are skipped (T-5)
        self.assertEqual([s["outcome"] for s in self.rep["steps"] if s["id"] in ("cache-restore", "cache-save")],
                         ["skipped", "skipped"])

    def test_three_file_limit(self):
        s = self.rep["summary"]
        for f in self.first3:
            self.assertIn("### %s" % f, s)
        for f in sorted(FIVE)[3:]:
            self.assertNotIn("### %s" % f, s)
        self.assertIn("**2 more listed file(s) were not checked**", s)
        self.assertIn("Checked **3** file(s)", s)

    def test_annotation_cap_and_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            ref = json.loads(cli_reference(self.first3, os.path.join(tmp, "ref.json")))
        total = detections_in(ref)
        self.assertGreater(total, 10)  # the cap really applies in this case
        anns = detection_annotations(self.rep)
        self.assertEqual(len(anns), 10)
        self.assertTrue(all(a["level"] == "warning" for a in self.rep["annotations"]))
        self.assertIn("%d more detection(s) are not annotated" % (total - 10), self.rep["summary"])

    def test_all_classes_in_summary(self):
        s = self.rep["summary"]
        self.assertIn("| flag | F1 | F2 | F3 | F4 | F7 | F5 |", s)
        for c in GATE:
            self.assertIn(" · %s** (" % c, s)

    def test_no_machine_readable_output(self):
        # the paid outputs are declared in action.yml, so they exist in the free tier too, but stay empty (T-3)
        self.assertEqual({k: v for k, v in self.rep["outputs"].items() if v}, {"licence-state": "FREE_NO_KEY"})
        self.assertEqual(self.rep["step_outputs"]["render"], {"licence-state": "FREE_NO_KEY"})
        internal = {"work", "licence-state", "python-path", "python-version", "cache-key", "cache-restore-prefix",
                    "cache-path", "cache-save"}  # step outputs of the composite's own steps, not Action outputs
        for sid, outs in self.rep["step_outputs"].items():
            self.assertTrue(set(outs) <= internal, sid)
        self.assertEqual(self.rep["step_outputs"]["licence-prep"],
                         {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""})  # no key: no cache
        self.assertEqual(self.rep["step_outputs"]["licence"], {"cache-save": "false"})
        self.assertEqual(self.rep["cache_events"], [])
        self.assertFalse(os.path.exists(self.rep["work"]))  # work dir (verdict file included) removed
        left = [n for d, _, ns in os.walk(self.rep["runner_temp"]) for n in ns]
        self.assertEqual(left, [])
        self.assertNotIn('"schema"', self.rep["stdout"])

    def test_ignored_inputs_warned(self):
        msgs = [a["message"] for a in self.rep["annotations"] if a.get("title") == "FlagParity input"]
        self.assertTrue(any("`fail-on` is ignored" in m for m in msgs))
        self.assertTrue(any("`on-error: fail` is ignored" in m for m in msgs))
        self.assertTrue(any("`scan` is ignored" in m for m in msgs))
        self.assertTrue(any("glob 'flags/*.json' is ignored" in m for m in msgs))
        self.assertTrue(any("'missing.json' skipped: not found" in m for m in msgs))
        self.assertTrue(any("'../outside.json' skipped: outside the workspace" in m for m in msgs))

    def test_free_banner_reasons(self):
        self.assertIn("ran in the free tier** — reason: no licence key", self.rep["summary"])
        for name, text in (("free-invalid", "was not found, was revoked or was disabled"),
                           ("free-expired", "the licence has expired")):
            rep = act({"files": "flags/flagd-0003.json"}, name)
            self.assertEqual(rep["exit_code"], 0)
            self.assertIn(text, rep["summary"])
            self.assertTrue(any(a.get("title") == "FlagParity licence" for a in rep["annotations"]))
            self.assertEqual(rep["outputs"]["licence-state"], name.upper().replace("-", "_"))

    def test_no_files(self):
        rep = act({})
        self.assertEqual(rep["exit_code"], 0)
        self.assertIn("No input files were checked", rep["summary"])


class T2Paid(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rep = act({"scan": "repo", "fail-on": "F1,F4"}, "paid-verified")
        with open(os.path.join(cls.rep["work_snapshot"], "verdicts.json"), encoding="utf-8") as fh:
            cls.verdicts = json.load(fh)
        with open(os.path.join(cls.rep["work_snapshot"], "selection.json"), encoding="utf-8") as fh:
            cls.sel = json.load(fh)

    def test_scan_selection(self):
        self.assertEqual(self.sel["files"], [
            "config/settings.yaml", "flags/flagd-0003.json", "flags/flagd-0372.json", "flags/flipt-0077.yaml",
            "flags/flipt-0594.yaml", "flags/goff-0191.yaml", "flags/goff-0410.yaml", "package.json"])  # node_modules/ excluded

    def test_summary_and_annotations(self):
        rep = self.rep
        self.assertEqual(rep["exit_code"], 1)  # T-3: F1 and F4 are detected and in fail-on, so the gate fails
        self.assertIn("**FlagParity — paid licence** (state `PAID_VERIFIED`, expires 2027-11-27, key `%s…`)"
                      % kh8("paid-verified"), rep["summary"])
        anns = detection_annotations(rep)
        self.assertEqual(len(anns), detections_in(self.verdicts))  # no cap
        self.assertGreater(len(anns), 10)
        for a in anns:
            cls = a["title"].split()[1].rstrip(":")
            self.assertEqual(a["level"], "error" if cls in ("F1", "F4") else "warning")
        ident = [f["path"] for f in self.verdicts["files"] if f["format"]]
        for p in ident:
            self.assertIn("### %s" % p, rep["summary"])
        self.assertNotIn("### package.json", rep["summary"])  # §4.2(5): only identified files get a section
        self.assertEqual(rep["outputs"]["licence-state"], "PAID_VERIFIED")
        self.assertEqual(rep["outputs"]["gate"], "fail")

    def test_globs_exclude_limits(self):
        rep = act({"files": "flags/*.yaml\nflags/flagd-0003.json", "exclude": "flags/goff-*",
                   "max-files": "2"}, "paid-cached")
        with open(os.path.join(rep["work_snapshot"], "selection.json"), encoding="utf-8") as fh:
            sel = json.load(fh)
        self.assertEqual(sel["files"], ["flags/flagd-0003.json", "flags/flipt-0077.yaml"])
        self.assertEqual({(s["path"], s["reason"]) for s in sel["skipped"]},
                         {("flags/goff-0191.yaml", "exclude"), ("flags/goff-0410.yaml", "exclude"),
                          ("flags/flipt-0594.yaml", "limit")})
        rep = act({"scan": "repo", "max-file-bytes": "300"}, "paid-verified")
        with open(os.path.join(rep["work_snapshot"], "selection.json"), encoding="utf-8") as fh:
            sel = json.load(fh)
        self.assertTrue(all(os.path.getsize(os.path.join(WS, f)) <= 300 for f in sel["files"]))
        self.assertTrue(any(s["reason"] == "size" for s in sel["skipped"]))

    def test_include_reaches_default_excluded(self):
        rep = act({"scan": "repo", "include": "node_modules/**/*.json"}, "paid-verified")
        with open(os.path.join(rep["work_snapshot"], "selection.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["files"], ["node_modules/somepkg/flagd-0264.json"])

    def test_grace_and_unverified_banners(self):
        for lic, text in (("paid-expiry-grace", "licence has expired — grace period"),
                          ("paid-unverified", "could not verify the licence key")):
            rep = act({"files": "flags/flagd-0003.json"}, lic)
            self.assertEqual(rep["exit_code"], 0)
            self.assertIn(text, rep["summary"])
            self.assertTrue(any(a.get("title") == "FlagParity licence" for a in rep["annotations"]))


class T2Escaping(unittest.TestCase):
    """Text from the customer's files (flag keys, variants) cannot inject workflow commands or Markdown/HTML."""

    def test_workflow_command_and_markdown_escaping(self):
        import contextlib
        import io
        from wrapper import gh
        evil = "x\n::error file=a::owned\r%0A<img src=x>|`*_[l](u)$"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gh.warning(evil, file="f,1:2", title="t")
        out = buf.getvalue()
        self.assertEqual(out.count("\n"), 1)
        self.assertFalse(re.search(r"\n::", out[:-1]))
        self.assertIn("file=f%2C1%3A2", out)
        self.assertEqual(run_local._unesc(out.split("::", 2)[2].rstrip("\n")), evil)
        m = gh.md(evil)
        self.assertNotIn("\n", m)
        for raw in ("<", "|`", "[l]"):
            self.assertNotIn(raw, m)


class T6Invariants(unittest.TestCase):
    """I-1: for the same file set the verdict JSON is byte-identical to the CLI output, whatever the mode."""

    def test_i1_paid_scan_equals_cli(self):
        rep = act({"scan": "repo"}, "paid-verified")
        with open(os.path.join(rep["work_snapshot"], "selection.json"), encoding="utf-8") as fh:
            files = json.load(fh)["files"]
        with open(os.path.join(rep["work_snapshot"], "verdicts.json"), "rb") as fh:
            got = fh.read()
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(got, cli_reference(files, os.path.join(tmp, "ref.json")))

    def test_i1_mode_independent(self):
        three = sorted(FIVE)[:3]
        outs = {}
        for name, lic in (("free", None), ("paid", "paid-verified"), ("grace", "paid-expiry-grace"),
                          ("invalid", "free-invalid")):
            rep = act({"files": "\n".join(three)}, lic, stop_after="detect")
            with open(os.path.join(rep["work_snapshot"], "verdicts.json"), "rb") as fh:
                outs[name] = fh.read()
            shutil.rmtree(rep["work"])
        with tempfile.TemporaryDirectory() as tmp:
            ref = cli_reference(three, os.path.join(tmp, "ref.json"))
        for name, b in outs.items():
            self.assertEqual(b, ref, name)

    def test_i2_no_licence_data_in_verdict(self):
        rep = act({"files": "flags/flagd-0372.json"}, "paid-verified")
        with open(os.path.join(rep["work_snapshot"], "verdicts.json"), encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("licence", "license", kh8("paid-verified"), H.SENTINEL, "PAID_", "FREE_", "2027-11-27"):
            self.assertNotIn(needle, text)

    def test_python_versions(self):
        """U-14 (partial): the bundled detector under other interpreters gives the same bytes."""
        pys = [p for p in os.environ.get("FLAGPARITY_TEST_EXTRA_PYTHONS", "").split(os.pathsep) if p]
        if not pys:
            self.skipTest("FLAGPARITY_TEST_EXTRA_PYTHONS not set")
        files = sorted(FIVE) + ["flags/flagd-0003.json"]
        with tempfile.TemporaryDirectory() as tmp:
            ref = cli_reference(files, os.path.join(tmp, "ref.json"))
            for py in pys:
                rep = run_local.run(WS, py, {"files": "\n".join(files)}, stop_after="detect", **lic("paid-verified"))
                _RUNNER_TEMPS.append(rep["runner_temp"])
                with open(os.path.join(rep["work_snapshot"], "verdicts.json"), "rb") as fh:
                    self.assertEqual(fh.read(), ref, py)


if __name__ == "__main__":
    unittest.main()
