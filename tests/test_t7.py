"""T-7: the customer-facing documents (README.md, EULA.md, LICENSE-PAID-TERMS.md, THIRD_PARTY.md) checked against the
code and against Action runs (BUSINESS-PHASE1-DESIGN.md §8 T-7; record: BUSINESS-PHASE2-5.md).

Each test ties one group of claims in the documents to the constant, function or run that makes it true, so that a
change of behaviour without a change of the documents (or the other way round) fails here.

  T7Docs  static: tables and numbers in the documents vs action.yml and the wrapper's constants; the exit-code table
          vs outputs.exit_code; the free tier's ignored inputs vs selection.select; the glob grammar vs
          selection.glob_regex; what is sent vs the Polar adapter; the cache record vs wrapper.licence;
          the published state (no draft or legal-review markers, T-10); sales start (checkout link, support e-mail, BZ-23); J-75 (argument file) and J-76 (input-error cap) vs detect and render
  T7Runs  measured: the "verify once before a matrix" pattern of README (J-58) through run_local and the fake
          Polar server; a run without a key makes no request and touches no cache
"""
import datetime as _dt
import json
import os
import re
import sys
import threading
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import test_action as TA  # noqa: E402
from test_action import WS  # noqa: E402
from wrapper import licence as L  # noqa: E402
from wrapper import detect, licence_state as LS, licence_verify as LV, outputs, polar, render, selection  # noqa: E402

import yaml  # noqa: E402  (the test interpreter's PyYAML, as run_local uses)

ACTION = TA.ACTION
DOCS = ("README.md", "EULA.md", "LICENSE-PAID-TERMS.md", "THIRD_PARTY.md")
# The marker words are built here, so that the published repository contains no marker at all, tests included.
DRAFT, LEGAL = "[" + "DRAFT", "LEGAL" + " REVIEW"
# Sales start (BZ-23): the Polar checkout link (label "FlagParity CI Licence") and the support e-mail address (J-73).
CHECKOUT_URL = "https://buy.polar.sh/polar_cl_7Xdx43sVAa9Kw7SpOefxczmBHQgEqrWBc3CJJ0T34Pc"
SUPPORT_EMAIL = "flagparity@icloud.com"


def read(name):
    with open(os.path.join(ACTION, name), encoding="utf-8") as fh:
        return fh.read()


def flat(text):
    """Markdown text with line breaks and repeated spaces folded, for phrase checks across wrapped lines."""
    return re.sub(r"\s+", " ", text)


def section(text, heading):
    m = re.search(r"^## %s\n(.*?)(?=^## |\Z)" % re.escape(heading), text, re.S | re.M)
    if not m:
        raise AssertionError("section %r not found" % heading)
    return m.group(1)


def table_rows(block):
    """Rows of the first markdown table in `block` whose first cell is a `code` name: {name: [cells]}."""
    rows, body = {}, False
    for line in block.splitlines():
        if re.match(r"^\|(---\|)+\s*$", line):
            body = True  # rows before the separator are the header
            continue
        m = re.match(r"^\| `([^`]+)` \|(.*)\|\s*$", line)
        if m and body:
            rows[m.group(1)] = [c.strip() for c in m.group(2).split(" | ")]
        elif body and not line.startswith("|"):
            break
    return rows


def action_meta():
    with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


class T7Docs(unittest.TestCase):
    maxDiff = 2000

    def assertIn(self, member, container, msg=None):  # short failure messages (the documents are long)
        if member not in container:
            self.fail(msg or "not found: %r" % (member,))
    readme = read("README.md")
    terms = read("LICENSE-PAID-TERMS.md")
    eula = read("EULA.md")
    third = read("THIRD_PARTY.md")

    def banner(self, name):
        """The blockquote at the top of a document, folded."""
        text = read(name)
        return flat(re.sub(r"(?m)^> ?", "", text[:text.index("\n\n", text.index("\n> "))]))

    def test_no_markers_left(self):
        """T-10 (owner decision 2026-12-07: publish without waiting for legal review): no draft or
        legal-review marker and no pre-publication note is left in anything published."""
        for name in DOCS + ("DEVELOPMENT.md", "action.yml"):
            text = read(name)
            for gone in (DRAFT, DRAFT[1:] + " 0", "**" + DRAFT[1:], LEGAL, "Not " + "published",
                         "not " + "published", "Not in force", "not for sale yet", "No licence is sold under it yet",
                         "OWNER" + "/REPO", "working " + "name", "LOCAL " + "BUILD", "Local " + "build",
                         "provisional"):
                self.assertNotIn(gone, text, "%s: %s" % (name, gone))

    def test_banners_published(self):
        """T-10: each document's banner states the published version and date; the legal documents keep the
        disclosure that they are not legal advice and were not reviewed by a lawyer."""
        repo = "<https://github.com/NagaYu/flagparity-action>"
        self.assertIn("FlagParity Action v1, published 2026-12-07 at %s." % repo, self.banner("README.md"))
        self.assertIn("Nothing here is legal advice.", self.banner("README.md"))
        self.assertIn("FlagParity Action v1, 2026-12-07** (%s)." % repo, self.banner("THIRD_PARTY.md"))
        for name, version in (("EULA.md", "**Version 1.1, 2026-12-11.**"),
                              ("LICENSE-PAID-TERMS.md", "**Version 1.0, 2026-12-07.**")):
            b = self.banner(name)
            self.assertIn(version, b, name)
            self.assertIn("**not legal advice** and ha", b, name)
            self.assertIn("not been reviewed by a lawyer.", b, name)
        self.assertIn("FlagParity Action v1, published 2026-12-07 at <https://github.com/NagaYu/flagparity-action>.",
                      flat(read("DEVELOPMENT.md")))
        meta = action_meta()
        self.assertEqual(meta["name"], "FlagParity")
        self.assertEqual(read("action.yml").splitlines()[0],
                         "# FlagParity GitHub Action v1, published 2026-12-07 at "
                         "https://github.com/NagaYu/flagparity-action.")

    def test_applicability_t10(self):
        """T-10: the EULA and the paid terms apply to the public repository from its first release v1. A return
        to the old "not in force" sentences, or a missing repository name or release, fails here."""
        repo = "<https://github.com/NagaYu/flagparity-action>"
        self.assertIn("This agreement applies to the FlagParity Action published at %s, from its first release, "
                      "`v1` (2026-12-07)." % repo, self.banner("EULA.md"))
        self.assertIn("These terms apply to paid licences for the FlagParity Action published at %s, from its "
                      "first release, `v1` (2026-12-07)." % repo, self.banner("LICENSE-PAID-TERMS.md"))
        t, e = flat(self.terms), flat(self.eula)
        self.assertIn("Version: 1.0, 2026-12-07. The version shown at checkout is the one that applies (§15.1).", t)
        self.assertIn('This agreement covers use of the FlagParity GitHub Action (%s, "the Action")' % repo, e)
        self.assertIn("major version 1 (`v1.x` releases) published at %s, including" % repo, t)
        for old in ("Not in force", "the Action is not " + "published", "No licence is sold under it yet",
                    "name and repository, J-20", "version identifier and date of the terms"):
            self.assertNotIn(old, t)
            self.assertNotIn(old, e)
        # the README's examples use the public repository
        self.assertEqual(self.readme.count("uses: NagaYu/flagparity-action@v1"), 4)

    def test_disclosures_kept(self):
        """T-10: markers whose text is a true statement of something not checked were turned into plain
        sentences, not deleted (J-19, L-2, U-3). The code-scanning sentences were measured later (J-81, BZ-21/22)."""
        r, t, th = flat(self.readme), flat(self.terms), flat(self.third)
        self.assertIn("Whether these PyYAML `.py` files are byte-identical to the PyPI sdist and the other 6.0.3 "
                      "wheels has not been checked.", th)
        self.assertIn('("Competing Use") has not been assessed.', th)
        self.assertIn("or carries any other obligation from those licences, has not been assessed.", t)
        self.assertIn("Whether the merchant of record revokes the key itself on a refund has not been verified.", t)
        # J-81 (BZ-21, BZ-22): measured; the "not measured" sentences are gone
        self.assertNotIn("has not been measured", r)
        self.assertNotIn("will be measured after release", r)
        self.assertIn("Each result became one alert, at the file and line given in the SARIF file, and the Windows "
                      "results got the same paths as the Linux ones", r)
        self.assertIn("through GitHub's REST API, not through `upload-sarif`", r)
        self.assertNotIn("The Action is not listed on GitHub Marketplace.", r)
        self.assertIn("The Action is listed on GitHub Marketplace.", flat(self.eula))

    def test_banner_j55_after_t9(self):
        """J-55 (BZ-14): the README banner no longer says any non-empty key gives PAID_UNVERIFIED; it says the
        identifiers were set and a key Polar does not find does not open paid features."""
        banner = self.banner("README.md")
        self.assertNotIn("any non-empty key", banner)
        self.assertNotIn("without a real check", banner)
        self.assertIn("were set on 2026-11-30, so a key", banner)
        self.assertIn("does not find for FlagParity's organization and benefit does not open paid features", banner)

    def test_rate_limit_note_bz12_bz13(self):
        """BZ-12 / BZ-13: Polar answers a rate limit with 429 (per IP address, about 60 s); the summary calls it
        "did not answer in time"; a Retry-After longer than the time left is not waited for (J-78)."""
        r = flat(self.readme)
        self.assertIn("answers that it is limiting requests (HTTP 429)", r)
        self.assertIn('"no answer in time" (also shown for a rate limit)', r)
        self.assertEqual(render.unverified_text({"unverified_cause": "no_answer"}),
                         "the licence service did not answer in time")
        self.assertIn("Polar limits verification requests per IP address", r)
        self.assertEqual(LV.TOTAL_BUDGET_S, 30)

    def test_bz7_decisions(self):
        """J-69 to J-74 (BZ-7): the owner's decisions are written in, the legal-review markers stay (including
        §14). T-10: the merchant of record is Polar; the legal-review markers are gone."""
        r, t, e = flat(self.readme), flat(self.terms), flat(self.eula)
        for doc in (r, t, e):
            self.assertNotIn(DRAFT + ": owner decision", doc)
        portfolio = "https://nagayu-portfolio.nagayu.workers.dev/en"
        self.assertIn("This includes commercial use", e)                                    # J-69
        self.assertIn("Commercial use of the free tier is allowed", r)
        self.assertIn("named by you at checkout by its GitHub account name", t)            # J-70
        self.assertIn("does not apply during a Term already purchased", t)                 # J-71
        self.assertIn("at least 30 days in advance", t)
        law = section(self.terms, "14. Governing law and venue")                           # J-72
        self.assertIn("governed by the laws of Japan", law)
        self.assertIn("courts of Japan", law)
        self.assertIn("The English text is binding", law)
        self.assertNotIn("[" + LEGAL, law)
        for doc in (r, t, e):                                       # J-73 (sales start, BZ-23: test_sales_start)
            self.assertNotIn(portfolio, doc)
            self.assertIn("<%s>" % SUPPORT_EMAIL, doc)
        self.assertIn("US$240 per GitHub account for 12 months", r)                        # J-74
        self.assertIn("Taxes are calculated and shown by the merchant of record", r)
        self.assertIn("The merchant of record is Polar.", r)
        self.assertIn("(Polar), which is the seller of record for the purchase.", t)

    def test_sales_start(self):
        """Sales start (BZ-23, 2026-12-07): the README's price paragraph gives the Polar checkout link, no document
        says that sales have not started, and the support contact is the e-mail address of J-73 in the README's
        "Limits", EULA §8 and the paid terms §7.3 (the portfolio page was the contact only until sales started)."""
        r = flat(self.readme)
        price = flat(self.readme[self.readme.index("\nPrice: "):self.readme.index("\n## Quick start")])
        self.assertIn("The merchant of record is Polar. Buy a licence: <%s>" % CHECKOUT_URL, price)
        self.assertEqual(r.count(CHECKOUT_URL), 1)
        self.assertRegex(CHECKOUT_URL, r"^https://buy\.polar\.sh/polar_cl_[A-Za-z0-9]+$")
        for name in DOCS + ("DEVELOPMENT.md", "action.yml"):
            text = flat(read(name))
            for gone in ("Sales have not started", "not started yet", "will be given here when they start",
                         "when sales start", "Until sales", "until sales", "purchase link will be given",
                         "will be provided when", "nagayu-portfolio"):
                self.assertNotIn(gone, text, "%s: %s" % (name, gone))
        limits = flat(section(self.readme, "Limits"))
        self.assertIn("(`LICENSE-PAID-TERMS.md` §7). The support e-mail address is <%s> (the GitHub Marketplace "
                      "listing page gives the same contact)." % SUPPORT_EMAIL, limits)
        self.assertEqual(flat(section(self.eula, "8. Contact")).strip(),
                         "Contact us at the support e-mail address <%s>." % SUPPORT_EMAIL)
        fixes = flat(section(self.terms, "7. Fixes"))
        self.assertIn("7.3 Reports go to the support e-mail address <%s>. If the Action is listed on GitHub "
                      "Marketplace, the listing page gives the same contact." % SUPPORT_EMAIL, fixes)
        for doc in (r, flat(self.eula), flat(self.terms)):
            self.assertEqual(doc.count(SUPPORT_EMAIL), 1)

    def test_j75_j76_claims(self):
        """J-75 and J-76 (BZ-8): the README describes the argument file and the input-error cap, and the code does
        that (the runs are in test_j75_j76.py)."""
        r = flat(self.readme)
        self.assertNotIn("J-75", self.readme)
        self.assertNotIn("J-76", self.readme)
        self.assertNotIn("fits only a few hundred files", r)
        self.assertNotIn("the summary is not yet kept under it", r)
        # J-75: the file list is in a file in the work directory; the command line is short and fixed
        self.assertIn("The file list is not put on the detector's command line.", r)
        self.assertIn("written to a file in the Action's work directory under `$RUNNER_TEMP`", r)
        self.assertIn("started with a short, fixed command line that reads them", r)
        self.assertIn("The detector gets the same arguments as `python3 -m flagparity check FILE... --root "
                      "WORKSPACE`, and the file is removed when it ends.", r)
        few = detect.launch_command("py", "/w/" + detect.ARGS_FILE)
        many = ["d%d/%s.json" % (i, "x" * 200) for i in range(5000)]
        self.assertEqual(len(few), 6)
        self.assertNotIn("x" * 200, " ".join(few))
        self.assertEqual(detect.detector_args(many, "/ws", "/w/v.json"),
                         detect.command("py", many, "/ws", "/w/v.json")[5:])
        self.assertEqual(detect.command("py", [], "/ws", "o")[:5], ["py", "-E", "-s", "-m", "flagparity"])
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            self.assertIn('work="$(mktemp -d "${RUNNER_TEMP:?}/flagparity.XXXXXXXX")"', fh.read())
        # BZ-17 / BZ-19: measured on GitHub's three hosted runners. J-81 (BZ-22): the SARIF file, the JUnit file
        # and the annotations use `/` on every runner (render.out_path, tests/test_j81.py); the verdict JSON does not
        self.assertNotIn(DRAFT + ": runner operating systems.", r)
        self.assertIn("Tested on GitHub's hosted runners `ubuntu-latest`, `windows-latest` and `macos-latest`", r)
        self.assertIn("own code runs in Python's UTF-8 mode", r)
        self.assertNotIn("(J-81, open)", r)
        self.assertIn("The SARIF file, the JUnit file and the annotations use `/` on every runner", r)
        self.assertIn("the verdict JSON uses the backslash as the path separator and has CRLF line endings (it is "
                      "the detector's output, byte for byte)", r)
        self.assertEqual(render.out_path("a/b.json"), "a/b.json")
        # J-76: first 20 input errors and a count, in the summary and as annotations; all in scan-manifest.json
        self.assertEqual(render.LIST_LIMIT, 20)
        self.assertIn("listed in the summary up to the first 20, then a count; each of those 20 gets an annotation, "
                      "and one more annotation gives the count. All of them are in `scan-manifest.json` "
                      "(`input_errors`, paid). The exit code does not depend on this (paid: 2).", r)
        self.assertIn("paid: up to 20, then a count", r)        # J-13, the same limit
        sel = {"files": [], "input_errors": [{"entry": "e%02d" % i, "reason": "not found"} for i in range(25)],
               "on_licence_loss": "free", "on_error": "warn", "config_errors": []}
        shown, more = render.input_errors_left_out(sel)
        self.assertEqual((len(shown), more), (20, 5))
        self.assertEqual(len(outputs.scan_manifest(sel)["input_errors"]), 25)
        self.assertEqual(outputs.exit_code("paid", "PAID_VERIFIED", sel, [], []), 2)

    def test_inputs_table_is_action_yml(self):
        rows = table_rows(section(self.readme, "Inputs"))
        inputs = action_meta()["inputs"]
        self.assertEqual(set(rows), set(inputs))
        for name, cells in rows.items():
            default = inputs[name].get("default", "")
            shown = cells[1]
            self.assertEqual(shown, "empty" if default == "" else "`%s`" % default, name)
        self.assertEqual(str(selection.DEFAULT_MAX_FILES), inputs["max-files"]["default"])
        self.assertEqual(str(selection.DEFAULT_MAX_FILE_BYTES), inputs["max-file-bytes"]["default"])

    def test_outputs_table_is_action_yml(self):
        rows = table_rows(section(self.readme, "Outputs"))
        self.assertEqual(set(rows), set(action_meta()["outputs"]))
        self.assertEqual({n for n, c in rows.items() if c[0] == "both"}, {"licence-state"})

    def test_states_table_is_licence_state(self):
        rows = table_rows(section(self.readme, "Licence states"))
        self.assertEqual(list(rows), list(LS.FREE_STATES) + ["PAID_VERIFIED", "PAID_CACHED", "PAID_EXPIRY_GRACE",
                                                             "PAID_UNVERIFIED"])
        self.assertEqual(set(rows), set(LS.STATES))
        for st, cells in rows.items():
            self.assertEqual(cells[0], "free" if st in LS.FREE_STATES else "paid", st)
        # the free-tier reasons in the table are the ones render prints
        self.assertIn("not found, revoked or disabled", rows["FREE_INVALID"][1])
        self.assertIn("was not found, was revoked or was disabled", render.FREE_REASON["FREE_INVALID"])

    def test_numbers(self):
        r, t = flat(self.readme), flat(self.terms)
        self.assertEqual(selection.FREE_FILE_LIMIT, 3)
        self.assertIn("the first **3** in sorted order", r)
        self.assertEqual(render.FREE_ANNOTATION_LIMIT, 10)
        self.assertIn("at most **10** detection annotations", r)
        self.assertEqual((LS.GRACE_DAYS, LS.NOTICE_DAYS, L.FRESH), (14, 30, _dt.timedelta(hours=24)))
        self.assertIn("14-day grace period", r)
        self.assertIn("14-day grace period", t)
        self.assertIn("less than 24 hours old", r)
        self.assertIn("24-hour use of a cached verification result", t)
        self.assertIn("From 30 days before the expiry date", r)
        self.assertEqual((LV.MAX_ATTEMPTS, LV.TOTAL_BUDGET_S), (3, 30.0))
        self.assertIn("At most 3 requests are made, within 30 seconds in all", r)
        dirs = ["`%s`" % d for d in selection.DEFAULT_EXCLUDED_DIRS]
        self.assertIn("directories named %s or %s at any depth" % (", ".join(dirs[:-1]), dirs[-1]), r)
        self.assertEqual(selection.SCAN_EXTENSIONS, (".json", ".yml", ".yaml"))
        self.assertIn("ends in `.json`, `.yml` or `.yaml` (any case)", r)
        self.assertEqual(render.SUMMARY_LIMIT_BYTES, 1000000)
        self.assertIn("under 1,000,000 bytes", r)
        self.assertEqual((outputs.SARIF_MAX_RESULTS, outputs.SARIF_MAX_BYTES), (25000, 10000000))
        self.assertIn("25,000 results, 10 MB", r)
        for name in (outputs.VERDICT_NAME, outputs.MANIFEST_NAME, outputs.SARIF_NAME, outputs.JUNIT_NAME):
            self.assertIn("`%s`" % name, r)
        self.assertIn("`$RUNNER_TEMP/flagparity-out`", r)
        self.assertEqual(outputs.resolve_out_dir("", "/ws", "/rt"), os.path.join("/rt", "flagparity-out"))
        self.assertIn("`%s`" % L.CACHE_PREFIX, r)
        self.assertIn("`%s`" % L.CACHE_PREFIX, t)
        self.assertIn("first 8 hex digits", r)
        self.assertIn("first 8 hex digits", t)
        self.assertEqual(sorted(outputs.RULE_ID.values()), sorted("FP-" + c for c in ("F1", "F2", "F3", "F4", "F5", "F7")))
        self.assertEqual(outputs.FINGERPRINT_KEY, "flagparityFinding/v1")

    def test_pins_and_python(self):
        steps = action_meta()["runs"]["steps"]
        uses = {s["uses"].split("@")[0]: s["uses"].split("@")[1] for s in steps if "uses" in s}
        py = [s for s in steps if s.get("id") == "py"][0]["with"]
        self.assertEqual(py["python-version"], "3.12")
        self.assertIs(py["update-environment"], False)
        self.assertIn("installs Python 3.12 with `actions/setup-python` (without changing `PATH`", flat(self.readme))
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            raw = fh.read()
        for action, rel in (("actions/setup-python", "v7.1.0"), ("actions/cache/restore", "v6.1.0"),
                            ("actions/cache/save", "v6.1.0")):
            self.assertIn("%s@%s  # %s" % (action, uses[action], rel), raw)
            self.assertIn("`%s`" % uses[action], self.third)
            self.assertIn(rel, self.third)

    def test_third_party_bundle(self):
        with open(os.path.join(ACTION, "vendor", "MANIFEST.sha256"), encoding="utf-8") as fh:
            names = [ln.split("  ", 1)[1] for ln in fh.read().splitlines() if ln.strip()]
        yaml_py = [n for n in names if n.startswith("yaml/") and n.endswith(".py")]
        detector = [n for n in names if n.startswith("flagparity/") or n.startswith("vectors/")]
        self.assertIn("(%d `.py` files)" % len(yaml_py), self.third)
        self.assertIn("(%d files;" % len(detector), self.third)
        self.assertNotIn("yaml/_yaml", " ".join(names))
        with open(os.path.join(ACTION, "vendor", "yaml", "__init__.py"), encoding="utf-8") as fh:
            self.assertIn("__version__ = '6.0.3'", fh.read())
        with open(os.path.join(ACTION, "vendor", "yaml", "LICENSE"), encoding="utf-8") as fh:
            lic = fh.read()
        for line in ("Copyright (c) 2017-2021 Ingy döt Net", "Copyright (c) 2006-2016 Kirill Simonov"):
            self.assertIn(line, lic)
            self.assertIn(line, self.third)

    def test_exit_code_table(self):
        """README "Exit codes" and "Licence states": every row against outputs.exit_code."""
        def sel(**kw):
            d = {"on_licence_loss": "free", "on_error": "warn", "input_errors": [], "config_errors": []}
            d.update(kw)
            return d
        gate_hit = [("f", {}, "F1", "detected")]
        err = [{"step": "detect", "message": "x"}]
        for st in LS.FREE_STATES:  # free: always 0, also with a gate hit, input errors and on-error: fail
            self.assertEqual(outputs.exit_code("free", st, sel(input_errors=[1], on_error="fail"), err, gate_hit), 0)
        for st, code in (("FREE_INVALID", 1), ("FREE_EXPIRED", 1), ("FREE_NO_KEY", 0)):
            self.assertEqual(outputs.exit_code("free", st, sel(on_licence_loss="fail"), [], None), code, st)
        for st in ("PAID_UNVERIFIED", "PAID_EXPIRY_GRACE"):  # on-licence-loss does not apply to paid states
            self.assertEqual(outputs.exit_code("paid", st, sel(on_licence_loss="fail"), [], []), 0, st)
        P = "PAID_VERIFIED"
        self.assertEqual(outputs.exit_code("paid", P, sel(), [], []), 0)                       # nothing in fail-on
        self.assertEqual(outputs.exit_code("paid", P, sel(), [], gate_hit), 1)                 # gate
        self.assertEqual(outputs.exit_code("paid", P, sel(input_errors=[1]), [], gate_hit), 2)  # input error wins
        self.assertEqual(outputs.exit_code("paid", P, sel(config_errors=["x"]), [], []), 2)
        self.assertEqual(outputs.exit_code("paid", P, sel(on_error="fail"), err, None), 2)      # internal, fail
        self.assertEqual(outputs.exit_code("paid", P, sel(), err, None), 0)                     # internal, warn
        self.assertEqual(outputs.exit_code("paid", P, sel(), err, gate_hit), 1)                 # warn + verdict
        self.assertEqual(outputs.LOST_STATES, ("FREE_INVALID", "FREE_EXPIRED"))
        r = flat(self.readme)
        self.assertIn("exit 1 for `FREE_INVALID` and `FREE_EXPIRED`; `FREE_NO_KEY` still exits 0", r)

    def test_free_tier_ignored_inputs(self):
        """README: in the free tier, these inputs are ignored with a warning (selection.select, free mode)."""
        r = flat(self.readme)
        claim = ("inputs that belong to the paid tier (`scan`, `include`, `exclude`, globs in `files`, `fail-on`, "
                 "`fail-on-not-judgeable`, `out-dir`, `on-error: fail`) are ignored with a warning")
        self.assertIn(claim, r)
        doc = selection.select("free", WS, {"files": "flags/*.json\nflags/flagd-0003.json", "scan": "repo",
                                            "include": "a/**", "exclude": "b/**", "fail_on": "F1",
                                            "fail_on_not_judgeable": "true", "out_dir": "out", "on_error": "fail"})
        w = " ".join(doc["warnings"] + [selection.glob_ignored(g) for g in doc["ignored_globs"]])
        for name in ("`scan`", "`include`", "`exclude`", "glob 'flags/*.json'", "`fail-on`", "`fail-on-not-judgeable`",
                     "`out-dir`", "`on-error: fail`"):
            self.assertIn(name, w)
        self.assertEqual(doc["files"], ["flags/flagd-0003.json"])
        self.assertEqual((doc["fail_on"], doc["out_dir"], doc["config_errors"]), ([], None, []))
        # invalid paths do not count toward the 3 (J-4); duplicates removed; sorted
        doc = selection.select("free", WS, {"files": "missing.json\n../x.json\n" + "\n".join(TA.FIVE + TA.FIVE[:1])})
        self.assertEqual(doc["files"], sorted(TA.FIVE)[:3])
        self.assertEqual((doc["not_checked_free_limit"], len(doc["input_errors"])), (2, 2))

    def test_glob_grammar(self):
        g = selection.glob_regex
        self.assertTrue(g("flags/*.json").match("flags/a.json"))
        self.assertFalse(g("flags/*.json").match("flags/x/a.json"))       # * does not cross /
        self.assertFalse(g("flags/?.json").match("flags/ab.json"))
        self.assertTrue(g("**/a.json").match("a.json"))                    # **/ = zero or more directories
        self.assertTrue(g("**/a.json").match("x/y/a.json"))
        self.assertTrue(g("f/[ab].json").match("f/a.json"))
        self.assertFalse(g("f/[!ab].json").match("f/a.json"))              # [!...] negation
        self.assertTrue(g("./f/a.json").match("f/a.json"))                 # leading ./ ignored
        self.assertFalse(g("a.json").match("x/a.json"))                    # the whole path must match
        self.assertIn("`**/` matches zero or more directories", flat(self.readme))

    def test_paid_selection_claims(self):
        """README "Choosing files", paid: globs reach default-excluded directories, include lifts the default
        exclusions, exclude does not touch explicit paths, max-files also limits explicit paths."""
        doc = selection.select("paid", WS, {"files": "node_modules/**/*.json"})
        self.assertEqual(doc["files"], ["node_modules/somepkg/flagd-0264.json"])
        doc = selection.select("paid", WS, {"scan": "repo"})
        self.assertNotIn("node_modules/somepkg/flagd-0264.json", doc["files"])
        doc = selection.select("paid", WS, {"scan": "repo", "include": "node_modules/**"})
        self.assertEqual(doc["files"], ["node_modules/somepkg/flagd-0264.json"])
        doc = selection.select("paid", WS, {"files": "flags/flagd-0003.json", "exclude": "flags/**"})
        self.assertEqual(doc["files"], ["flags/flagd-0003.json"])
        doc = selection.select("paid", WS, {"files": "\n".join(TA.FIVE), "max_files": "2"})
        self.assertEqual((doc["files"], len(doc["skipped"])), (sorted(TA.FIVE)[:2], 3))
        self.assertEqual({s["reason"] for s in doc["skipped"]}, {"limit"})

    def test_what_is_sent(self):
        """README / terms §9.2: exactly key, organisation id and benefit id, User-Agent flagparity-action; only
        status, benefit_id and expires_at are read from the answer."""
        sent = {}

        class Capture(polar.PolarAdapter):
            def _exchange(self, ep, body, timeout):
                sent["body"] = json.loads(body.decode("utf-8"))
                return "timeout"
        Capture(polar.PRODUCTION).validate(LV.Request("k-123", {"organization_id": H.ORG, "benefit_id": H.BENEFIT}, 5.0))
        self.assertEqual(set(sent["body"]), {"key", "organization_id", "benefit_id"})
        self.assertEqual(polar.USER_AGENT, "flagparity-action")
        with open(os.path.join(ACTION, "wrapper", "polar.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('"User-Agent": USER_AGENT})', src)
        r, t = flat(self.readme), flat(self.terms)
        self.assertIn("the key, the seller's organisation identifier and the product's benefit identifier", r)
        self.assertIn("the key, our seller identifier and the product's benefit identifier", t)
        self.assertIn("only the key's status, its benefit identifier and its expiry date are read", r)
        self.assertIn("only the key's status, benefit identifier and expiry date are read", t)

    def test_cache_record_fields(self):
        """README "What is cached" names every field of the cache record, and nothing else is in it."""
        phrases = {"schema": None, "key_hash": "a SHA-256 hash of the provider, seller identifier and key",
                   "provider": "the provider name", "state": "the state", "outcome": "the last answer (`VALID` or `INVALID`)",
                   "checked_at": "when it was checked", "last_valid_at": "when the key was last valid",
                   "expires_at": "the expiry date"}
        self.assertEqual(set(phrases), set(L._RECORD_FIELDS))
        block = flat(section(self.readme, "The licence key, the network and the cache"))
        for f, p in phrases.items():
            if p:
                self.assertIn(p, block, f)
        rec = L._record("0" * 64, "polar", "PAID_VERIFIED", "VALID", _dt.datetime(2026, 1, 1, tzinfo=_dt.timezone.utc),
                        None, None)
        self.assertEqual(set(rec), set(L._RECORD_FIELDS))
        self.assertEqual(set(LS.FIELDS), {"schema", "state", "expires_at", "key_hash_prefix", "expiry_notice_days",
                                          "unverified_cause"})

    def test_supported_versions_agree(self):
        claim = "flagd up to v0.19.x, Flipt up to v2.14.x, GO Feature Flag up to v1.59.x"
        self.assertIn(claim, flat(self.readme))
        self.assertIn("**flagd up to v0.19.x, Flipt up to v2.14.x and GO Feature Flag up to v1.59.x**", flat(self.terms))

    def test_term_numbers_agree_with_design(self):
        t = flat(self.terms)
        for phrase in ("12 months from the date of purchase", "does not renew automatically",
                       "Within 14 days of the purchase", "limited to the amount you paid for the licence",
                       "One licence covers one Account"):
            self.assertIn(phrase, t)


class T7Runs(unittest.TestCase):
    """Measured: README "Many jobs: verify once, before a matrix" (J-58) and "Without a key ... no network request"."""

    @classmethod
    def tearDownClass(cls):
        H.cleanup()

    def assert_no_key(self, rep, k):
        blob = json.dumps({x: rep[x] for x in ("summary", "stdout", "annotations", "outputs", "step_outputs",
                                                 "steps", "cache_events")})
        self.assertNotIn(k, blob)
        self.assertNotIn(H.SENTINEL, blob)

    def test_prejob_then_matrix(self):
        srv = H.server()
        args = H.scenario("paid-verified")
        k = args["licence_key"]
        n0 = srv.count(k)  # the fake server is shared with the other modules, which use the same scenario key
        # job 1: no files -- only the licence is checked and cached
        first = TA.run_local.run(WS, TA.action_python(), {}, **args)
        self.assertEqual(first["outputs"]["licence-state"], "PAID_VERIFIED")
        self.assertEqual((first["exit_code"], first["outputs"]["gate"]), (0, "pass"))
        self.assertEqual(srv.count(k) - n0, 1)
        saves = [e for e in first["cache_events"] if e["op"] == "save"]
        self.assertEqual([e["saved"] for e in saves], [True])
        self.assert_no_key(first, k)
        # jobs 2..5 at once, after it (needs:): every one is served from the cache, no request
        files = ["flags/flagd-0003.json", "flags/flipt-0077.yaml", "flags/goff-0191.yaml", "flags/flagd-0372.json"]
        reps, errs = [None] * len(files), []

        def one(i):
            try:
                reps[i] = TA.run_local.run(WS, TA.action_python(), {"files": files[i]}, **args)
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        threads = [threading.Thread(target=one, args=(i,)) for i in range(len(files))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual([r["outputs"]["licence-state"] for r in reps], ["PAID_CACHED"] * len(files))
        self.assertEqual(srv.count(k) - n0, 1)
        for r in reps:
            self.assertEqual([e["op"] for e in r["cache_events"]], ["restore"])
            self.assertEqual(r["cache_events"][0]["hit"], "true")
            self.assertIn(r["outputs"]["gate"], ("pass", "fail"))
            self.assertEqual(r["exit_code"], 1 if r["outputs"]["gate"] == "fail" else 0)
            self.assert_no_key(r, k)

    def test_no_key_no_request_no_cache(self):
        srv = H.server()
        n = len(srv.requests)
        rep = TA.run_local.run(WS, TA.action_python(), {"files": "flags/flagd-0003.json"}, action_dir=H.action_copy())
        self.assertEqual(rep["outputs"]["licence-state"], "FREE_NO_KEY")
        self.assertEqual(rep["cache_events"], [])
        self.assertEqual(len(srv.requests), n)
        outcome = {s["id"]: s["outcome"] for s in rep["steps"]}
        self.assertEqual((outcome["cache-restore"], outcome["cache-save"]), ("skipped", "skipped"))
        self.assertEqual(rep["exit_code"], 0)


if __name__ == "__main__":
    unittest.main()
