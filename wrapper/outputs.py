"""Paid-tier machine-readable outputs and the gate (BUSINESS-PHASE1-DESIGN.md §3.2, §4.2(4)(5), §4.3, §4.4; T-3).

Everything here is a pure function of
  * the verdict document (flagparity.verdict/v1, the detector's own output),
  * the gate settings and selection record (selection.json: fail-on, fail-on-not-judgeable, files, skipped, ...),
  * for SARIF locations only, the bytes of the checked files, used only when their sha256 equals the one the
    verdict records for that file (otherwise the location falls back to line 1),
and of nothing else: no clock, no network, no licence state, no absolute paths (I-3).

Files written to out-dir:
  verdicts.json       the detector's verdict file, copied byte for byte (I-1)
  scan-manifest.json  flagparity.scan-manifest/v1
  flagparity.sarif    SARIF 2.1.0
  junit.xml           JUnit XML
"""
import hashlib
import json
import os
import re
from urllib.parse import quote
from xml.etree import ElementTree as ET

from . import render

VERDICT_NAME = "verdicts.json"
MANIFEST_NAME = "scan-manifest.json"
SARIF_NAME = "flagparity.sarif"
JUNIT_NAME = "junit.xml"
MANIFEST_SCHEMA = "flagparity.scan-manifest/v1"

GATE_CLASSES = ("F1", "F2", "F3", "F4", "F7")
SARIF_CLASSES = ("F1", "F2", "F3", "F4", "F7", "F5")
RULE_ID = {c: "FP-" + c for c in SARIF_CLASSES}
# full descriptions: the "Finding" column of the published README's "What it checks" table (v1.0)
RULE_TEXT = {
    "F1": "A rule / branch that no context can reach in any modelled engine (an earlier rule captures everything "
          "it matches, or its condition is unsatisfiable)",
    "F2": "An allocation whose declared weights do not mean what they say",
    "F3": "A variant that no reachable rule, positive-weight allocation or default produces, on a flag that has "
          "targeting or an allocation",
    "F4": "Users whose assignment differs between two modelled engine versions / engines",
    "F7": "Configuration the engine loads without error but never evaluates",
    "F5": "Mixed variant value types",
}
SARIF_SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_MAX_RESULTS = 25000      # GitHub code scanning: results per run
SARIF_MAX_BYTES = 10000000     # GitHub: 10 MB per upload (applied here to the uncompressed file, conservatively)
LEVEL_RANK = {"error": 0, "warning": 1, "note": 2}
FINGERPRINT_KEY = "flagparityFinding/v1"


# ------------------------------------------------------------------------------------------------ counting
def identified(verdicts):
    """§4.2(5): only files identified as flag definitions (format not null) go to SARIF, JUnit and the summary."""
    return [f for f in (verdicts or {}).get("files", []) if f.get("format") is not None]


def status_of(fl, cls):
    return (fl.get("classes", {}).get(cls) or {}).get("status")


def gate_items(verdicts, fail_on, fail_on_nj):
    """What fails the gate, in verdict order: (path, flag | None, class | None, kind) with kind 'detected' or
    'not-judgeable'. A flag x class counts when its class is in fail-on and it is detected, or (with
    fail-on-not-judgeable) not-judgeable. With fail-on-not-judgeable, an identified file that is itself
    not-judgeable and has no flag entries also counts (kind 'not-judgeable', flag and class None)."""
    out = []
    for f in identified(verdicts):
        flags = f.get("flags", [])
        if fail_on_nj and f.get("status") == "not-judgeable" and not flags and fail_on:
            out.append((f["path"], None, None, "not-judgeable"))
        for fl in flags:
            for c in GATE_CLASSES:
                if c not in fail_on:
                    continue
                st = status_of(fl, c)
                if st == "detected":
                    out.append((f["path"], fl, c, "detected"))
                elif st == "not-judgeable" and fail_on_nj:
                    out.append((f["path"], fl, c, "not-judgeable"))
    return out


def detected_count(verdicts):
    """Step output `detected-count`: detected flag x class over the gate classes F1, F2, F3, F4, F7 (F5 is
    informational only), in identified files. Equals the number of detection annotations in the paid tier."""
    return sum(1 for f in identified(verdicts) for fl in f.get("flags", []) for c in GATE_CLASSES
               if status_of(fl, c) == "detected")


LOST_STATES = ("FREE_INVALID", "FREE_EXPIRED")  # a key was given and is no longer usable (not FREE_NO_KEY)


def exit_code(mode, state, sel, internal_errors, gate):
    """§4.4 and R-5 / R-7. gate: the gate_items list, or None when it could not be evaluated.
      free: 0 -- except `on-licence-loss: fail` with a lost licence (FREE_INVALID, FREE_EXPIRED): 1 (§2.6)
      paid: 2 input error (a `files` entry that cannot be checked, an invalid input value, an unusable out-dir)
            2 internal error with `on-error: fail`
            1 something in fail-on (gate)
            0 otherwise (including an internal error with `on-error: warn`)"""
    if mode == "free":
        return 1 if (sel.get("on_licence_loss") == "fail" and state in LOST_STATES) else 0
    if sel.get("input_errors") or sel.get("config_errors"):
        return 2
    if internal_errors and sel.get("on_error") == "fail":
        return 2
    if gate:
        return 1
    return 0


# ------------------------------------------------------------------------------------------------ manifest
def scan_manifest(sel):
    """flagparity.scan-manifest/v1 from the selection record. `found` = `selected` + `skipped` (every candidate the
    inputs named or the scan found); files under the default-excluded directories are not candidates and are not
    listed one by one (`default_excluded_dirs` says which directories applied)."""
    files = list(sel.get("files", []))
    skipped = [{"path": s["path"], "reason": s["reason"]} for s in sel.get("skipped", [])]
    input_errors = [{"entry": e["entry"], "reason": e["reason"]} for e in sel.get("input_errors", [])]
    reasons = {}
    for s in skipped:
        reasons[s["reason"]] = reasons.get(s["reason"], 0) + 1
    inp = sel.get("inputs", {})
    return {
        "schema": MANIFEST_SCHEMA,
        "scan": sel.get("scan"),
        "inputs": {"files": list(inp.get("files", [])), "include": list(inp.get("include", [])),
                   "exclude": list(inp.get("exclude", [])), "max_files": sel.get("max_files"),
                   "max_file_bytes": sel.get("max_file_bytes")},
        "default_excluded_dirs": list(sel.get("default_excluded_dirs", [])),
        "counts": {"found": len(files) + len(skipped), "selected": len(files), "skipped": len(skipped),
                   "skipped_by_reason": dict(sorted(reasons.items())), "input_errors": len(input_errors)},
        "selected": files,
        "skipped": skipped,
        "input_errors": input_errors,
    }


# ------------------------------------------------------------------------------------------------ SARIF
_KEY_CHAR = re.compile(r"[A-Za-z0-9_.\-]")


def key_line(text, key):
    """§4.3: the first line (1-based) where the flag key appears as a whole token (the characters around it are
    not letters, digits, `_`, `.` or `-`), or None."""
    if not key:
        return None
    for n, line in enumerate(text.split("\n"), 1):
        start = 0
        while True:
            i = line.find(key, start)
            if i < 0:
                break
            before = line[i - 1] if i > 0 else ""
            after = line[i + len(key)] if i + len(key) < len(line) else ""
            if not (before and _KEY_CHAR.match(before)) and not (after and _KEY_CHAR.match(after)):
                return n
            start = i + 1
    return None


def _file_text(ws, f):
    """The file's text if its bytes still have the sha256 the verdict records, else None."""
    if not ws:
        return None
    p = os.path.join(ws, *render.out_path(f["path"]).split("/"))
    try:
        if os.path.islink(p):
            return None
        with open(p, "rb") as fh:
            b = fh.read()
    except OSError:
        return None
    if hashlib.sha256(b).hexdigest() != f.get("sha256"):
        return None
    return b.decode("utf-8", "replace")


def _message(fl, cls, v):
    parts = []
    for head, det in render.finding_lines(cls, v):
        parts.append(head + ((" — " + det) if det else ""))
    return "flag %r: %s" % (fl["flag"], " | ".join(parts))


def _fingerprint(path, fl, cls, v):
    rules = [fd["rule"] for fd in v.get("findings", []) if isinstance(fd, dict) and "rule" in fd]
    key = json.dumps([path, fl["flag"], fl.get("location"), cls, rules], sort_keys=True, ensure_ascii=False,
                     separators=(",", ":"))
    # surrogatepass (AA-1): the same bytes as UTF-8 for every other text; a lone surrogate keeps a distinct encoding
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def _uri_bytes(path):
    """The bytes of a path for the SARIF uri (AA-1): UTF-8; a POSIX file name that is not UTF-8 (surrogate escapes)
    gets its own bytes back; any other lone surrogate is encoded as is (surrogatepass)."""
    for errors in ("strict", "surrogateescape", "surrogatepass"):
        try:
            return path.encode("utf-8", errors)
        except UnicodeEncodeError:
            continue
    raise AssertionError("unreachable: surrogatepass encodes every str")


def sarif_level(cls, fail_on):
    if cls == "F5":
        return "note"
    return "error" if cls in fail_on else "warning"


def sarif(verdicts, fail_on, ws=None):
    """SARIF 2.1.0: one rule per class, one result per detected flag x class (F5 included, as `note`)."""
    fail_on = list(fail_on or [])
    rules = []
    for c in SARIF_CLASSES:
        rules.append({"id": RULE_ID[c], "name": "FlagParity" + c,
                      "shortDescription": {"text": "%s: %s" % (c, render.CLASS_TITLE[c])},
                      "fullDescription": {"text": RULE_TEXT[c]},
                      "defaultConfiguration": {"level": "note" if c == "F5" else "warning"},
                      "properties": {"class": c}})
    results = []
    for f in identified(verdicts):
        text = None
        text_loaded = False
        for fl in f.get("flags", []):
            for c in SARIF_CLASSES:
                v = fl.get("classes", {}).get(c)
                if not v or v.get("status") != "detected":
                    continue
                if not text_loaded:
                    text, text_loaded = _file_text(ws, f), True
                line = key_line(text, fl["flag"]) if text is not None else None
                props = {"flag": fl["flag"], "class": c, "location_method": "key-text-search",
                         "location_found": line is not None, "verdict": v}
                if fl.get("location") is not None:
                    props["flag_location"] = fl["location"]
                results.append({
                    "ruleId": RULE_ID[c],
                    "ruleIndex": SARIF_CLASSES.index(c),
                    "level": sarif_level(c, fail_on),
                    "message": {"text": _message(fl, c, v)},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": quote(_uri_bytes(render.out_path(f["path"])), safe="/")},
                        "region": {"startLine": line or 1}}}],
                    "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(render.out_path(f["path"]), fl, c, v)},
                    "properties": props,
                })
    tool = (verdicts or {}).get("tool", {})
    doc = {"$schema": SARIF_SCHEMA_URI, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "FlagParity", "version": str(tool.get("version", "")), "rules": rules}},
        "results": results,
        "properties": {"fail_on": fail_on, "verdict_schema": (verdicts or {}).get("schema"),
                       "truncated": {"dropped": 0}},
    }]}
    return _cap_sarif(doc)


def dumps_sarif(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def _utf8(text):
    """The bytes a text file of out-dir gets (AA-1: a lone surrogate, only ever inside a JSON string here, is written
    as its JSON escape)."""
    return text.encode("utf-8", "backslashreplace")


def _cap_sarif(doc):
    """§4.3: over GitHub's limits, keep the heaviest results (error, then warning, then note; verdict order inside a
    level) and record how many were dropped."""
    run = doc["runs"][0]
    res = run["results"]
    if len(res) <= SARIF_MAX_RESULTS and len(_utf8(dumps_sarif(doc))) <= SARIF_MAX_BYTES:
        return doc
    order = sorted(range(len(res)), key=lambda i: (LEVEL_RANK[res[i]["level"]], i))

    def build(n):
        keep = sorted(order[:n])
        run2 = dict(run, results=[res[i] for i in keep],
                    properties=dict(run["properties"], truncated={
                        "dropped": len(res) - n,
                        "reason": "GitHub code scanning limits (%d results, %d bytes)" % (SARIF_MAX_RESULTS,
                                                                                         SARIF_MAX_BYTES)}))
        return dict(doc, runs=[run2])

    lo, hi = 0, min(len(res), SARIF_MAX_RESULTS)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(_utf8(dumps_sarif(build(mid)))) <= SARIF_MAX_BYTES:
            lo = mid
        else:
            hi = mid - 1
    return build(lo)


# ------------------------------------------------------------------------------------------------ JUnit
_XML_BAD = re.compile("[^\u0009\u000a\u000d -퟿-�\U00010000-\U0010ffff]")


def _x(s):
    """Text from the customer's files made safe for XML 1.0 (characters XML cannot carry become U+FFFD)."""
    return _XML_BAD.sub("�", str(s))


def _case_name(fl, cls):
    name = "%s · %s %s" % (fl["flag"], cls, render.CLASS_TITLE[cls])
    loc = fl.get("location")
    if loc:
        name += " (%s)" % ", ".join("%s %s" % (k, loc[k]) for k in sorted(loc))
    return name


def junit_counts(verdicts, fail_on, fail_on_nj):
    """(tests, failures, skipped) the JUnit file has, computed from the verdict and the gate settings alone."""
    tests = failures = skipped = 0
    for f in identified(verdicts):
        flags = f.get("flags", [])
        if not flags and f.get("status") == "not-judgeable":
            tests += 1
            if fail_on_nj and fail_on:
                failures += 1
            else:
                skipped += 1
        for fl in flags:
            for c in GATE_CLASSES:
                st = status_of(fl, c)
                tests += 1
                if (st == "detected" and c in fail_on) or (st == "not-judgeable" and fail_on_nj and c in fail_on):
                    failures += 1
                elif st in ("not-applicable", "not-judgeable") or st is None:
                    skipped += 1
    return tests, failures, skipped


def junit(verdicts, fail_on, fail_on_nj):
    """JUnit XML: a testsuite per identified file, a testcase per flag x gate class (F1, F2, F3, F4, F7).
    detected in fail-on -> <failure>; detected outside fail-on -> passes, with the finding in <system-out>;
    not-applicable / not-judgeable -> <skipped> with the reason (not-judgeable in fail-on with
    fail-on-not-judgeable -> <failure>, so that the file agrees with the gate); clean -> passes.
    An identified file that is itself not-judgeable with no flag entries gets one testcase `(file)`.
    No timestamps or durations: the output is a function of the verdict and the gate settings."""
    fail_on = list(fail_on or [])
    root = ET.Element("testsuites", {"name": "FlagParity"})
    t_all = f_all = s_all = 0
    for f in identified(verdicts):
        suite = ET.SubElement(root, "testsuite", {"name": _x(render.out_path(f["path"]))})
        props = ET.SubElement(suite, "properties")
        ET.SubElement(props, "property", {"name": "format", "value": _x(f["format"])})
        ET.SubElement(props, "property", {"name": "file_status", "value": _x(f.get("status"))})
        t = fl_ = s = 0
        flags = f.get("flags", [])
        if not flags and f.get("status") == "not-judgeable":
            tc = ET.SubElement(suite, "testcase", {"classname": _x(render.out_path(f["path"])), "name": "(file)"})
            t += 1
            reason = _x(f.get("reason", ""))
            if fail_on_nj and fail_on:
                e = ET.SubElement(tc, "failure", {"type": "not-judgeable", "message": "file not judgeable: " + reason})
                e.text = reason
                fl_ += 1
            else:
                ET.SubElement(tc, "skipped", {"message": "file not judgeable: " + reason})
                s += 1
        for fl in flags:
            for c in GATE_CLASSES:
                v = fl.get("classes", {}).get(c) or {}
                st = v.get("status")
                tc = ET.SubElement(suite, "testcase", {"classname": _x(render.out_path(f["path"])),
                                                       "name": _x(_case_name(fl, c))})
                t += 1
                if st == "detected":
                    lines = render.finding_lines(c, v)
                    body = "\n".join(h + (("\n  " + d) if d else "") for h, d in lines)
                    if c in fail_on:
                        e = ET.SubElement(tc, "failure", {"type": RULE_ID[c], "message": _x(lines[0][0])})
                        e.text = _x(body)
                        fl_ += 1
                    else:
                        so = ET.SubElement(tc, "system-out")
                        so.text = _x("detected (%s is not in fail-on):\n%s" % (c, body))
                elif st == "not-judgeable" and fail_on_nj and c in fail_on:
                    e = ET.SubElement(tc, "failure", {"type": "not-judgeable",
                                                      "message": _x("not judgeable: " + v.get("reason", ""))})
                    e.text = _x(v.get("reason", ""))
                    fl_ += 1
                elif st in ("not-applicable", "not-judgeable"):
                    ET.SubElement(tc, "skipped", {"message": _x("%s: %s" % (st, v.get("reason", "")))})
                    s += 1
                elif st is None:
                    ET.SubElement(tc, "skipped", {"message": "no verdict for this class"})
                    s += 1
        suite.set("tests", str(t))
        suite.set("failures", str(fl_))
        suite.set("errors", "0")
        suite.set("skipped", str(s))
        t_all, f_all, s_all = t_all + t, f_all + fl_, s_all + s
    root.set("tests", str(t_all))
    root.set("failures", str(f_all))
    root.set("errors", "0")
    root.set("skipped", str(s_all))
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


# ------------------------------------------------------------------------------------------------ out-dir
def resolve_out_dir(raw, ws, runner_temp):
    """out-dir: empty -> $RUNNER_TEMP/flagparity-out; relative -> under the workspace; absolute -> as given."""
    raw = (raw or "").strip()
    if not raw:
        if not runner_temp:
            raise OSError("RUNNER_TEMP is not set")
        return os.path.join(runner_temp, "flagparity-out")
    if os.path.isabs(raw):
        return os.path.normpath(raw)
    return os.path.normpath(os.path.join(ws, raw))


class OutDirError(OSError):
    """out-dir cannot be used without following a link of the checked-out content (AA-2). An input error."""


def _is_link(p):
    return os.path.islink(p) or (hasattr(os.path, "isjunction") and os.path.isjunction(p))


def check_out_dir(out_dir, ws):
    """AA-2. When out-dir is inside the workspace, the checked-out content must not be able to send the outputs
    elsewhere: out-dir and every directory between the workspace and it must not be a symbolic link (or a Windows
    junction), and once created out-dir must resolve to the same place under the workspace. An out-dir outside the
    workspace (the default, $RUNNER_TEMP/flagparity-out, or an absolute path) is the workflow's own choice."""
    if not ws:
        return
    wsn = os.path.normpath(os.path.abspath(ws))
    od = os.path.normpath(out_dir)
    if not od.startswith(wsn.rstrip(os.sep) + os.sep):
        return
    rel = os.path.relpath(od, wsn)
    cur = wsn
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        if _is_link(cur):
            raise OutDirError("`%s` is a symbolic link (not followed); nothing was written"
                              % os.path.relpath(cur, wsn).replace(os.sep, "/"))
    if os.path.isdir(od):
        want = os.path.join(os.path.realpath(wsn), rel)
        if os.path.normcase(os.path.realpath(od)) != os.path.normcase(want):
            raise OutDirError("`%s` resolves outside the workspace (not followed); nothing was written"
                              % rel.replace(os.sep, "/"))


def _new_file(p):
    """A new file at `p`, opened for writing (fd). Whatever has that name -- a previous run's file, or a link the
    checked-out content put there -- is removed first, never followed (AA-2); O_EXCL refuses anything that appears
    in between. Same permissions as open(p, "w")."""
    try:
        os.remove(p)
    except FileNotFoundError:
        pass
    return os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)


def _write_bytes(p, data):
    """Writes `data` to `p` through a temporary file in the same directory and os.replace: a link at `p` is replaced,
    never written through (AA-2)."""
    tmp = p + ".tmp"
    fd = _new_file(tmp)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return p


def write_all(out_dir, verdict_src, verdicts, sel, ws):
    """Writes the paid outputs. Returns {output name: path or ""}. The verdict, SARIF and JUnit files are
    written only when there is a verdict (an empty SARIF upload would close existing code-scanning alerts).
    Raises OutDirError when out-dir is inside the workspace and reached through a link (AA-2)."""
    check_out_dir(out_dir, ws)
    os.makedirs(out_dir, exist_ok=True)
    check_out_dir(out_dir, ws)
    paths = {"verdict-path": "", "sarif-path": "", "junit-path": "", "scan-manifest-path": ""}

    def put(name, text):
        return _write_bytes(os.path.join(out_dir, name), _utf8(text))

    paths["scan-manifest-path"] = put(MANIFEST_NAME, json.dumps(scan_manifest(sel), indent=1, ensure_ascii=False) + "\n")
    if verdicts is not None and verdict_src and os.path.isfile(verdict_src):
        with open(verdict_src, "rb") as fh:
            data = fh.read()
        paths["verdict-path"] = _write_bytes(os.path.join(out_dir, VERDICT_NAME), data)  # byte for byte (I-1)
        fail_on = sel.get("fail_on") or []
        paths["sarif-path"] = put(SARIF_NAME, dumps_sarif(sarif(verdicts, fail_on, ws)))
        paths["junit-path"] = put(JUNIT_NAME, junit(verdicts, fail_on, bool(sel.get("fail_on_not_judgeable"))))
    else:
        for n in (VERDICT_NAME, SARIF_NAME, JUNIT_NAME):  # never leave a previous run's files behind
            p = os.path.join(out_dir, n)
            if os.path.islink(p) or os.path.isfile(p):
                os.remove(p)  # a link is removed itself, never its target
    return paths
