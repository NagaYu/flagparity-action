"""Step ④ render: job summary and annotations (BUSINESS-PHASE1-DESIGN.md §1.1 ④, §3.2, R-5).

Everything here is derived from the verdict document, the selection (inputs) and the licence-state document;
no clock, no network. Licence-derived text is confined to the banner at the top (I-3).

free: annotations capped at FREE_ANNOTATION_LIMIT (10), always `warning`; no machine-readable output
      (the only step output is `licence-state`); the verdict file is deleted when rendering ends.
paid: annotations uncapped, `error` for classes in fail-on, `warning` otherwise; the gate result and the paths of
      the machine-readable outputs (wrapper/outputs.py, T-3) in the summary and as step outputs.
F5 is informational: shown in the summary, never annotated.
Lists that grow with the inputs are cut to LIST_LIMIT (20) entries and a count: files not identified as flag
definitions (paid; J-13), input errors (both tiers, in the summary and as annotations; J-76) and the free tier's
warnings for globs in `files` (in the summary and as annotations; J-77). The full list of input errors is in
scan-manifest.json (`input_errors`, paid).
"""
import datetime
import json
import os

from . import gh, licence_state, selection

FREE_ANNOTATION_LIMIT = 10
LIST_LIMIT = 20  # unidentified files (paid, J-13), input errors (J-76), ignored globs (free, J-77): first 20, then a count
SUMMARY_LIMIT_BYTES = 1000000  # GitHub: 1 MiB per step (1048576); headroom for what other steps append
DISPLAY_CLASSES = ("F1", "F2", "F3", "F4", "F7", "F5")
ANNOTATED_CLASSES = ("F1", "F2", "F3", "F4", "F7")
CLASS_TITLE = {
    "F1": "unreachable rule",
    "F2": "weights not as declared",
    "F3": "variant never produced",
    "F4": "assignment differs between engine versions",
    "F7": "configured but never evaluated",
    "F5": "mixed variant value types (info)",
}
STATUS_TEXT = {"detected": "**detected**", "clean": "clean", "not-applicable": "n/a", "not-judgeable": "not judgeable"}
FREE_REASON = {"FREE_NO_KEY": "no licence key (or a pull request from a fork, where secrets are not passed)",
               "FREE_INVALID": "the licence key was not found, was revoked or was disabled",
               "FREE_EXPIRED": "the licence has expired"}
PAID_ADDS = ("a gate: fail the job on the classes in `fail-on`",
             "the verdict JSON (`flagparity.verdict/v1`), SARIF 2.1.0 and JUnit XML",
             "more than 3 files, globs and `scan: repo` (whole repository)",
             "annotations without the 10-annotation cap")


def _c(v):
    """Compact text for a JSON value inside a finding."""
    if isinstance(v, str):
        return v
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(", ", ": "))


def _rest(fd, used):
    rest = [(k, fd[k]) for k in sorted(fd) if k not in used]
    return "; ".join("%s: %s" % (k, _c(v)) for k, v in rest)


def finding_lines(cls, v):
    """(headline, details) per finding of one detected flag x class verdict."""
    out = []
    if cls == "F4":
        for a in v.get("allocations", []):
            for pr in a.get("divergent_pairs", []):
                pair = pr.get("pair", ["?", "?"])
                head = "%s: %s vs %s: %s of %s contexts get a different variant (flip rate %s)" % (
                    a.get("allocation"), pair[0], pair[1], pr.get("flips"),
                    _n_contexts(a, pair), pr.get("flip_rate"))
                det = []
                if pr.get("breakdown"):
                    det.append("breakdown: " + ", ".join("%s: %s" % (k, n) for k, n in sorted(pr["breakdown"].items())))
                if pr.get("example"):
                    det.append("example: " + ", ".join("%s = %s" % (k, _c(x)) for k, x in sorted(pr["example"].items())))
                if pr.get("fidelity"):
                    det.append("fidelity: " + ", ".join("%s %s" % (k, x) for k, x in sorted(pr["fidelity"].items())))
                out.append((head, "; ".join(det)))
        extra = []
        if v.get("fidelity_caveat"):
            extra.append("fidelity caveat: %s" % _c(v["fidelity_caveat"]))
        if v.get("reproduce"):
            extra.append("reproduce: %s" % v["reproduce"])
        if extra and out:
            out[-1] = (out[-1][0], "; ".join(x for x in (out[-1][1], *extra) if x))
        return out or [("assignment differs (no pair listed)", _rest(v, {"status"}))]
    if cls == "F5":
        types = v.get("types") or {}
        head = "variant value types: " + "; ".join("%s: %s" % (t, ", ".join(map(str, vs))) for t, vs in sorted(types.items()))
        return [(head, v.get("note", ""))]
    for fd in v.get("findings", []):
        if cls == "F1":
            head = "%s (%s): %s" % (fd.get("rule"), fd.get("label"), fd.get("why"))
            used = {"rule", "label", "why"}
        elif cls == "F2":
            head = "%s: %s — %s" % (fd.get("allocation"), fd.get("kind"), fd.get("effect"))
            used = {"allocation", "kind", "effect"}
        elif cls == "F3":
            if "variant" in fd:
                head = "variant %r: %s" % (fd.get("variant"), fd.get("why"))
                used = {"variant", "why"}
            else:
                head = "%s: %r" % (fd.get("why"), fd.get("undefined_variant_referenced"))
                used = {"why", "undefined_variant_referenced"}
        elif cls == "F7":
            head = "%s%s: %s" % (fd.get("entry"), (" (%s)" % fd["where"]) if fd.get("where") else "", fd.get("what"))
            used = {"entry", "where", "what"}
        else:
            head, used = _c(fd), set(fd)
        out.append((head, _rest(fd, used)))
    tail = []
    if v.get("reproduce"):
        tail.append("reproduce: %s" % v["reproduce"])
    if cls == "F3" and v.get("basis"):
        tail.append("basis: %s" % v["basis"])
    if tail and out:
        out[-1] = (out[-1][0], "; ".join(x for x in (out[-1][1], *tail) if x))
    return out or [("detected", _rest(v, {"status"}))]


def _n_contexts(a, pair):
    counts = (a.get("assignment_counts") or {}).get(pair[0]) or {}
    return sum(counts.values()) if counts else "?"


SEP = os.sep  # the platform's path separator; a module constant so that the tests can stand in for Windows


def out_path(path):
    """J-81: the path of a verdict file as the Action writes it into the SARIF file, the JUnit file and the
    annotations: workspace-relative with `/` on every runner. The detector's verdict paths come from os.path.relpath,
    so on Windows they use `\\`; code scanning then records a path that matches no file in the repository, and the
    same finding gets a second alert (BZ-21). Only the platform's own separator is replaced: on Linux and macOS a
    backslash is an ordinary file-name character and is kept. The verdict JSON itself is not changed (it stays the
    detector's bytes)."""
    return path.replace(SEP, "/") if SEP != "/" else path


def detections(verdicts):
    """(path, flag entry, class, verdict) for every detected flag x class, in verdict order."""
    for f in verdicts.get("files", []):
        for fl in f.get("flags", []):
            for cls in DISPLAY_CLASSES:
                v = fl.get("classes", {}).get(cls)
                if v and v.get("status") == "detected":
                    yield f["path"], fl, cls, v


# ------------------------------------------------------------------------------------------------ summary
def grace_end(expires_at):
    """expires_at + GRACE_DAYS as a date (pure arithmetic on licence.json; no clock)."""
    t = datetime.datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ") + datetime.timedelta(days=licence_state.GRACE_DAYS)
    return t.strftime("%Y-%m-%d")


def unverified_text(lic):
    if lic.get("unverified_cause") == "action_side":
        return ("the request could not be made or the answer could not be read because of a problem on the "
                "Action's side (not your key)")
    return "the licence service did not answer in time"


def banner(lic, mode):
    st = lic["state"]
    exp = lic.get("expires_at")
    if mode == "free":
        lines = ["> [!NOTE]",
                 "> **FlagParity ran in the free tier** — reason: %s." % FREE_REASON.get(st, st)]
        if st == "FREE_EXPIRED" and exp:
            lines.append("> The licence expired on %s and its %d-day grace period has ended. Buy a new licence key and "
                         "replace the secret." % (exp[:10], licence_state.GRACE_DAYS))
        lines.append("> The free tier shows every class for up to 3 listed files and never fails the job. A paid "
                     "licence adds:")
        lines += ["> - %s" % x for x in PAID_ADDS]
        return "\n".join(lines) + "\n\n"
    kh = lic.get("key_hash_prefix")
    facts = "state `%s`" % st
    if exp:
        facts += ", expires %s" % exp[:10]
    if kh:
        facts += ", key `%s…`" % kh
    if st == "PAID_EXPIRY_GRACE":
        text = ("> [!WARNING]\n> **FlagParity licence has expired — grace period.** Paid features stay on for the "
                "grace period only%s; renew the licence to keep them. (%s)\n"
                % (" (until %s)" % grace_end(exp) if exp else "", facts))
        if lic.get("unverified_cause"):
            text += "> The licence could not be re-checked on this run: %s.\n" % unverified_text(lic)
        return text + "\n"
    if st == "PAID_UNVERIFIED":
        text = ("> [!WARNING]\n> **FlagParity could not verify the licence key** and kept the paid features on "
                "(fail-open): %s. (%s)\n" % (unverified_text(lic), facts))
    else:
        text = "> **FlagParity — paid licence** (%s).\n" % facts
    nd = lic.get("expiry_notice_days")
    if nd is not None and exp:
        text += ("\n> [!IMPORTANT]\n> **The FlagParity licence expires on %s** (%s). Licences do not renew "
                 "automatically: buy a new licence key and replace the secret before then.\n"
                 % (exp[:10], "in less than a day" if nd == 0 else "in %d day%s" % (nd, "" if nd == 1 else "s")))
    return text + "\n"


def gate_block(sel, gate, outs):
    """Paid: the gate result and where the machine-readable outputs are. From the gate settings, the gate items
    (derived from the verdict) and the output paths only."""
    fail_on = sel.get("fail_on") or []
    cfg = "`fail-on`: %s%s" % (", ".join(fail_on) or "none (no gate)",
                               "; `fail-on-not-judgeable`: true" if sel.get("fail_on_not_judgeable") else "")
    lines = []
    if sel.get("input_errors") or sel.get("config_errors"):
        lines.append("**Input error** — the step exits 2 (see the notes below).")
    if gate is None:
        lines.append("**Gate: not evaluated** (no verdict; see the internal error above). %s." % cfg)
    elif gate:
        by = {}
        for _, _, c, kind in gate:
            k = (c or "file") + (" not judgeable" if kind == "not-judgeable" else "")
            by[k] = by.get(k, 0) + 1
        lines.append("**Gate: fail** — %d item(s) matched (%s). %s." % (
            len(gate), ", ".join("%s %d" % (k, n) for k, n in sorted(by.items())), cfg))
    else:
        lines.append("**Gate: pass**. %s." % cfg)
    shown = [(k, v) for k, v in sorted((outs or {}).items()) if v]
    if shown:
        lines.append("Outputs: " + ", ".join("`%s` %s" % (k, gh.md(v)) for k, v in shown) + ".")
    return "\n\n".join(lines) + "\n\n"


def input_errors_left_out(sel):
    """(first LIST_LIMIT input errors, how many more): what the summary and the annotations show (J-76)."""
    errs = sel.get("input_errors", [])
    return errs[:LIST_LIMIT], max(0, len(errs) - LIST_LIMIT)


def ignored_globs_left_out(sel):
    """(first LIST_LIMIT ignored globs, how many more): what the summary and the annotations show (free; J-77)."""
    globs = sel.get("ignored_globs") or []
    return globs[:LIST_LIMIT], max(0, len(globs) - LIST_LIMIT)


def _notes(sel, mode="free", outs=None):
    out = []
    for w in sel.get("config_errors", []):
        out.append("- **input error:** %s" % gh.md(w))
    for w in sel.get("warnings", []):
        out.append("- %s" % gh.md(w))
    globs, more_globs = ignored_globs_left_out(sel)
    for g in globs:
        out.append("- %s" % gh.md(selection.glob_ignored(g)))
    if more_globs:
        out.append("- **%d more glob(s)** in `files` are ignored in the free tier and not listed here (first %d shown)."
                   % (more_globs, LIST_LIMIT))
    shown, more = input_errors_left_out(sel)
    for e in shown:
        out.append("- input %s skipped: %s" % (gh.md(e["entry"]), gh.md(e["reason"])))
    if more:
        where = (" All %d are in `scan-manifest.json` (`input_errors`)." % len(sel["input_errors"])
                 if mode == "paid" and (outs or {}).get("scan-manifest-path") else "")
        out.append("- **%d more input error(s)** not listed here (first %d shown).%s" % (more, LIST_LIMIT, where))
    n = sel.get("not_checked_free_limit", 0)
    if n:
        out.append("- **%d more listed file(s) were not checked** (free tier: first 3 paths in sorted order). "
                   "A paid licence checks them." % n)
    sk = sel.get("skipped") or []
    if sk:
        by = {}
        for s in sk:
            by[s["reason"]] = by.get(s["reason"], 0) + 1
        out.append("- skipped while selecting: " + ", ".join("%s %d" % (k, n) for k, n in sorted(by.items())))
    return ("\n".join(out) + "\n\n") if out else ""


def _file_section(f, evidence):
    lines = ["### %s" % gh.md(f["path"]),
             "",
             "format **%s**, file %s%s" % (gh.md(f.get("format")), gh.md(f.get("status")),
                                          (" — " + gh.md(f["reason"])) if f.get("reason") else ""),
             ""]
    flags = f.get("flags", [])
    if flags:
        lines.append("| flag | " + " | ".join(DISPLAY_CLASSES) + " |")
        lines.append("|---|" + "---|" * len(DISPLAY_CLASSES))
        for fl in flags:
            name = gh.md(fl["flag"])
            loc = fl.get("location")
            if loc:
                name += " (%s)" % gh.md(", ".join("%s %s" % (k, loc[k]) for k, v in sorted(loc.items())))
            cells = [STATUS_TEXT.get(fl["classes"].get(c, {}).get("status"), "—") for c in DISPLAY_CLASSES]
            lines.append("| %s | %s |" % (name, " | ".join(cells)))
        lines.append("")
    if evidence:
        ev = []
        for fl in flags:
            for c in DISPLAY_CLASSES:
                v = fl["classes"].get(c)
                if not v:
                    continue
                if v.get("status") == "detected":
                    for head, det in finding_lines(c, v):
                        ev.append("- **%s · %s** (%s): %s" % (gh.md(fl["flag"]), c, CLASS_TITLE[c], gh.md(head)))
                        if det:
                            ev.append("  - %s" % gh.md(det))
                elif v.get("status") == "not-judgeable":
                    ev.append("- %s · %s not judgeable: %s" % (gh.md(fl["flag"]), c, gh.md(v.get("reason", ""))))
                elif c == "F1" and v.get("engine_note"):
                    ev.append("- %s · F1 note: %s" % (gh.md(fl["flag"]), gh.md(_c(v["engine_note"]))))
            for note in fl.get("notes") or []:
                ev.append("- %s · note: %s" % (gh.md(fl["flag"]), gh.md(_c(note))))
        if ev:
            lines += ["<details open><summary>Evidence</summary>", ""] + ev + ["", "</details>", ""]
    return "\n".join(lines) + "\n"


def summary(verdicts, sel, lic, mode, internal_errors, gate=None, outs=None, tail=""):
    """The job summary, kept under SUMMARY_LIMIT_BYTES (strictly) together with `tail` (text the caller appends
    after it): evidence is left out first, then file sections from the end."""
    def build(evidence, max_files=None):
        return _build(evidence, max_files) + tail

    def fits(text):
        return len(gh.safe(text).encode("utf-8")) < SUMMARY_LIMIT_BYTES

    def _build(evidence, max_files=None):
        parts = ["## FlagParity\n\n", banner(lic, mode)]
        if mode == "free" and sel.get("on_licence_loss") == "fail" and lic["state"] in ("FREE_INVALID", "FREE_EXPIRED"):
            parts.append("**The step fails (exit 1): `on-licence-loss: fail` and the licence is no longer usable.**\n\n")
        if mode == "paid":
            parts.append(gate_block(sel, gate, outs))
        if internal_errors:
            parts.append("> [!WARNING]\n> **FlagParity had an internal error**; results below may be missing.\n" +
                         "".join("> - %s: %s\n" % (gh.md(e["step"]), gh.md(e["message"])) for e in internal_errors) +
                         "\n")
        parts.append(_notes(sel, mode, outs))
        if verdicts is None:
            if not sel.get("files"):
                parts.append("No input files were checked. List flag definition files in `files`.\n")
            return "".join(parts)
        files = verdicts.get("files", [])
        ident = [f for f in files if f.get("format") is not None]
        unident = [f for f in files if f.get("format") is None]
        det = {}
        for _, _, c, _ in detections(verdicts):
            det[c] = det.get(c, 0) + 1
        parts.append("Checked **%d** file(s): %d identified as flag definitions, %d not. Detections (flag × class): %s.\n\n" % (
            len(files), len(ident), len(unident),
            ", ".join("%s %d" % (c, det[c]) for c in DISPLAY_CLASSES if c in det) or "none"))
        if not evidence:
            parts.append("_Evidence omitted to stay under the job-summary size limit._\n\n")
        shown = ident if max_files is None else ident[:max_files]
        for f in shown:
            parts.append(_file_section(f, evidence))
        if len(shown) < len(ident):
            parts.append("_%d more file section(s) omitted to stay under the job-summary size limit._\n\n" % (len(ident) - len(shown)))
        if unident:
            if mode == "free" or len(unident) <= LIST_LIMIT:
                parts.append("Not identified as a flag definition (D-1):\n\n" + "".join(
                    "- %s — %s\n" % (gh.md(f["path"]), gh.md(f.get("reason", ""))) for f in unident) + "\n")
            else:
                parts.append("%d file(s) not identified as a flag definition (D-1).\n\n" % len(unident))
        return "".join(parts)

    text = build(True)
    if fits(text):
        return text
    text = build(False)
    if fits(text) or verdicts is None:  # no verdict: no evidence or file sections to leave out (J-76)
        return text
    lo, hi = 0, len([f for f in verdicts.get("files", []) if f.get("format") is not None])
    while lo < hi:  # largest number of file sections that fits
        mid = (lo + hi + 1) // 2
        if fits(build(False, mid)):
            lo = mid
        else:
            hi = mid - 1
    return build(False, lo)


# ------------------------------------------------------------------------------------------------ annotations
def annotations(verdicts, mode, fail_on):
    """List of (level, file, title, message), in verdict order, already capped for the free tier."""
    out = []
    for path, fl, cls, v in detections(verdicts):
        if cls not in ANNOTATED_CLASSES:
            continue
        lines = finding_lines(cls, v)
        msg = "flag %r: %s" % (fl["flag"], lines[0][0])
        if len(lines) > 1:
            msg += " (+%d more in the job summary)" % (len(lines) - 1)
        level = "error" if (mode == "paid" and cls in fail_on) else "warning"
        out.append((level, out_path(path), "FlagParity %s: %s" % (cls, CLASS_TITLE[cls]), msg))
    if mode == "free":
        return out[:FREE_ANNOTATION_LIMIT], max(0, len(out) - FREE_ANNOTATION_LIMIT)
    return out, 0


def emit(verdicts, sel, lic, mode, internal_errors, gate=None, outs=None, counts=None):
    """Writes the summary, the annotations and the step outputs: `licence-state` always; in the paid tier also
    the output paths (`outs`) and `counts` (detected-count, gate)."""
    anns, held_back = ([], 0) if verdicts is None else annotations(verdicts, mode, sel.get("fail_on") or [])
    tail = ("_%d more detection(s) are not annotated (free tier: at most %d annotations); all are listed above._\n"
            % (held_back, FREE_ANNOTATION_LIMIT)) if held_back else ""
    gh.append_summary(summary(verdicts, sel, lic, mode, internal_errors, gate, outs, tail=tail))
    for level, path, title, msg in anns:
        gh.command(level, msg, file=path, title=title)
    # operational messages (not detections; not counted in the free tier's 10-annotation cap). In the paid tier an
    # input error makes the step exit 2, so it is an `error`; in the free tier everything stays a `warning`.
    in_level = "error" if mode == "paid" else "warning"
    for w in sel.get("config_errors", []):
        gh.command(in_level, w, title="FlagParity input")
    for w in sel.get("warnings", []):
        gh.warning(w, title="FlagParity input")
    globs, more_globs = ignored_globs_left_out(sel)
    for g in globs:
        gh.warning(selection.glob_ignored(g), title="FlagParity input")
    if more_globs:
        gh.warning("%d more glob(s) in `files` are ignored in the free tier and not annotated (first %d shown); see the "
                   "job summary" % (more_globs, LIST_LIMIT), title="FlagParity input")
    shown, more = input_errors_left_out(sel)
    for e in shown:
        gh.command(in_level, "input %r skipped: %s" % (e["entry"], e["reason"]), title="FlagParity input")
    if more:
        gh.command(in_level, "%d more input error(s) are not annotated (first %d shown); see the job summary"
                   % (more, LIST_LIMIT) + (" and scan-manifest.json" if mode == "paid" and (outs or {}).get(
                       "scan-manifest-path") else ""), title="FlagParity input")
    st = lic["state"]
    if st in ("FREE_INVALID", "FREE_EXPIRED"):
        gh.warning("FlagParity ran in the free tier: %s. Gating and machine-readable outputs are off." % FREE_REASON[st],
                   title="FlagParity licence")
    elif st == "PAID_EXPIRY_GRACE":
        gh.warning("FlagParity licence has expired; paid features are on for the grace period only.", title="FlagParity licence")
    elif st == "PAID_UNVERIFIED":
        gh.warning("FlagParity could not verify the licence key (%s); paid features kept on (fail-open)."
                   % unverified_text(lic), title="FlagParity licence")
    for e in internal_errors:
        gh.warning("FlagParity internal error in %s: %s" % (e["step"], e["message"]), title="FlagParity")
    if mode == "free" and sel.get("on_licence_loss") == "fail" and st in ("FREE_INVALID", "FREE_EXPIRED"):
        gh.error("FlagParity: the licence is no longer usable and `on-licence-loss: fail` is set; the step fails.",
                 title="FlagParity licence")
    gh.set_output("licence-state", st)
    if mode == "paid":
        for k, v in sorted((outs or {}).items()):
            gh.set_output(k, v)
        for k, v in sorted((counts or {}).items()):
            gh.set_output(k, v)
    return len(anns), held_back
