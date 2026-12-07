"""Measurements for BUSINESS-PHASE2-7.md (J-75, J-76). Re-runnable:

  FLAGPARITY_TEST_PYTHON=$(command -v python3.12) python3 action/tests/t7_measure.py --out t7-report.json

  argv-long   5,000 files with 230-232-byte relative paths (t6_scale corpus, seed 6010) through run_local (paid):
              exit code, internal errors, the size of the old and the new detector command line, and the verdict
              against the published v1.0 CLI `check` (run from the common directory so that its own command line fits)
  inputs-20k  BUSINESS-PHASE2-6.md §5.2 (c): 20,000 `files` entries that do not exist (paid; also with one flag file,
              and free): summary bytes with the cap and, from the same selection, without it (render.LIST_LIMIT
              raised in-process), the exit code, annotations, and scan-manifest.json's input_errors
  globs-20k   J-77 (DECISIONS.md BZ-9 / BZ-10): free, FREE_NO_KEY, 20,000 globs in `files` (`*0000` .. `*4e1f`), also
              with one flag file: summary bytes with the cap and without it (same selection), exit code, annotations
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import t6_scale as T  # noqa: E402
import test_j75_j76 as J  # noqa: E402
from wrapper import detect, licence_state, render  # noqa: E402


def _tmp():
    return tempfile.mkdtemp(prefix="fp-t7m-")


def argv_long():
    root = _tmp()
    ws = os.path.join(root, "ws")
    desc = T.build("argv-long", ws)
    rep = T.timed_run(ws, {"scan": "repo"})
    sel = T.read_json(os.path.join(rep["work_snapshot"], "selection.json"))
    vpath = rep["outputs"]["verdict-path"]
    got = T.read_bytes(vpath) if vpath else b""
    ref_out = os.path.join(root, "ref.json")
    ref, ref_argv = J.cli_reference_short(sel["files"], ws, ref_out)
    rep["ws"] = ws
    env = T.detect_env(rep)
    old = detect.command(T.action_python(), sel["files"], ws, os.path.join(rep["work"], "verdicts.json"))
    new = detect.launch_command(T.action_python(), os.path.join(rep["work"], detect.ARGS_FILE))
    args_json = json.dumps(detect.detector_args(sel["files"], ws, os.path.join(rep["work"], "verdicts.json")),
                           ensure_ascii=True)
    out = {"corpus_digest": desc["corpus_digest"], "selected": len(sel["files"]), "exit_code": rep["exit_code"],
           "internal_errors": [a["message"] for a in rep["annotations"] if "internal error" in a["message"]],
           "gate": rep["outputs"]["gate"], "detected-count": rep["outputs"]["detected-count"],
           "verdict_bytes": len(got), "verdict_sha256": hashlib.sha256(got).hexdigest(),
           "cli_bytes": len(ref), "cli_sha256": hashlib.sha256(ref).hexdigest(), "byte_identical": got == ref,
           "cli_reference_argv_bytes": ref_argv, "sysconf_arg_max": os.sysconf("SC_ARG_MAX"),
           "old_command_line": T.argv_bytes(old, env), "new_command_line": T.argv_bytes(new, env),
           "new_command_argc": len(new), "launcher_chars": len(detect.LAUNCHER), "args_file_bytes": len(args_json),
           "args_file_left_in_work_snapshot": os.path.exists(os.path.join(rep["work_snapshot"], detect.ARGS_FILE)),
           "work_dir_exists_after_run": os.path.exists(rep["work"]),
           "seconds_total": rep["seconds_total"], "step_seconds": rep["step_seconds"]}
    shutil.rmtree(root, ignore_errors=True)
    return out


def _uncapped(rep, mode):
    sel = T.read_json(os.path.join(rep["work_snapshot"], "selection.json"))
    lic = T.read_json(os.path.join(rep["work_snapshot"], "licence.json"))
    vp = rep["outputs"].get("verdict-path")
    v = T.read_json(vp) if vp else None
    gate = None
    if mode == "paid":
        from wrapper import outputs
        gate = outputs.gate_items(v, sel.get("fail_on") or [], bool(sel.get("fail_on_not_judgeable"))) if v else []
    outs = {k: rep["outputs"].get(k, "") for k in ("verdict-path", "sarif-path", "junit-path", "scan-manifest-path")} \
        if mode == "paid" else {}
    keep_list, keep_limit = render.LIST_LIMIT, render.SUMMARY_LIMIT_BYTES
    try:
        render.LIST_LIMIT, render.SUMMARY_LIMIT_BYTES = 10 ** 9, 10 ** 15
        uncapped = render.summary(v, sel, lic, mode, [], gate=gate, outs=outs)
    finally:
        render.LIST_LIMIT, render.SUMMARY_LIMIT_BYTES = keep_list, keep_limit
    return len(uncapped.encode("utf-8"))


def inputs_20k():
    res = {}
    for name, flag, licence, mode in (("paid_no_checkable_file", False, "paid-verified", "paid"),
                                      ("paid_with_one_flag_file", True, "paid-verified", "paid"),
                                      ("free_with_one_flag_file", True, None, "free")):
        ws = _tmp()
        if flag:
            J._flag_file(ws)
        files = J.TJ76InputErrors.MISSING + ("\nflags/a.json" if flag else "")
        rep = T.timed_run(ws, {"files": files, "fail-on": "F1"} if mode == "paid" else {"files": files}, licence)
        anns = [a for a in rep["annotations"] if a.get("title") == "FlagParity input"]
        man = rep["outputs"].get("scan-manifest-path")
        r = {"exit_code": rep["exit_code"], "summary_bytes": len(rep["summary"].encode("utf-8")),
             "summary_bytes_without_cap_same_selection": _uncapped(rep, mode),
             "input_error_lines_in_summary": rep["summary"].count(" skipped: "),
             "input_annotations": len(anns), "last_input_annotation": anns[-1]["message"] if anns else None,
             "gate": rep["outputs"].get("gate"), "detected-count": rep["outputs"].get("detected-count"),
             "internal_errors": [a["message"] for a in rep["annotations"] if "internal error" in a["message"]],
             "files_input_bytes": len(files.encode("utf-8"))}
        if man:
            m = T.read_json(man)
            r["manifest_input_errors"] = len(m["input_errors"])
            r["manifest_counts_input_errors"] = m["counts"]["input_errors"]
        res[name] = r
        shutil.rmtree(ws, ignore_errors=True)
    return res


def globs_20k():
    import test_j77 as G
    res = {}
    for name, flag in (("free_globs_only", False), ("free_with_one_flag_file", True)):
        ws = _tmp()
        if flag:
            J._flag_file(ws)
        files = G.TJ77GlobWarnings.GLOBS + ("\nflags/a.json" if flag else "")
        rep = T.timed_run(ws, {"files": files}, None)
        anns = [a for a in rep["annotations"] if a.get("title") == "FlagParity input"]
        res[name] = {"exit_code": rep["exit_code"], "licence-state": rep["outputs"].get("licence-state"),
                     "summary_bytes": len(rep["summary"].encode("utf-8")),
                     "summary_bytes_without_cap_same_selection": _uncapped(rep, "free"),
                     "glob_lines_in_summary": rep["summary"].count("list file paths explicitly"),
                     "input_annotations": len(anns), "last_input_annotation": anns[-1]["message"] if anns else None,
                     "internal_errors": [a["message"] for a in rep["annotations"] if "internal error" in a["message"]],
                     "files_input_bytes": len(files.encode("utf-8"))}
        shutil.rmtree(ws, ignore_errors=True)
    return res


def main(argv):
    out = argv[argv.index("--out") + 1]
    try:
        rep = {"python": T.action_python(), "argv_long": argv_long(), "inputs_20k": inputs_20k(), "globs_20k": globs_20k()}
    finally:
        H.cleanup()
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(rep, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
