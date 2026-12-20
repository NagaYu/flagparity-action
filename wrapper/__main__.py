"""Entry point of the wrapper (the Action's own code; the detector is never imported here).

  <python> -E -s -X utf8 -m wrapper {init|licence-prep|licence|select|detect|render|cleanup} --work DIR

run from the action directory. -X utf8 and LF (J-80, measured on GitHub's Windows runner; BUSINESS-VERIFY-3RUNNER.md
§4.1-§4.2): the step's stdout is a pipe, and on Windows it was cp1252 (-E ignores PYTHONUTF8 / PYTHONIOENCODING), so
an annotation with a character outside cp1252 (a flag key with U+2192 or Japanese) raised UnicodeEncodeError in
render, which became an internal error: with the default on-error: warn a failed paid gate (1) or an input error (2)
exited 0, and no step output was set; U+2014 came out as byte 0x97. UTF-8 mode (-X utf8, not affected by -E) makes
stdout UTF-8, and stdout's newline is set to LF below. Inputs come from FP_* environment variables set by
action.yml; GitHub's GITHUB_WORKSPACE, GITHUB_OUTPUT and GITHUB_STEP_SUMMARY are used as documented.

Every step except `render` exits 0 and records internal errors in DIR/errors.json; `render` reports them, writes
the paid outputs and decides the exit code (wrapper/outputs.exit_code: free 0, or 1 with `on-licence-loss: fail`
after the licence was lost; paid 0 / 1 gate / 2 input error, or internal error with `on-error: fail`). If writing
the summary, the annotations or the step outputs fails, that is an internal error and the exit code is still decided
as above (BZ-25): a run whose gate failed never exits 0 because a message could not be written.
"""
import os
import shutil
import sys
import traceback

from . import detect, gh, licence, licence_config, licence_state, outputs, render, selection, vendor_check
from . import workdir as W

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(HERE, "vendor")


def _inputs(env):
    return {"files": env.get("FP_FILES", ""), "scan": env.get("FP_SCAN", ""), "include": env.get("FP_INCLUDE", ""),
            "exclude": env.get("FP_EXCLUDE", ""), "max_files": env.get("FP_MAX_FILES", ""),
            "max_file_bytes": env.get("FP_MAX_FILE_BYTES", ""), "fail_on": env.get("FP_FAIL_ON", ""),
            "fail_on_not_judgeable": env.get("FP_FAIL_ON_NOT_JUDGEABLE", ""),
            "on_licence_loss": env.get("FP_ON_LICENCE_LOSS", ""), "out_dir": env.get("FP_OUT_DIR", ""),
            "on_error": env.get("FP_ON_ERROR", "")}


def _workspace(env):
    ws = env.get("GITHUB_WORKSPACE")
    if not ws or not os.path.isdir(ws):
        raise RuntimeError("GITHUB_WORKSPACE is not set or not a directory")
    return os.path.abspath(ws)


def _mode(work):
    try:
        return licence_state.mode(licence_state.validate(W.read_json(work, W.LICENCE)))
    except (OSError, ValueError, KeyError):
        return "free"


def cmd_init(work, env):
    problems = vendor_check.check(VENDOR)
    if problems:
        W.record_error(work, "init", "bundled files do not match vendor/MANIFEST.sha256 (%d problem(s), first: %s); "
                       "the detector was not run" % (len(problems), problems[0]))


# The key (FP_LICENCE_KEY) is in the environment of these two steps only. Their errors are recorded and printed
# with the exception type alone (never its message), and never with a traceback.
KEY_STEPS = ("licence-prep", "licence")


def cmd_licence_prep(work, env):
    outs = licence.prepare(env.get("FP_LICENCE_KEY", ""), env.get("RUNNER_TEMP") or "", licence.SystemClock(),
                           licence_config.PROVIDER, licence_config.provider_ref().get("organization_id"))
    for k in ("cache-key", "cache-restore-prefix", "cache-path"):
        gh.set_output(k, outs[k])


def cmd_licence(work, env):
    # FREE_NO_KEY first, so that a failure below never leaves the run without a licence state
    W.write_json(work, W.LICENCE, licence_state.free_no_key())
    try:
        doc, save = licence.run(env.get("FP_LICENCE_KEY", ""), env.get("FP_CACHE_PATH", ""),
                                env.get("FP_CACHE_HIT", ""), licence_config.adapter(), licence_config.provider_ref())
    except Exception:
        # a bug of ours is not the customer's problem: with a key, fail open like MISCONFIGURED (§2.1, J-61)
        if licence.normalise_key(env.get("FP_LICENCE_KEY", "")):
            W.write_json(work, W.LICENCE, licence_state.make("PAID_UNVERIFIED", unverified_cause="action_side"))
        raise
    W.write_json(work, W.LICENCE, licence_state.validate(doc))
    gh.set_output("cache-save", "true" if save else "false")


def cmd_select(work, env):
    W.write_json(work, W.SELECTION, selection.select(_mode(work), _workspace(env), _inputs(env)))


def cmd_detect(work, env):
    if any(e["step"] == "init" for e in W.errors(work)):
        return
    sel = W.read_json(work, W.SELECTION)
    if not sel["files"]:
        return
    ok, msg, left_out = detect.run_isolated(VENDOR, sel["files"], _workspace(env), W.path(work, W.VERDICTS),
                                            environ=env)
    if not ok:
        W.record_error(work, "detect", msg)
    for f, why in left_out:  # AA-1: the other files were checked without these
        W.record_error(work, "detect", "the detector failed on %s, which was left out (the other files were "
                       "checked): %s" % (f, why))


OUTPUT_PATHS = ("verdict-path", "sarif-path", "junit-path", "scan-manifest-path")


def cmd_render(work, env):
    mode = _mode(work)
    try:
        lic = licence_state.validate(W.read_json(work, W.LICENCE))
    except (OSError, ValueError):
        lic = licence_state.free_no_key()
    try:
        sel = W.read_json(work, W.SELECTION)
    except (OSError, ValueError):
        sel = {"files": [], "warnings": [], "input_errors": [], "config_errors": [], "fail_on": [],
               "on_error": (env.get("FP_ON_ERROR", "") or "warn").strip().lower(), "on_licence_loss": "free"}
    verdicts = None
    vpath = W.path(work, W.VERDICTS)
    gate = None
    try:
        if os.path.isfile(vpath):
            try:
                verdicts = W.read_json(work, W.VERDICTS)
            except ValueError:
                W.record_error(work, "render", "verdict file is not valid JSON")
                verdicts = None
        outs, counts = {}, {}
        if mode == "paid":
            ws = env.get("GITHUB_WORKSPACE") or ""
            if verdicts is not None:
                gate = outputs.gate_items(verdicts, sel.get("fail_on") or [], bool(sel.get("fail_on_not_judgeable")))
            elif not sel.get("files") and not W.errors(work):
                gate = []  # nothing was selected: nothing can fail the gate
            try:
                out_dir = outputs.resolve_out_dir(sel.get("out_dir"), ws, env.get("RUNNER_TEMP"))
                outs = outputs.write_all(out_dir, vpath if verdicts is not None else None, verdicts, sel, ws)
            except OSError as e:
                if isinstance(e, outputs.OutDirError):  # AA-2: a link in the way inside the workspace
                    msg = str(e)
                else:
                    msg = "the outputs could not be written to out-dir (%s)" % type(e).__name__
                if sel.get("out_dir"):
                    sel.setdefault("config_errors", []).append("`out-dir`: " + msg)
                else:
                    W.record_error(work, "render", msg)
                outs = {k: "" for k in OUTPUT_PATHS}
            counts = {"gate": "" if gate is None else ("fail" if gate else "pass"),
                      "detected-count": str(outputs.detected_count(verdicts)) if verdicts is not None
                      else ("0" if gate == [] else "")}
        try:
            render.emit(verdicts, sel, lic, mode, W.errors(work), gate=gate, outs=outs, counts=counts)
        except Exception as e:  # noqa: BLE001 - BZ-25: a failure to report never decides the exit code
            # The gate was evaluated above; the exit code below is decided by it (and by the input errors and
            # on-error), as in a run where every message could be written. The failure is an internal error.
            msg = "%s: %s" % (type(e).__name__, str(e)[:200])
            W.record_error(work, "render", msg)
            try:
                gh.warning("FlagParity internal error in render: %s" % msg, title="FlagParity")
            except Exception:  # noqa: BLE001 - stdout itself may be what failed
                pass
    finally:
        if mode == "free" and os.path.exists(vpath):
            os.remove(vpath)  # R-5: no machine-readable output in the free tier
    return outputs.exit_code(mode, lic["state"], sel, W.errors(work), gate)


def cmd_cleanup(work, env):
    """J-38: the work directory is removed in both tiers (the paid outputs live in out-dir), and so is the licence
    cache directory (after the save step; it only ever holds the record)."""
    shutil.rmtree(work, ignore_errors=True)
    cache_dir, rt = env.get("FP_CACHE_PATH", ""), env.get("RUNNER_TEMP", "")
    if cache_dir and rt and os.path.abspath(cache_dir) == os.path.join(os.path.abspath(rt), licence.CACHE_DIRNAME):
        shutil.rmtree(cache_dir, ignore_errors=True)


COMMANDS = {"init": cmd_init, "licence-prep": cmd_licence_prep, "licence": cmd_licence, "select": cmd_select,
            "detect": cmd_detect, "render": cmd_render, "cleanup": cmd_cleanup}


def main(argv):
    if len(argv) != 3 or argv[0] not in COMMANDS or argv[1] != "--work":
        sys.stderr.write(__doc__)
        return 2
    name, work = argv[0], argv[2]
    env = dict(os.environ)
    try:
        return COMMANDS[name](work, env) or 0
    except Exception as e:  # noqa: BLE001 - on-error: an internal error never crashes the job by itself
        msg = type(e).__name__ if name in KEY_STEPS else "%s: %s" % (type(e).__name__, str(e)[:200])
        try:
            W.record_error(work, name, msg)
        except OSError:
            pass
        gh.warning("FlagParity internal error in %s: %s" % (name, msg), title="FlagParity")
        if os.environ.get("FLAGPARITY_DEBUG") == "1" and name not in KEY_STEPS:
            traceback.print_exc()
        if name == "render" and _mode(work) == "paid" and env.get("FP_ON_ERROR", "").strip().lower() == "fail":
            return 2
        return 0


if __name__ == "__main__":
    # LF on every runner (Python's text mode would write CRLF on Windows). Not done in main(): the tests call main()
    # with stdout redirected.
    sys.stdout.reconfigure(newline="\n")
    sys.exit(main(sys.argv[1:]))
