"""Step ③ detect (BUSINESS-PHASE1-DESIGN.md §1.1 ③ and note 1; J-75 in DECISIONS.md BZ-8).

Runs the bundled detector as a separate process, with vendor/ as the working directory (so `flagparity` and the
bundled pure-Python `yaml` come first on sys.path; `-I` cannot be used because it implies -P, DECISIONS.md P4-6).

The detector gets exactly the arguments of
  <python> -E -s -m flagparity check <files...> --root <workspace> --out <work>/verdicts.json
but the file list is not put on the command line (J-75: Windows allows 32,767 characters, and long paths can exceed
ARG_MAX elsewhere). The arguments after `-m flagparity` are written, as a JSON list of strings (paths only), to
<work>/detector-args.json, and the process is started with a fixed short command line:
  <python> -E -s -c <LAUNCHER> <work>/detector-args.json
LAUNCHER reads the list, sets sys.path[0] to the working directory and sys.argv to ["flagparity", *list] (as `-m`
does; runpy then sets sys.argv[0] to the module's file, also as `-m` does) and runs the bundled `flagparity` module
as __main__ with runpy. The detector's code is unchanged and sees the same sys.argv[1:], so its output and its exit
code are the same as with the command line. The list file is removed when the detector ends (and the whole work
directory at cleanup).

Nothing but the file list reaches the detector: no mode, no licence state. Environment variables of this action
(FP_*, FLAGPARITY_*) are removed from the child's environment, and -E makes it ignore PYTHON* variables.

AA-1 (ACTION-AUDIT.md §2.1, §6). The bundled detector (v1.0, byte-identical to the published release) is not changed;
two of its failures are handled here:
  * Writing. The CLI writes its verdict with open(out, "w", encoding="utf-8"), which raises UnicodeEncodeError on a
    lone surrogate (a flag key written in JSON as "\\ud800", or a POSIX file name that is not UTF-8) and leaves half a
    file. LAUNCHER takes `--out OUT` out of the list and opens OUT itself as the detector's stdout, with the same
    encoding and newline handling and errors='backslashreplace'; the detector then writes the same text to stdout
    (its documented form without --out). Every character the CLI can write comes out as the same bytes; a lone
    surrogate, which only occurs inside a JSON string, becomes the JSON escape \\udXXX, so the file is valid JSON
    and reads back as the same strings.
  * One file stops the whole run. The detector checks every file in one process, so a file it cannot process
    (RecursionError on JSON nested 100,000 deep, or any future crash) loses every verdict. run_isolated() finds
    such files by halving the list (at most MAX_RUNS detector runs), runs the detector again on the others, and
    returns the files it left out with the detector's last error line; the caller reports each one as an internal
    error. When no file can be checked, or the budget runs out, the first failure is returned as before.
"""
import json
import os
import subprocess
import sys

ARGS_FILE = "detector-args.json"

# One line, no double quotes (Windows command-line quoting). A malformed list exits 1 with a message (an internal
# error of the detect step; the wrapper never writes one).
# `--out OUT` (the first one, as the detector's own parsing takes it) becomes the detector's stdout (AA-1, above);
# without `--out` the detector's stdout is left alone.
LAUNCHER = ("import json, os, runpy, sys; "
            "fh = open(sys.argv[1], encoding='utf-8'); a = json.load(fh); fh.close(); "
            "ok = isinstance(a, list) and all(isinstance(x, str) for x in a); "
            "ok or sys.exit('flagparity launcher: the argument file is not a list of strings'); "
            "i = a.index('--out') if '--out' in a[:-1] else -1; o = a[i + 1] if i >= 0 else None; "
            "a = a[:i] + a[i + 2:] if i >= 0 else a; "
            "sys.stdout = sys.stdout if o is None else open(o, 'w', encoding='utf-8', errors='backslashreplace'); "
            "sys.path[0] = os.getcwd(); sys.argv = ['flagparity'] + a; "
            "runpy.run_module('flagparity', run_name='__main__', alter_sys=True)")

# AA-1: the most detector runs run_isolated() makes (the first run included). One bad file among 5,000 takes about
# 2 x 13 runs of halves plus the final run; when every file fails, 2n - 1 runs exhaust it for n > 32.
MAX_RUNS = 64
STARTUP_FAILURE = "detector could not be started"


def child_env(environ):
    return {k: v for k, v in environ.items() if not (k.startswith("FP_") or k.startswith("FLAGPARITY_"))}


def detector_args(files, ws, out):
    """The detector's arguments (sys.argv[1:]): `check <absolute paths...> --root <ws> --out <out>`."""
    return ["check"] + [os.path.join(ws, *f.split("/")) for f in files] + ["--root", ws, "--out", out]


def command(python, files, ws, out):
    """The equivalent `-m` command line (the published CLI's form). Not executed: kept as the reference the launcher
    reproduces (tests, and the ARG_MAX measurements of BUSINESS-PHASE2-6.md §3)."""
    return [python, "-E", "-s", "-m", "flagparity"] + detector_args(files, ws, out)


def launch_command(python, args_file):
    """The command line that is executed: fixed, short, independent of the number and length of the files."""
    return [python, "-E", "-s", "-c", LAUNCHER, args_file]


def write_args(path, args):
    # ensure_ascii: the file is ASCII whatever the paths are (also surrogate-escaped undecodable names on POSIX)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(args, fh, ensure_ascii=True)
    os.replace(tmp, path)


def run(vendor_dir, files, ws, out, python=None, environ=None):
    """Returns (ok, message). The verdict document is written to `out` by the detector itself. The argument file is
    written next to `out` (the work directory)."""
    args_file = os.path.join(os.path.dirname(out), ARGS_FILE)
    try:
        write_args(args_file, detector_args(files, ws, out))
        cmd = launch_command(python or sys.executable, args_file)
        try:
            p = subprocess.run(cmd, cwd=vendor_dir, env=child_env(environ if environ is not None else os.environ),
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as e:
            return False, "%s (%s)" % (STARTUP_FAILURE, type(e).__name__)
    finally:
        for f in (args_file, args_file + ".tmp"):
            try:
                os.remove(f)
            except OSError:
                pass
    if p.returncode != 0:
        _remove(out)  # never leave half a verdict behind (the launcher opens `out` before the detector runs)
        tail = p.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return False, "detector exited with %d: %s" % (p.returncode, tail[0][:300])
    if not os.path.isfile(out):
        return False, "detector wrote no verdict file"
    return True, None


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def run_isolated(vendor_dir, files, ws, out, python=None, environ=None, max_runs=MAX_RUNS):
    """run(), and when the detector fails on a list of two or more files, the files it fails on are found by
    halving the list and left out (AA-1). Returns (ok, message, left_out): left_out is a list of
    (file, the detector's message for that file alone), in the order of `files`; it is empty when nothing was left
    out. The verdict in `out` is always the detector's own output for the files it was given."""
    ok, msg = run(vendor_dir, files, ws, out, python, environ)
    if ok or len(files) < 2 or msg.startswith(STARTUP_FAILURE):
        return ok, msg, []
    probe = os.path.join(os.path.dirname(out), "verdicts.probe.json")
    runs = 1
    good, bad = [], []
    half = len(files) // 2
    stack = [files[half:], files[:half]]  # the first half first: the order of `files`
    while stack:
        group = stack.pop()
        if runs >= max_runs - 1:  # keep one run for the final verdict
            return False, msg, []
        g_ok, g_msg = run(vendor_dir, group, ws, probe, python, environ)
        runs += 1
        _remove(probe)
        if g_ok:
            good.extend(group)
        elif g_msg.startswith(STARTUP_FAILURE):
            return False, msg, []
        elif len(group) == 1:
            bad.append((group[0], g_msg))
        else:
            h = len(group) // 2
            stack.extend([group[h:], group[:h]])
    if not good or not bad:  # nothing can be checked, or no single file is to blame: the first failure stands
        return False, msg, []
    keep = set(good)
    ok, final_msg = run(vendor_dir, [f for f in files if f in keep], ws, out, python, environ)
    if not ok:
        return False, msg, []
    order = {f: i for i, f in enumerate(files)}
    return True, None, sorted(bad, key=lambda b: order[b[0]])
