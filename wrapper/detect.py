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
"""
import json
import os
import subprocess
import sys

ARGS_FILE = "detector-args.json"

# One line, no double quotes (Windows command-line quoting). A malformed list exits 1 with a message (an internal
# error of the detect step; the wrapper never writes one).
LAUNCHER = ("import json, os, runpy, sys; "
            "fh = open(sys.argv[1], encoding='utf-8'); a = json.load(fh); fh.close(); "
            "ok = isinstance(a, list) and all(isinstance(x, str) for x in a); "
            "ok or sys.exit('flagparity launcher: the argument file is not a list of strings'); "
            "sys.path[0] = os.getcwd(); sys.argv = ['flagparity'] + a; "
            "runpy.run_module('flagparity', run_name='__main__', alter_sys=True)")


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
            return False, "detector could not be started (%s)" % type(e).__name__
    finally:
        for f in (args_file, args_file + ".tmp"):
            try:
                os.remove(f)
            except OSError:
                pass
    if p.returncode != 0:
        tail = p.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return False, "detector exited with %d: %s" % (p.returncode, tail[0][:300])
    if not os.path.isfile(out):
        return False, "detector wrote no verdict file"
    return True, None
