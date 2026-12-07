"""J-81 mutation check (not a test): takes the fix out one piece at a time, in a temporary copy of action/, and
runs tests/test_j81.py on each mutant. Every mutant must make at least one test fail.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 action/tests/j81_mutants.py

Mutants: M1 annotations, M2 the SARIF uri, M3 the SARIF fingerprint, M4 the JUnit testsuite name, M5 the JUnit
classname of a `(file)` testcase, M6 the JUnit classname of a flag testcase, M7 the file read for the SARIF line
search: each without render.out_path. M8 out_path returns the path unchanged; M9 out_path replaces every backslash
(also on Linux and macOS, where it is part of a file name).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ACTION = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join("wrapper", "render.py")
O = os.path.join("wrapper", "outputs.py")
OUT_PATH = 'return path.replace(SEP, "/") if SEP != "/" else path'
MUTANTS = [
    ("M1", "annotations", R, "out.append((level, out_path(path),", "out.append((level, path,"),
    ("M2", "SARIF uri", O, '{"uri": quote(render.out_path(f["path"]), safe="/")}', '{"uri": quote(f["path"], safe="/")}'),
    ("M3", "SARIF fingerprint", O, '_fingerprint(render.out_path(f["path"]), fl, c, v)', '_fingerprint(f["path"], fl, c, v)'),
    ("M4", "JUnit testsuite", O, '{"name": _x(render.out_path(f["path"]))}', '{"name": _x(f["path"])}'),
    ("M5", "JUnit (file) classname", O, '{"classname": _x(render.out_path(f["path"])), "name": "(file)"}',
     '{"classname": _x(f["path"]), "name": "(file)"}'),
    ("M6", "JUnit classname", O, '{"classname": _x(render.out_path(f["path"])),\n', '{"classname": _x(f["path"]),\n'),
    ("M7", "file read for the line search", O, '*render.out_path(f["path"]).split("/")', '*f["path"].split("/")'),
    ("M8", "out_path is a no-op", R, OUT_PATH, "return path"),
    ("M9", "out_path replaces every backslash", R, OUT_PATH, 'return path.replace("\\\\", "/")'),
]


def main():
    ok = True
    for mid, what, rel, old, new in MUTANTS:
        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "action")
            shutil.copytree(ACTION, dst, ignore=shutil.ignore_patterns("__pycache__"))
            p = os.path.join(dst, rel)
            with open(p, encoding="utf-8") as fh:
                text = fh.read()
            if text.count(old) != 1:
                print("%s %s: the fixed text was not found once" % (mid, what))
                ok = False
                continue
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text.replace(old, new))
            r = subprocess.run([sys.executable, "-m", "unittest", "action.tests.test_j81"], cwd=tmp,
                               capture_output=True, text=True)
            failed = re.findall(r"^(?:FAIL|ERROR): (\w+)", r.stderr, re.M)
            print("%s %-34s %s %s" % (mid, what, "caught" if r.returncode else "NOT CAUGHT", failed))
            ok = ok and r.returncode != 0
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
