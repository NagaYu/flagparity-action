"""J-80 mutation check (not a test): takes the fix out one piece at a time, in a temporary copy of action/, and
runs tests/test_j80.py on each mutant. Every mutant must make at least one test fail.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 action/tests/j80_mutants.py

Mutants: M1-M7 remove `-X utf8` from one `"$FP_PY"` line of action.yml (init, licence-prep, licence, select, detect,
render, cleanup); M8 removes all seven; M9 removes the LF of `python -m wrapper` (wrapper/__main__.py); M10 and
M11 remove the LF of GITHUB_OUTPUT and of the summary (wrapper/gh.py set_output, append_summary; BZ-19 follow-up).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ACTION = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STEPS = ("init", "licence-prep", "licence", "select", "detect", "render", "cleanup")
LF = '    sys.stdout.reconfigure(newline="\\n")\n'


def mutants():
    out = []
    for n, step in enumerate(STEPS, 1):
        out.append(("M%d" % n, "action.yml: no -X utf8 in step %s" % step, "action.yml",
                    '"$FP_PY" -E -s -X utf8 -m wrapper %s ' % step, '"$FP_PY" -E -s -m wrapper %s ' % step, 1))
    out.append(("M8", "action.yml: no -X utf8 anywhere", "action.yml", '"$FP_PY" -E -s -X utf8 -m wrapper ',
                '"$FP_PY" -E -s -m wrapper ', 7))
    out.append(("M9", "wrapper/__main__.py: stdout newline not set to LF", os.path.join("wrapper", "__main__.py"),
                LF, "", 1))
    gh = os.path.join("wrapper", "gh.py")
    lf = 'with open(path, "a", encoding="utf-8", newline="\\n") as fh:   # LF on every runner (J-80 follow-up, BZ-19)\n'
    crlf = 'with open(path, "a", encoding="utf-8") as fh:\n'
    out.append(("M10", "wrapper/gh.py: GITHUB_OUTPUT not LF", gh, lf + '        fh.write("%s=%s',
                crlf + '        fh.write("%s=%s', 1))
    out.append(("M11", "wrapper/gh.py: summary not LF", gh, lf + "        fh.write(safe(text))",
                crlf + "        fh.write(safe(text))", 1))  # safe(): AA-1 (BZ-24)
    return out


def run_tests(action):
    p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", os.path.join(action, "tests"), "-p",
                        "test_j80.py", "-v"], capture_output=True, text=True, cwd=os.path.dirname(action))
    failed = sorted(set(re.findall(r"^(?:FAIL|ERROR): (\w+)", p.stderr, re.M)))
    last = [l for l in p.stderr.strip().splitlines() if l.startswith(("OK", "FAILED"))][-1:]
    return failed, last[0] if last else p.stderr[-300:]


def main():
    tmp = tempfile.mkdtemp(prefix="fp-j80-mutants-")
    try:
        base = os.path.join(tmp, "action")
        shutil.copytree(ACTION, base, ignore=shutil.ignore_patterns("__pycache__"))
        failed, last = run_tests(base)
        print("unmutated: %s %s" % (last, failed))
        ok = not failed
        for mid, what, rel, old, new, count in mutants():
            d = os.path.join(tmp, mid, "action")
            shutil.copytree(base, d)
            p = os.path.join(d, rel)
            with open(p, encoding="utf-8") as fh:
                src = fh.read()
            if src.count(old) != count:
                print("%s: pattern found %d times, expected %d" % (mid, src.count(old), count))
                ok = False
                continue
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(src.replace(old, new))
            failed, last = run_tests(d)
            print("%s %-52s %s; failing: %s" % (mid, what, last, ", ".join(failed) or "-"))
            ok = ok and bool(failed)
        print("all mutants caught" if ok else "NOT all mutants caught")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
