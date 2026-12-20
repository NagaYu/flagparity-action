"""AA-1 to AA-6 mutation check (not a test): takes the fixes out one piece at a time, in a temporary copy of action/,
and runs tests/test_aa.py on each mutant. Every mutant must make at least one test fail.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 action/tests/aa_mutants.py

AA-1: M1 the launcher writes strictly (the CLI's behaviour), M2 no isolation of failing files, M3 the files left out
are not reported, M4 gh.safe does nothing, M5 the work directory's JSON is written strictly, M6 out-dir files are
written strictly, M7 the SARIF uri is encoded strictly. AA-2: M8 no out-dir link check, M9 outputs written in place
(through a link). AA-3: M10 an invalid glob is not caught. AA-4: M11 no line-break check of out-dir. AA-5: M13 no
warning for an unmatched glob. AA-6: M14 the v1 backtracking regular expression instead of the automaton. BZ-25:
M15 a failure in render.emit is not caught (the exit code falls back to main's internal-error path).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ACTION = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.path.join("wrapper", "detect.py")
G = os.path.join("wrapper", "gh.py")
WD = os.path.join("wrapper", "workdir.py")
O = os.path.join("wrapper", "outputs.py")
S = os.path.join("wrapper", "selection.py")
MAIN = os.path.join("wrapper", "__main__.py")

V1_MATCH = '''    def match(self, path):
        s = self._start'''
V1_REGEX = '''    def match(self, path):
        return bool(_v1(self.pattern).match(path))

    def _unused(self, path):
        s = self._start'''
V1_FN = '''

def _v1(pattern):
    pat = pattern.strip()
    while pat.startswith("./"):
        pat = pat[2:]
    out = []
    i, n = 0, len(pat)
    while i < n:
        if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pat.startswith("**", i) and (i == 0 or pat[i - 1] == "/") and i + 2 == n:
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = pat.find("]", i + 2 if pat.startswith("[!", i) or pat.startswith("[^", i) else i + 1)
            if j == -1:
                out.append(re.escape("["))
                i += 1
            else:
                body = pat[i + 1:j]
                if body[:1] in ("!", "^"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\\\", "\\\\\\\\").replace("[", "\\\\[") + "]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")
'''

MUTANTS = [
    ("M1", "launcher writes strictly", D, "encoding='utf-8', errors='backslashreplace')",
     "encoding='utf-8', errors='strict')"),
    ("M2", "no isolation", MAIN, "ok, msg, left_out = detect.run_isolated(",
     "left_out = []; ok, msg = detect.run("),
    ("M3", "left-out files not reported", MAIN, "    for f, why in left_out:", "    for f, why in []:"),
    ("M4", "gh.safe does nothing", G, "    s = str(s)\n    try:", "    return str(s)\n    try:"),
    ("M5", "work JSON written strictly", WD, 'errors="backslashreplace"', 'errors="strict"'),
    ("M6", "out-dir files written strictly", O, 'return text.encode("utf-8", "backslashreplace")',
     'return text.encode("utf-8")'),
    ("M7", "SARIF uri strict", O, 'for errors in ("strict", "surrogateescape", "surrogatepass"):',
     'for errors in ("strict",):'),
    ("M8", "no out-dir link check", O, "    if not ws:\n        return\n    wsn", "    return\n    wsn"),
    ("M9", "outputs written through links", O, '    tmp = p + ".tmp"\n    fd = _new_file(tmp)',
     '    tmp = p\n    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o666)'),
    ("M10", "invalid glob not caught", S, "        except GlobError as err:", "        except ZeroDivisionError as err:"),
    ("M11", "out-dir line break not checked", S, 'if "\\n" in out_dir or "\\r" in out_dir:', "if False:"),
    ("M13", "no unmatched-glob warning", S, '            warnings.append("glob %r in `files` matches no file" % g.pattern)',
     "            pass"),
    ("M14", "v1 backtracking regex", S, V1_MATCH, V1_REGEX),
    ("M15", "render failure not caught", MAIN, "        except Exception as e:  # noqa: BLE001 - BZ-25",
     "        except ZeroDivisionError as e:  # noqa: BLE001 - BZ-25"),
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
            text = text.replace(old, new)
            if mid == "M14":
                text += V1_FN
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            try:
                r = subprocess.run([sys.executable, "-m", "unittest", "action.tests.test_aa"], cwd=tmp,
                                   capture_output=True, text=True, timeout=600)
                failed = re.findall(r"^(?:FAIL|ERROR): (\w+)", r.stderr, re.M)
                caught = r.returncode != 0
            except subprocess.TimeoutExpired:
                failed, caught = ["(timeout)"], True
            print("%-4s %-34s %s %s" % (mid, what, "caught" if caught else "NOT CAUGHT", sorted(set(failed))))
            ok = ok and caught
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
