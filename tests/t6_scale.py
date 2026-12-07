"""T-6 scale measurements (business Phase 2, part 6): deterministic corpora and the four measurements of
BUSINESS-PHASE2-6.md. Test tool only; nothing here is part of the Action.

  python3 action/tests/t6_scale.py corpus KIND DIR            build one corpus (KIND: see CORPORA)
  python3 action/tests/t6_scale.py measure --out REPORT.json [--only NAME,...] [--cli-check]
  <action python> action/tests/t6_scale.py breakdown WORK_SNAPSHOT WORKSPACE   (used by `measure`)

Environment: FLAGPARITY_TEST_PYTHON (the Action's interpreter, default python3.12), FLAGPARITY_TEST_SARIF_SCHEMA
(the OASIS SARIF 2.1.0 schema; validated with `jsonschema` in the interpreter running this script).

Corpora (every byte is a function of KIND and SEED; `corpus_digest` is recorded so a rebuild can be compared):
  scan-mixed   exactly 5,000 `scan: repo` candidates (.json/.yml/.yaml): 100 flag definition files sampled
               (with replacement, random.Random(SEED)) from bench/files/{real,constructed} and 4,900 generated
               non-flag config files (package.json, tsconfig.json, locale JSON, Kubernetes, workflows, compose,
               OpenAPI, renovate); plus 1,500 non-candidate files (.ts, .md) and 1,000 package.json files under
               node_modules/ (default-excluded). SEED 6006.
  scan-flags   exactly 5,000 candidates, all flag definition files sampled from bench/files. SEED 6007.
  sarif        24 flagd files x 1,000 flags (flags/sarif-NN.json). Every 12th flag is kind X (F1 + F3 + F5
               detected), the rest kind Y (F5 detected): 2,000 F1, 2,000 F3, 24,000 F5 = 28,000 detections.
               With `fail-on: F1`: 2,000 `error`, 2,000 `warning`, 24,000 `note`.
  summary-evidence  10 flagd files x 300 kind-X flags (3,000 flags): the summary with evidence is over
               1,000,000 bytes, without evidence under it.
  argv-long    5,000 tiny flagd files whose workspace-relative paths are 230-232 bytes long (two 100-character
               directory names), to see what happens when the detector's command line is over the host limit.
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
PROJECT = os.path.dirname(ACTION)
BENCH_FILES = [os.path.join(PROJECT, "bench", "files", d) for d in ("real", "constructed")]
STAGE = os.path.join(PROJECT, "publish", "stage")
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

SCAN_TOTAL = 5000
SEEDS = {"scan-mixed": 6006, "scan-flags": 6007, "sarif": 6008, "summary-evidence": 6009, "argv-long": 6010}
WINDOWS_CMDLINE_MAX = 32767  # CreateProcess lpCommandLine, characters including the terminating NUL
LINUX_ARG_MAX_DEFAULT = 2097152  # execve(2): 1/4 of RLIMIT_STACK; 8 MiB stack -> 2 MiB (not measured here)


# ------------------------------------------------------------------------------------------------ corpora
BENCH_KINDS = ("scan-mixed", "scan-flags")  # the corpora sampled from bench/files
BENCH_MISSING = ("needs the development repository's bench/files (not part of the Action repository; the scan "
                 "corpora are sampled from it)")


def has_bench():
    return all(os.path.isdir(d) for d in BENCH_FILES)


def bench_sources():
    out = []
    for d in BENCH_FILES:
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if os.path.isfile(p) and name.lower().endswith((".json", ".yml", ".yaml")):
                out.append(p)
    return out


def _w(ws, rel, data):
    p = os.path.join(ws, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def _words(rng, n):
    syl = ("ka", "lo", "mi", "ren", "to", "va", "sel", "dor", "pi", "qu", "nex", "ar", "bel", "cy")
    return ["".join(rng.choice(syl) for _ in range(rng.randint(2, 4))) for _ in range(n)]


def _yaml_dump(obj, ind=0):
    """Small deterministic YAML writer for the generated (non-flag) config files."""
    pad = "  " * ind
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append("%s%s:" % (pad, k))
                lines.append(_yaml_dump(v, ind + 1))
            else:
                lines.append("%s%s: %s" % (pad, k, json.dumps(v)))
    else:
        for v in obj:
            if isinstance(v, dict) and v:
                first = True
                for k, x in v.items():
                    pre = pad + ("- " if first else "  ")
                    first = False
                    if isinstance(x, (dict, list)) and x:
                        lines.append("%s%s:" % (pre, k))
                        lines.append(_yaml_dump(x, ind + 2))
                    else:
                        lines.append("%s%s: %s" % (pre, k, json.dumps(x)))
            else:
                lines.append("%s- %s" % (pad, json.dumps(v)))
    return "\n".join(lines)


def _generic(rng, i):
    """(relative directory part, file name, text) of one generated non-flag config file."""
    kind = rng.choice(("package", "tsconfig", "locale", "k8s", "workflow", "compose", "openapi", "renovate"))
    w = _words(rng, 40)
    if kind == "package":
        deps = {"@scope/%s" % x: "^%d.%d.%d" % (rng.randint(0, 9), rng.randint(0, 30), rng.randint(0, 20))
                for x in w[:rng.randint(3, 30)]}
        doc = {"name": "@app/%s" % w[0], "version": "1.%d.0" % i, "private": True,
               "scripts": {"build": "tsc -p .", "test": "vitest run", "lint": "eslint ."}, "dependencies": deps}
        return "", "package.json", json.dumps(doc, indent=2) + "\n"
    if kind == "tsconfig":
        doc = {"extends": "../../tsconfig.base.json", "compilerOptions": {"outDir": "dist", "rootDir": "src",
               "strict": True, "paths": {"@%s/*" % x: ["src/%s/*" % x] for x in w[:rng.randint(1, 12)]}},
               "include": ["src"]}
        return "", "tsconfig.json", json.dumps(doc, indent=2) + "\n"
    if kind == "locale":
        doc = {"%s.%s" % (a, b): " ".join(_words(rng, rng.randint(2, 9))) for a, b in zip(w, reversed(w))}
        for _ in range(rng.randint(0, 6)):
            doc.update({"%s.%s" % (x, y): " ".join(_words(rng, 5)) for x, y in zip(_words(rng, 40), w)})
        return "locales", "%s.json" % rng.choice(("en", "ja", "de", "fr", "es", "pt-BR", "zh-CN")), \
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if kind == "k8s":
        doc = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": w[0], "labels": {"app": w[0]}},
               "spec": {"replicas": rng.randint(1, 6), "selector": {"matchLabels": {"app": w[0]}},
                        "template": {"metadata": {"labels": {"app": w[0]}}, "spec": {"containers": [
                            {"name": w[0], "image": "registry.example/%s:%d" % (w[0], i),
                             "env": [{"name": x.upper(), "value": y} for x, y in zip(w[1:rng.randint(3, 25)], w[5:])]}]}}}}
        return "deploy", "%s.yaml" % rng.choice(("deployment", "service", "configmap", "ingress")), _yaml_dump(doc) + "\n"
    if kind == "workflow":
        doc = {"name": "ci-%s" % w[0], "on": {"push": {"branches": ["main"]}, "pull_request": {}},
               "jobs": {x: {"runs-on": "ubuntu-latest", "steps": [{"uses": "actions/checkout@v4"},
                                                                  {"run": "make %s" % x}]}
                        for x in w[:rng.randint(1, 6)]}}
        return ".github/workflows", "%s.yml" % w[1], _yaml_dump(doc) + "\n"
    if kind == "compose":
        doc = {"services": {x: {"image": "%s:latest" % x, "ports": ["%d:80" % (8000 + n)],
                                "environment": {y.upper(): y for y in w[n:n + 4]}}
                            for n, x in enumerate(w[:rng.randint(1, 8)])}}
        return "", "docker-compose.yml", _yaml_dump(doc) + "\n"
    if kind == "openapi":
        doc = {"openapi": "3.0.3", "info": {"title": w[0], "version": "1.0.0"},
               "paths": {"/%s/{id}" % x: {"get": {"operationId": "get%s" % x.title(),
                                                  "responses": {"200": {"description": "ok"}}}}
                         for x in w[:rng.randint(2, 40)]}}
        return "api", "openapi.yaml", _yaml_dump(doc) + "\n"
    doc = {"extends": ["config:recommended"], "packageRules": [{"matchPackagePatterns": [x], "groupName": x}
                                                               for x in w[:rng.randint(1, 10)]]}
    return "", "renovate.json", json.dumps(doc, indent=2) + "\n"


def _flag_file(rng, sources, i, prefix):
    src = rng.choice(sources)
    stem, ext = os.path.splitext(os.path.basename(src))
    with open(src, "rb") as fh:
        data = fh.read()
    rel = "%s/pkg-%03d/flags/%s-%04d%s" % (prefix, i % 97, stem[:12], i, ext)
    return rel, data


def flag_x(name):
    """F1 + F3 + F5 detected: the first branch captures every context the second matches (F1), `c` is never
    produced (F3) and the variant values mix string and number (F5)."""
    return name, {"state": "ENABLED", "variants": {"a": "a", "b": 1, "c": "c"}, "defaultVariant": "a",
                  "targeting": {"if": [{"in": [{"var": "tier"}, ["gold"]]}, "a",
                                       {"==": [{"var": "tier"}, "gold"]}, "b", "a"]}}


def flag_y(name):
    """F5 detected only (mixed boolean / string values, no targeting)."""
    return name, {"state": "ENABLED", "variants": {"on": True, "label": "x"}, "defaultVariant": "on"}


def build(kind, ws):
    """Builds corpus KIND into the empty directory ws. Returns a description (counts, seed)."""
    seed = SEEDS[kind]
    rng = random.Random(seed)
    os.makedirs(ws, exist_ok=True)
    desc = {"kind": kind, "seed": seed}
    if kind in ("scan-mixed", "scan-flags"):
        sources = bench_sources()
        n_flags = 100 if kind == "scan-mixed" else SCAN_TOTAL
        rels = set()
        for i in range(n_flags):
            rel, data = _flag_file(rng, sources, i, "services")
            _w(ws, rel, data)
            rels.add(rel)
        n = 0
        while len(rels) < SCAN_TOTAL:
            sub, name, text = _generic(rng, n)
            rel = "packages/%s/%s" % ("app-%04d" % n, (sub + "/" if sub else "") + name)
            n += 1
            _w(ws, rel, text)
            rels.add(rel)
        if kind == "scan-mixed":
            for i in range(1500):
                ext = rng.choice((".ts", ".md"))
                _w(ws, "packages/app-%04d/src/%s%s" % (i, _words(rng, 1)[0], ext), "export const x = %d;\n" % i)
            for i in range(1000):
                _w(ws, "node_modules/lib-%04d/package.json" % i, json.dumps({"name": "lib-%04d" % i}) + "\n")
        desc.update(candidates=SCAN_TOTAL, flag_files=n_flags, bench_sources=len(sources),
                    generic_files=SCAN_TOTAL - n_flags,
                    non_candidates=1500 if kind == "scan-mixed" else 0,
                    default_excluded=1000 if kind == "scan-mixed" else 0)
    elif kind == "sarif":
        x = 0
        for f in range(24):
            flags = {}
            for j in range(1000):
                n = f * 1000 + j
                name, body = (flag_x if n % 12 == 0 else flag_y)("flag-%05d" % n)
                x += n % 12 == 0
                flags[name] = body
            _w(ws, "flags/sarif-%02d.json" % f, json.dumps({"flags": flags}, indent=1) + "\n")
        desc.update(files=24, flags=24000, kind_x=x, kind_y=24000 - x,
                    expected={"F1": x, "F3": x, "F5": 24000})
    elif kind == "summary-evidence":
        for f in range(10):
            flags = dict(flag_x("ev-%02d-%03d" % (f, j)) for j in range(300))
            _w(ws, "flags/evidence-%02d.json" % f, json.dumps({"flags": flags}, indent=1) + "\n")
        desc.update(files=10, flags=3000, expected={"F1": 3000, "F3": 3000, "F5": 3000})
    elif kind == "argv-long":
        d1, d2 = "d" * 100, "e" * 100
        for i in range(SCAN_TOTAL):
            _w(ws, "%s/%s/g%02d/f-%04d.json" % (d1, d2, i % 50, i),
               json.dumps({"flags": {"f%d" % i: {"state": "ENABLED", "variants": {"on": True}, "defaultVariant": "on"}}}))
        desc.update(candidates=SCAN_TOTAL)
    else:
        raise KeyError(kind)
    desc["corpus_digest"] = corpus_digest(ws)
    return desc


def corpus_digest(ws):
    """sha256 over the sorted (relative path, sha256 of the bytes) lines of every file in ws."""
    h = hashlib.sha256()
    for d, dirs, names in os.walk(ws):
        dirs.sort()
        for name in sorted(names):
            p = os.path.join(d, name)
            with open(p, "rb") as fh:
                b = fh.read()
            h.update(("%s %s\n" % (os.path.relpath(p, ws).replace(os.sep, "/"), hashlib.sha256(b).hexdigest())).encode())
    return h.hexdigest()


# ------------------------------------------------------------------------------------------------ helpers
def action_python():
    return os.environ.get("FLAGPARITY_TEST_PYTHON") or shutil.which("python3.12")


def ref_python():
    for cand in [os.environ.get("FLAGPARITY_TEST_REF_PYTHON"), sys.executable, shutil.which("python3")]:
        if cand and subprocess.run([cand, "-c", "import yaml"], capture_output=True).returncode == 0:
            return cand
    raise RuntimeError("no Python with PyYAML for the reference CLI")


def timed_run(ws, inputs, licence="paid-verified"):
    """run_local.run with the time of every bash step (by step id) and the total."""
    import licence_harness as H
    import run_local
    times = {}
    real = subprocess

    class _Timed(object):
        PIPE = real.PIPE
        DEVNULL = real.DEVNULL

        @staticmethod
        def run(cmd, *a, **k):
            t = time.monotonic()
            r = real.run(cmd, *a, **k)
            if isinstance(cmd, list) and cmd and cmd[0] == "bash":
                times[os.path.basename(cmd[-1])[:-3]] = round(time.monotonic() - t, 3)
            return r
    run_local.subprocess = _Timed
    try:
        args = H.scenario(licence) if licence else {}
        t0 = time.monotonic()
        rep = run_local.run(ws, action_python(), inputs, **args)
        rep["seconds_total"] = round(time.monotonic() - t0, 3)
    finally:
        run_local.subprocess = real
    rep["step_seconds"] = times
    return rep


def read_json(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)


def read_bytes(p):
    with open(p, "rb") as fh:
        return fh.read()


STAGE_MISSING = "publish/stage (the published v1.0 tree) is not present"  # the same reason as test_action's


def need_stage():
    """The reference CLI is the development repository's publish/stage, not part of the Action repository: without
    it a test that compares with the CLI is skipped (the copy of the Action alone, BUSINESS-VERIFY-3RUNNER.md §1.3)."""
    if not os.path.isdir(os.path.join(STAGE, "flagparity")):
        import unittest
        raise unittest.SkipTest(STAGE_MISSING)


def cli_reference(files, ws, out):
    """The published v1.0 CLI (publish/stage), `check FILE... --root WS --out OUT`, as README documents it."""
    need_stage()
    cmd = [ref_python(), "-m", "flagparity", "check"] + [os.path.join(ws, *f.split("/")) for f in files] + \
          ["--root", ws, "--out", out]
    t = time.monotonic()
    subprocess.run(cmd, cwd=STAGE, check=True, capture_output=True)
    return read_bytes(out), round(time.monotonic() - t, 3)


def sarif_levels(doc):
    out = {}
    for r in doc["runs"][0]["results"]:
        out[r["level"]] = out.get(r["level"], 0) + 1
    return dict(sorted(out.items()))


def expected_results(verdicts, fail_on):
    """Independent list of (path, flag, class, level) the untruncated SARIF has, in verdict order."""
    out = []
    for f in verdicts["files"]:
        if f.get("format") is None:
            continue
        for fl in f["flags"]:
            for c in ("F1", "F2", "F3", "F4", "F7", "F5"):
                if (fl["classes"].get(c) or {}).get("status") == "detected":
                    lvl = "note" if c == "F5" else ("error" if c in fail_on else "warning")
                    out.append((f["path"], fl["flag"], c, lvl))
    return out


def validate_sarif(doc):
    sp = os.environ.get("FLAGPARITY_TEST_SARIF_SCHEMA")
    if not sp:
        return "not run (FLAGPARITY_TEST_SARIF_SCHEMA not set)"
    try:
        import jsonschema
    except ImportError:
        return "not run (no jsonschema in %s)" % sys.executable
    jsonschema.Draft4Validator(read_json(sp)).validate(doc)
    return "valid"


# ------------------------------------------------------------------------------------------------ breakdown
def breakdown(work, ws):
    """Run with the Action's interpreter: the time of each part of the select and render steps, in-process, on the
    run's own selection and verdict (from the run's work snapshot)."""
    from wrapper import outputs, render, selection
    sel = read_json(os.path.join(work, "selection.json"))
    out = {"python": "%d.%d.%d" % sys.version_info[:3]}
    t = time.monotonic()
    selection.select("paid", ws, {"scan": sel.get("scan") or "", "files": "\n".join(sel["inputs"]["files"]),
                                  "include": "\n".join(sel["inputs"]["include"]),
                                  "exclude": "\n".join(sel["inputs"]["exclude"])})
    out["select"] = round(time.monotonic() - t, 3)
    vp = os.path.join(work, "verdicts.json")
    if not os.path.isfile(vp):
        return out
    t = time.monotonic()
    v = read_json(vp)
    out["load_verdict"] = round(time.monotonic() - t, 3)
    fo = sel.get("fail_on") or []
    for name, fn in (("summary", lambda: render.summary(v, sel, {"state": "PAID_VERIFIED"}, "paid", [], [], {})),
                     ("annotations", lambda: render.annotations(v, "paid", fo)),
                     ("sarif", lambda: outputs.dumps_sarif(outputs.sarif(v, fo, ws))),
                     ("junit", lambda: outputs.junit(v, fo, bool(sel.get("fail_on_not_judgeable")))),
                     ("scan_manifest", lambda: json.dumps(outputs.scan_manifest(sel), indent=1))):
        t = time.monotonic()
        fn()
        out[name] = round(time.monotonic() - t, 3)
    return out


def run_breakdown(rep, ws):
    p = subprocess.run([action_python(), "-E", "-s", os.path.abspath(__file__), "breakdown", rep["work_snapshot"], ws],
                       cwd=ACTION, capture_output=True, text=True)
    if p.returncode:
        return {"error": p.stderr[-500:]}
    return json.loads(p.stdout)


# ------------------------------------------------------------------------------------------------ argv
def argv_bytes(cmd, env):
    """Bytes execve() is given: the strings (with their NUL) and the pointer arrays (8 bytes each, +1 NULL)."""
    a = sum(len(os.fsencode(x)) + 1 for x in cmd)
    e = sum(len(os.fsencode("%s=%s" % kv)) + 1 for kv in env.items())
    return {"argc": len(cmd), "argv_strings": a, "env_count": len(env), "env_strings": e,
            "pointers": 8 * (len(cmd) + 1 + len(env) + 1), "total": a + e + 8 * (len(cmd) + 1 + len(env) + 1)}


def detect_env(rep):
    """The environment the detect step's child gets in run_local (run_local's base + the step's env, minus FP_*)."""
    from wrapper import detect
    base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    base.update(GITHUB_WORKSPACE="x" * len(rep["ws"]), GITHUB_ACTION_PATH=rep["action_dir"],
                RUNNER_TEMP=rep["runner_temp"], GITHUB_ACTIONS="true", CI="true",
                GITHUB_OUTPUT=os.path.join(tempfile.gettempdir(), "fp-steps-xxxxxxxx", "detect.output"),
                GITHUB_STEP_SUMMARY=os.path.join(tempfile.gettempdir(), "fp-steps-xxxxxxxx", "detect.summary"))
    return detect.child_env(base)


def host_exec_limit(n_args, env):
    """Largest per-argument length L for which exec of /usr/bin/true with n_args arguments of L bytes succeeds on this
    host (binary search; E2BIG above it). Returns (L, total bytes at L by argv_bytes)."""
    lo, hi = 0, 4096
    while lo < hi:
        mid = (lo + hi + 1) // 2
        try:
            subprocess.run(["/usr/bin/true"] + ["a" * mid] * n_args, env=env, check=True)
            lo = mid
        except OSError:
            hi = mid - 1
    return lo, argv_bytes(["/usr/bin/true"] + ["a" * lo] * n_args, env)["total"]


def windows_cmdline(files, ws="D:\\a\\example-monorepo-app\\example-monorepo-app",
                    py="C:\\hostedtoolcache\\windows\\Python\\3.12.10\\x64\\python.exe",
                    out="D:\\a\\_temp\\flagparity.AbCdEfGh\\verdicts.json"):
    """Characters of the command line Python's subprocess would build on Windows (list2cmdline) for the detector,
    with GitHub-runner-like paths (illustrative: the real paths are not measured here)."""
    cmd = [py, "-E", "-s", "-m", "flagparity", "check"] + [ws + "\\" + f.replace("/", "\\") for f in files] + \
          ["--root", ws, "--out", out]
    return len(subprocess.list2cmdline(cmd))


def windows_max_files(files, **kw):
    lo, hi = 0, len(files)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if windows_cmdline(files[:mid], **kw) < WINDOWS_CMDLINE_MAX:
            lo = mid
        else:
            hi = mid - 1
    return lo


def linux_bytes(files, env_bytes, ws="/home/runner/work/example-monorepo-app/example-monorepo-app",
                py="/opt/hostedtoolcache/Python/3.12.10/x64/bin/python",
                out="/home/runner/work/_temp/flagparity.AbCdEfGh/verdicts.json"):
    cmd = [py, "-E", "-s", "-m", "flagparity", "check"] + [ws + "/" + f for f in files] + ["--root", ws, "--out", out]
    a = argv_bytes(cmd, {})
    return a["argv_strings"] + 8 * (len(cmd) + 1) + env_bytes


# ------------------------------------------------------------------------------------------------ measurements
def _tmp(prefix):
    return tempfile.mkdtemp(prefix=prefix)


def measure_scan(kind, cli_check=False):
    from wrapper import detect
    ws = os.path.join(_tmp("fp-t6-"), "ws")
    t = time.monotonic()
    desc = build(kind, ws)
    desc["build_seconds"] = round(time.monotonic() - t, 3)
    rep = timed_run(ws, {"scan": "repo"})
    rep["ws"] = ws
    out = {"corpus": desc, "exit_code": rep["exit_code"], "seconds_total": rep["seconds_total"],
           "step_seconds": rep["step_seconds"], "outputs": {k: rep["outputs"][k] for k in
                                                            ("licence-state", "gate", "detected-count")}}
    man = read_json(rep["outputs"]["scan-manifest-path"])
    out["manifest_counts"] = man["counts"]
    v = read_json(rep["outputs"]["verdict-path"])
    out["verdict"] = {"files": len(v["files"]), "identified": sum(1 for f in v["files"] if f.get("format")),
                      "bytes": os.path.getsize(rep["outputs"]["verdict-path"]),
                      "flags": sum(len(f["flags"]) for f in v["files"])}
    s = read_json(rep["outputs"]["sarif-path"])
    out["sarif"] = {"bytes": os.path.getsize(rep["outputs"]["sarif-path"]), "results": len(s["runs"][0]["results"]),
                    "truncated": s["runs"][0]["properties"]["truncated"]}
    out["junit_bytes"] = os.path.getsize(rep["outputs"]["junit-path"])
    out["summary_bytes"] = len(rep["summary"].encode("utf-8"))
    out["internal_errors"] = [a["message"] for a in rep["annotations"] if "internal error" in a.get("message", "")]
    out["breakdown"] = run_breakdown(rep, ws)
    sel = read_json(os.path.join(rep["work_snapshot"], "selection.json"))
    cmd = detect.command(action_python(), sel["files"], ws, os.path.join(rep["work_snapshot"], "verdicts.json"))
    env = detect_env(rep)
    rels = sel["files"]
    out["argv"] = {"this_host": argv_bytes(cmd, env), "ws_path_bytes": len(ws),
                   "mean_rel_path_bytes": round(sum(len(f.encode()) for f in rels) / len(rels), 1),
                   "max_rel_path_bytes": max(len(f.encode()) for f in rels),
                   "linux_runner_like": linux_bytes(rels, argv_bytes([], env)["env_strings"]),
                   "windows_runner_like_chars": windows_cmdline(rels),
                   "windows_max_files": windows_max_files(rels)}
    if cli_check:
        ref, secs = cli_reference(sel["files"], ws, os.path.join(_tmp("fp-t6-ref-"), "ref.json"))
        out["i1_byte_identical"] = ref == read_bytes(rep["outputs"]["verdict-path"])
        out["cli_reference_seconds"] = secs
    shutil.rmtree(os.path.dirname(ws), ignore_errors=True)
    return out


def measure_host_limit():
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "TMPDIR") if k in os.environ}
    L, total = host_exec_limit(SCAN_TOTAL, env)
    try:
        sc = os.sysconf("SC_ARG_MAX")
    except (ValueError, OSError):
        sc = None
    return {"sysconf_arg_max": sc, "probe_args": SCAN_TOTAL, "probe_env_strings": argv_bytes([], env)["env_strings"],
            "max_arg_len_that_execs": L, "argv_bytes_at_max": total, "platform": sys.platform}


def measure_argv_long():
    """5,000 files whose paths are long enough to exceed this host's limit: what the Action does."""
    ws = os.path.join(_tmp("fp-t6-"), "ws")
    desc = build("argv-long", ws)
    rep = timed_run(ws, {"scan": "repo"})
    rep["ws"] = ws
    from wrapper import detect
    sel = read_json(os.path.join(rep["work_snapshot"], "selection.json"))
    cmd = detect.command(action_python(), sel["files"], ws, "x")
    out = {"corpus": desc, "selected": len(sel["files"]), "argv": argv_bytes(cmd, detect_env(rep)),
           "exit_code": rep["exit_code"], "outputs": {k: rep["outputs"][k] for k in ("gate", "detected-count",
                                                                                  "verdict-path", "sarif-path")},
           "annotations": [a["message"] for a in rep["annotations"]],
           "summary_head": rep["summary"][:900], "seconds_total": rep["seconds_total"]}
    shutil.rmtree(os.path.dirname(ws), ignore_errors=True)
    return out


def measure_sarif(cli_check=False):
    from wrapper import outputs
    ws = os.path.join(_tmp("fp-t6-"), "ws")
    desc = build("sarif", ws)
    rep = timed_run(ws, {"scan": "repo", "fail-on": "F1"})
    o = rep["outputs"]
    v = read_json(o["verdict-path"])
    doc = read_json(o["sarif-path"])
    exp = expected_results(v, ["F1"])
    got = [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["flag"],
            r["properties"]["class"], r["level"]) for r in doc["runs"][0]["results"]]
    by = {}
    for e in exp:
        by[e[3]] = by.get(e[3], 0) + 1
    kept_set = set(got)
    order_ok = True
    seen_partial = False
    for lvl in ("error", "warning", "note"):  # README: error first, then warning, then note
        lv = [e for e in exp if e[3] == lvl]
        k = [e for e in lv if e in kept_set]
        if seen_partial and k:
            order_ok = False
        if len(k) < len(lv):
            seen_partial = True
            if k != lv[:len(k)]:  # inside a level: verdict order
                order_ok = False
    out = {"corpus": desc, "exit_code": rep["exit_code"], "seconds_total": rep["seconds_total"],
           "step_seconds": rep["step_seconds"],
           "detections_in_verdict": {"total": len(exp), "by_level": dict(sorted(by.items()))},
           "sarif_bytes": os.path.getsize(o["sarif-path"]), "sarif_results": len(got),
           "sarif_by_level": sarif_levels(doc), "truncated": doc["runs"][0]["properties"]["truncated"],
           "kept_is_subsequence_in_verdict_order": got == [e for e in exp if e in kept_set],
           "level_order_as_documented": order_ok,
           "dropped_matches": doc["runs"][0]["properties"]["truncated"]["dropped"] == len(exp) - len(got),
           "limits": {"results": outputs.SARIF_MAX_RESULTS, "bytes": outputs.SARIF_MAX_BYTES}}
    t = time.monotonic()
    out["schema"] = validate_sarif(doc)
    out["schema_seconds"] = round(time.monotonic() - t, 3)
    # untruncated size (in-process, the cap disabled) for the record
    keep_b, keep_r = outputs.SARIF_MAX_BYTES, outputs.SARIF_MAX_RESULTS
    try:
        outputs.SARIF_MAX_BYTES, outputs.SARIF_MAX_RESULTS = 10 ** 15, 10 ** 9
        untr = outputs.dumps_sarif(outputs.sarif(v, ["F1"], ws)).encode("utf-8")
        out["untruncated_bytes"] = len(untr)
        out["untruncated_results"] = len(json.loads(untr)["runs"][0]["results"])
        # the 25,000-result cap, at its real value, with the byte cap lifted
        outputs.SARIF_MAX_RESULTS = keep_r
        cdoc = outputs.sarif(v, ["F1"], ws)
        cres = cdoc["runs"][0]["results"]
        cgot = [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["properties"]["flag"],
                 r["properties"]["class"], r["level"]) for r in cres]
        cset = set(cgot)
        out["count_cap_only"] = {"results": len(cres), "by_level": sarif_levels(cdoc),
                                 "truncated": cdoc["runs"][0]["properties"]["truncated"],
                                 "kept_errors_and_warnings_all": all(e in cset for e in exp if e[3] != "note"),
                                 "kept_notes_are_first_in_verdict_order":
                                     [e for e in exp if e[3] == "note" and e in cset] ==
                                     [e for e in exp if e[3] == "note"][:sum(1 for e in cgot if e[3] == "note")],
                                 "bytes": len(outputs.dumps_sarif(cdoc).encode("utf-8")),
                                 "schema": validate_sarif(cdoc)}
        # one more result would exceed 10 MB (maximality of the byte cut)
        outputs.SARIF_MAX_BYTES, outputs.SARIF_MAX_RESULTS = keep_b, keep_r
        res = [r for r in json.loads(untr)["runs"][0]["results"]]
        order = sorted(range(len(res)), key=lambda i: ({"error": 0, "warning": 1, "note": 2}[res[i]["level"]], i))
        n = len(got)
        nxt = dict(doc, runs=[dict(doc["runs"][0], results=[res[i] for i in sorted(order[:n + 1])],
                                   properties=dict(doc["runs"][0]["properties"],
                                                   truncated=dict(doc["runs"][0]["properties"]["truncated"],
                                                                  dropped=len(res) - n - 1)))])
        out["one_more_result_bytes"] = len(outputs.dumps_sarif(nxt).encode("utf-8"))
    finally:
        outputs.SARIF_MAX_BYTES, outputs.SARIF_MAX_RESULTS = keep_b, keep_r
    # not truncated: verdict, JUnit, summary, detected-count
    ident = [f for f in v["files"] if f.get("format")]
    tests = sum(len(f["flags"]) * 5 for f in ident)
    fails = sum(1 for e in exp if e[2] == "F1")
    jr = __import__("xml.etree.ElementTree", fromlist=["x"]).parse(o["junit-path"]).getroot()
    out["junit"] = {"tests": int(jr.get("tests")), "failures": int(jr.get("failures")),
                    "testcases": sum(1 for _ in jr.iter("testcase")), "failure_elements": sum(1 for _ in jr.iter("failure")),
                    "expected_tests": tests, "expected_failures": fails,
                    "bytes": os.path.getsize(o["junit-path"])}
    gate_classes = [e for e in exp if e[2] != "F5"]
    out["detected_count"] = {"output": o["detected-count"], "expected": str(len(gate_classes))}
    line = [x for x in rep["summary"].splitlines() if x.startswith("Checked **")]
    out["summary_count_line"] = line[0] if line else None
    out["summary_count_line_expected_counts"] = "F1 %d, F3 %d, F5 %d" % (
        sum(1 for e in exp if e[2] == "F1"), sum(1 for e in exp if e[2] == "F3"), sum(1 for e in exp if e[2] == "F5"))
    out["summary_bytes"] = len(rep["summary"].encode("utf-8"))
    if cli_check:
        sel = read_json(os.path.join(rep["work_snapshot"], "selection.json"))
        ref, secs = cli_reference(sel["files"], ws, os.path.join(_tmp("fp-t6-ref-"), "ref.json"))
        out["i1_byte_identical"] = ref == read_bytes(o["verdict-path"])
    out["_ws"] = ws
    out["_rep"] = rep
    return out


def summary_checks(rep, v, label):
    """§ summary: size, which stage applied, the sections kept (first k identified files, in verdict order), the
    number said to be omitted, and that one more section would not fit."""
    from wrapper import render
    text = rep["summary"]
    b = len(text.encode("utf-8"))
    ident = [f for f in v["files"] if f.get("format")]
    heads = [x[4:] for x in text.splitlines() if x.startswith("### ")]
    from wrapper import gh
    exp_heads = [gh.md(f["path"]) for f in ident]
    k = len(heads)
    omitted_line = [x for x in text.splitlines() if "more file section(s) omitted" in x]
    keep = render.SUMMARY_LIMIT_BYTES
    try:
        render.SUMMARY_LIMIT_BYTES = 10 ** 15
        sel = read_json(os.path.join(rep["work_snapshot"], "selection.json"))
        lic = read_json(os.path.join(rep["work_snapshot"], "licence.json"))
        full_ev = len(render.summary(v, sel, lic, "paid", [], gate=_gate(v, sel), outs=_outs(rep)).encode("utf-8"))
    finally:
        render.SUMMARY_LIMIT_BYTES = keep
    out = {"label": label, "bytes": b, "limit": render.SUMMARY_LIMIT_BYTES, "under_limit": b < render.SUMMARY_LIMIT_BYTES,
           "untruncated_bytes_with_evidence": full_ev,
           "evidence_present": "<summary>Evidence</summary>" in text,
           "evidence_omitted_note": "_Evidence omitted to stay under the job-summary size limit._" in text,
           "sections_kept": k, "sections_total": len(ident), "sections_are_first_k": heads == exp_heads[:k],
           "omitted_line": omitted_line[0] if omitted_line else None}
    if k < len(ident):
        nxt = render._file_section(ident[k], False)
        out["next_section_bytes"] = len(nxt.encode("utf-8"))
        out["bytes_plus_next_section"] = b + out["next_section_bytes"]
    return out


def _gate(v, sel):
    from wrapper import outputs
    return outputs.gate_items(v, sel.get("fail_on") or [], bool(sel.get("fail_on_not_judgeable")))


def _outs(rep):
    return {k: rep["outputs"][k] for k in ("verdict-path", "sarif-path", "junit-path", "scan-manifest-path")}


def measure_summary(sarif_result=None):
    out = {}
    ws = os.path.join(_tmp("fp-t6-"), "ws")
    desc = build("summary-evidence", ws)
    rep = timed_run(ws, {"scan": "repo"})
    v = read_json(rep["outputs"]["verdict-path"])
    out["stage1"] = dict(summary_checks(rep, v, "summary-evidence"), corpus=desc,
                         step_summary_file_bytes=len(rep["summary"].encode("utf-8")))
    shutil.rmtree(os.path.dirname(ws), ignore_errors=True)
    if sarif_result is not None:
        rep = sarif_result["_rep"]
        v = read_json(rep["outputs"]["verdict-path"])
        out["stage2"] = summary_checks(rep, v, "sarif")
    return out


def measure(only=None, cli_check=False):
    report = {"host": {"platform": sys.platform, "machine": os.uname().machine,
                       "python_running_script": "%d.%d.%d" % sys.version_info[:3]},
              "action_python": subprocess.run([action_python(), "-V"], capture_output=True, text=True).stdout.strip()}
    want = lambda n: not only or n in only  # noqa: E731
    if want("host-limit"):
        report["host_limit"] = measure_host_limit()
    if want("argv-long"):
        report["argv_long"] = measure_argv_long()
    if want("scan-mixed"):
        report["scan_mixed"] = measure_scan("scan-mixed", cli_check)
    if want("scan-flags"):
        report["scan_flags"] = measure_scan("scan-flags", cli_check)
    sres = None
    if want("sarif") or want("summary"):
        sres = measure_sarif(cli_check)
        report["sarif"] = {k: v for k, v in sres.items() if not k.startswith("_")}
    if want("summary"):
        report["summary"] = measure_summary(sres)
    if sres:
        shutil.rmtree(os.path.dirname(sres["_ws"]), ignore_errors=True)
    return report


def main(argv):
    if argv[:1] == ["corpus"]:
        print(json.dumps(build(argv[1], argv[2]), indent=1))
        return 0
    if argv[:1] == ["breakdown"]:
        print(json.dumps(breakdown(argv[1], argv[2])))
        return 0
    if argv[:1] == ["measure"]:
        out = argv[argv.index("--out") + 1]
        only = argv[argv.index("--only") + 1].split(",") if "--only" in argv else None
        try:
            rep = measure(only, "--cli-check" in argv)
        finally:
            import licence_harness as H
            H.cleanup()
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
