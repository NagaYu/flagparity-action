"""Run action.yml locally, the way the GitHub runner runs a composite action (a minimal re-implementation;
neither `act` nor Docker is used). Test tool only.

  python3 action/tests/run_local.py --workspace DIR --python PY [--inputs JSON] [--action-dir DIR]
                                    [--cache-store DIR] [--runner-temp DIR] [--stop-after STEP_ID] [--report OUT.json]

What is simulated:
  * `uses: actions/setup-python@<sha>`: not executed; its `python-path` output is --python (the requested
    `python-version` is compared with --python's version and a mismatch is reported).
  * `uses: actions/cache/restore@<sha>` and `actions/cache/save@<sha>` (T-5): a local store directory stands in
    for the GitHub cache service (one sub-directory per cache key: `meta.json` and `data/`). Only what the
    pinned version documents is modelled: restore of the exact `key` (`cache-hit` = 'true'), else of the most
    recently created entry whose key starts with a `restore-keys` line (`cache-hit` = 'false'); outputs
    `cache-hit`, `cache-primary-key`, `cache-matched-key`; entries are immutable (saving an existing key is a
    warning, not a failure). Not modelled: branch scopes, versions (the path is the same in every run here),
    compression, the 7-day eviction, the 10 GB limit.
  * `run` steps: written to a file and run with `bash --noprofile --norc -eo pipefail FILE` (GitHub's `shell: bash`),
    with GITHUB_WORKSPACE, GITHUB_ACTION_PATH, GITHUB_OUTPUT (per step), GITHUB_STEP_SUMMARY (per step),
    RUNNER_TEMP and the step's `env`.
  * Expressions: only `inputs.<name>`, `github.action_path`, `steps.<id>.outputs.<name>`, `always()`, and in `if:`
    `&&` of those, `success()` and `<expr> == '<literal>'` / `!=`.
  * After a failed step, later steps run only when their `if:` contains `always()` (GitHub's implicit success()).
  * The work directory (`steps.init.outputs.work`) and the licence cache directory are copied just before the
    `cleanup` step (report `work_snapshot`, `cache_dir_snapshot`), so that tests can read what cleanup removes.
Workflow commands (::warning/::error/::notice) on stdout are parsed into annotations.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ACTION = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ACTION, "vendor"))
import yaml  # noqa: E402  (the bundled pure-Python PyYAML)

EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
CMP = re.compile(r"^(\S+)\s*(==|!=)\s*'([^']*)'$")
TEMP_DIRS = []  # every temporary directory run() creates; the tests remove them (tearDownModule)
CMD = re.compile(r"^::(warning|error|notice)(?: ([^:]*))?::(.*)$")


def _unesc(s):
    return s.replace("%0D", "\r").replace("%0A", "\n").replace("%3A", ":").replace("%2C", ",").replace("%25", "%")


def evaluate(expr, ctx):
    if expr == "always()":
        return True
    m = re.fullmatch(r"inputs\.([A-Za-z0-9_-]+)", expr)
    if m:
        return ctx["inputs"][m.group(1)]
    if expr == "github.action_path":
        return ctx["action_dir"]
    m = re.fullmatch(r"steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)", expr)
    if m:
        return ctx["steps"].get(m.group(1), {}).get("outputs", {}).get(m.group(2), "")
    raise ValueError("expression not supported by run_local: %r" % expr)


def substitute(text, ctx):
    return EXPR.sub(lambda m: str(evaluate(m.group(1), ctx)), str(text))


def condition(cond, ctx):
    """(run?, has_status_function) for an `if:` value of the supported form."""
    m = EXPR.fullmatch(cond)
    body = m.group(1) if m else cond
    ok, status = True, False
    for term in [t.strip() for t in body.split("&&")]:
        if term == "always()":
            status = True
        elif term == "success()":
            ok = ok and not ctx["failed"]
        else:
            c = CMP.match(term)
            if not c:
                raise ValueError("if: %r not supported by run_local" % cond)
            v = str(evaluate(c.group(1), ctx))
            ok = ok and ((v == c.group(3)) if c.group(2) == "==" else (v != c.group(3)))
    if not status and ctx["failed"]:
        ok = False
    return ok, status


# ------------------------------------------------------------------------------------------ cache store (T-5)
def _entries(store):
    out = []
    for name in os.listdir(store) if os.path.isdir(store) else []:
        meta = os.path.join(store, name, "meta.json")
        if os.path.isfile(meta):
            with open(meta, encoding="utf-8") as fh:
                out.append(json.load(fh))
    return out


def seed_cache(store, key, files, created_ns):
    """Put an entry into the store the way a previous run's save would have (test material)."""
    d = os.path.join(store, key)
    os.makedirs(os.path.join(d, "data"))
    for rel, data in files.items():
        with open(os.path.join(d, "data", rel), "wb") as fh:
            fh.write(data)
    with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump({"key": key, "created_ns": created_ns}, fh)


def cache_restore(store, path, key, restore_keys):
    matched = None
    if os.path.isfile(os.path.join(store, key, "meta.json")):
        matched = key
    else:
        for prefix in [x.strip() for x in restore_keys.splitlines() if x.strip()]:
            cands = [e for e in _entries(store) if e["key"].startswith(prefix)]
            if cands:
                matched = max(cands, key=lambda e: e["created_ns"])["key"]
                break
    if matched:
        os.makedirs(path, exist_ok=True)
        src = os.path.join(store, matched, "data")
        for name in os.listdir(src):
            shutil.copy2(os.path.join(src, name), os.path.join(path, name))
    return {"cache-hit": "true" if matched == key else "false", "cache-primary-key": key,
            "cache-matched-key": matched or ""}


def cache_save(store, path, key):
    """Returns (saved, warning | None). Like the real save, never fails the step."""
    if os.path.isfile(os.path.join(store, key, "meta.json")):
        return False, "Failed to save: cache entry %s already exists (run_local)" % key
    if not os.path.isdir(path) or not os.listdir(path):
        return False, "Path Validation Error: nothing to save at %s (run_local)" % path
    os.makedirs(store, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".saving-", dir=store)
    shutil.copytree(path, os.path.join(tmp, "data"))
    with open(os.path.join(tmp, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump({"key": key, "created_ns": time.time_ns()}, fh)
    try:
        os.rename(tmp, os.path.join(store, key))
    except OSError:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, "Failed to save: another job created cache entry %s first (run_local)" % key
    return True, None


def read_outputs(path):
    out = {}
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line and "=" not in line.split("<<", 1)[0]:
            name, delim = line.split("<<", 1)
            buf = []
            i += 1
            while lines[i] != delim:
                buf.append(lines[i])
                i += 1
            out[name] = "\n".join(buf)
        elif "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
        i += 1
    return out


def run(workspace, python, inputs=None, runner_temp=None, stop_after=None, extra_env=None, action_dir=None,
        licence_key=None, cache_store=None):
    action_dir = action_dir or ACTION
    with open(os.path.join(action_dir, "action.yml"), encoding="utf-8") as fh:
        meta = yaml.safe_load(fh)
    declared = meta.get("inputs", {})
    given = dict(inputs or {})
    if licence_key is not None:
        given["licence-key"] = licence_key
    unknown = sorted(set(given) - set(declared))
    if unknown:
        raise ValueError("unknown input(s): %s" % ", ".join(unknown))
    ctx = {"inputs": {k: str(given.get(k, v.get("default", ""))) for k, v in declared.items()}, "steps": {},
           "action_dir": action_dir, "failed": False}
    if not runner_temp:
        runner_temp = tempfile.mkdtemp(prefix="fp-runner-temp-")
        TEMP_DIRS.append(runner_temp)
    if cache_store is None:
        cache_store = tempfile.mkdtemp(prefix="fp-cache-store-")
        TEMP_DIRS.append(cache_store)
    steps_dir = tempfile.mkdtemp(prefix="fp-steps-")
    snapshot_root = tempfile.mkdtemp(prefix="fp-snapshot-")
    TEMP_DIRS.append(snapshot_root)
    base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR") if k in os.environ}
    base.update(GITHUB_WORKSPACE=os.path.abspath(workspace), GITHUB_ACTION_PATH=action_dir, RUNNER_TEMP=runner_temp,
                GITHUB_ACTIONS="true", CI="true")
    base.update(extra_env or {})
    report = {"steps": [], "annotations": [], "summary": "", "stdout": "", "notes": [], "runner_temp": runner_temp,
              "cache_store": cache_store, "cache_events": [], "action_dir": action_dir}
    failed = None
    for n, step in enumerate(meta["runs"]["steps"]):
        sid = step.get("id", "step%d" % n)
        if "if" in step:
            go, _ = condition(str(step["if"]).strip(), ctx)
        else:
            go = not ctx["failed"]
        if not go:
            report["steps"].append({"id": sid, "outcome": "skipped"})
            ctx["steps"][sid] = {"outputs": {}}
            continue
        if sid == "cleanup":
            work = ctx["steps"].get("init", {}).get("outputs", {}).get("work")
            if work and os.path.isdir(work):
                shutil.copytree(work, os.path.join(snapshot_root, "work"))
                report["work_snapshot"] = os.path.join(snapshot_root, "work")
            cpath = ctx["steps"].get("licence-prep", {}).get("outputs", {}).get("cache-path")
            if cpath and os.path.isdir(cpath):
                shutil.copytree(cpath, os.path.join(snapshot_root, "cache-dir"))
                report["cache_dir_snapshot"] = os.path.join(snapshot_root, "cache-dir")
        if "uses" in step:
            uses = step["uses"]
            w = {k: substitute(v, ctx) for k, v in (step.get("with") or {}).items()}
            if uses.startswith("actions/cache/restore@"):
                outs = cache_restore(cache_store, w["path"], w["key"], w.get("restore-keys", ""))
                ctx["steps"][sid] = {"outputs": outs}
                report["cache_events"].append({"op": "restore", "key": w["key"], "matched": outs["cache-matched-key"],
                                               "hit": outs["cache-hit"]})
                report["steps"].append({"id": sid, "outcome": "simulated", "uses": uses})
                continue
            if uses.startswith("actions/cache/save@"):
                saved, warn = cache_save(cache_store, w["path"], w["key"])
                if warn:
                    report["annotations"].append({"level": "warning", "message": warn})
                ctx["steps"][sid] = {"outputs": {}}
                report["cache_events"].append({"op": "save", "key": w["key"], "saved": saved})
                report["steps"].append({"id": sid, "outcome": "simulated", "uses": uses})
                continue
            if not uses.startswith("actions/setup-python@"):
                raise ValueError("uses: %s not supported by run_local" % uses)
            want = str(step.get("with", {}).get("python-version", ""))
            have = subprocess.run([python, "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"],
                                  capture_output=True, text=True, check=True).stdout.strip()
            if want and not (have == want or have.startswith(want + ".")):
                report["notes"].append("setup-python asks for %s; local python is %s" % (want, have))
            ctx["steps"][sid] = {"outputs": {"python-path": python, "python-version": have}}
            report["steps"].append({"id": sid, "outcome": "simulated", "uses": uses, "python": have})
            continue
        if step.get("shell") != "bash":
            raise ValueError("step %s: only shell: bash is supported" % sid)
        out_f = os.path.join(steps_dir, "%s.output" % sid)
        sum_f = os.path.join(steps_dir, "%s.summary" % sid)
        scr_f = os.path.join(steps_dir, "%s.sh" % sid)
        open(out_f, "w").close()
        open(sum_f, "w").close()
        with open(scr_f, "w", encoding="utf-8") as fh:
            fh.write(substitute(step["run"], ctx))
        env = dict(base)
        env.update({k: substitute(v, ctx) for k, v in (step.get("env") or {}).items()})
        env.update(GITHUB_OUTPUT=out_f, GITHUB_STEP_SUMMARY=sum_f)
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", scr_f], env=env,
                           cwd=os.path.abspath(workspace), capture_output=True, text=True)
        for line in p.stdout.splitlines():
            m = CMD.match(line)
            if m:
                props = {}
                for kv in (m.group(2) or "").split(","):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        props[k] = _unesc(v)
                report["annotations"].append({"level": m.group(1), "message": _unesc(m.group(3)), **props})
            else:
                report["stdout"] += line + "\n"
        with open(sum_f, encoding="utf-8") as fh:
            report["summary"] += fh.read()
        ctx["steps"][sid] = {"outputs": read_outputs(out_f)}
        report["steps"].append({"id": sid, "outcome": "success" if p.returncode == 0 else "failure",
                                "exit_code": p.returncode, "stderr": p.stderr[-2000:]})
        if p.returncode != 0 and failed is None:
            failed = p.returncode
            ctx["failed"] = True
        if stop_after and sid == stop_after:
            report["stopped_after"] = sid
            break
    report["work"] = ctx["steps"].get("init", {}).get("outputs", {}).get("work")
    report.setdefault("work_snapshot", report["work"])  # stopped before cleanup: the work directory itself
    report["step_outputs"] = {k: v["outputs"] for k, v in ctx["steps"].items()}
    report["outputs"] = {k: substitute(v.get("value", ""), ctx) for k, v in (meta.get("outputs") or {}).items()}
    report["exit_code"] = failed or 0
    shutil.rmtree(steps_dir, ignore_errors=True)
    return report


def main(argv):
    def opt(name, default=None):
        return argv[argv.index(name) + 1] if name in argv else default
    rep = run(opt("--workspace"), opt("--python", sys.executable), json.loads(opt("--inputs", "{}")),
              opt("--runner-temp"), opt("--stop-after"), action_dir=opt("--action-dir"), cache_store=opt("--cache-store"))
    text = json.dumps(rep, indent=1, ensure_ascii=False)
    if opt("--report"):
        with open(opt("--report"), "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return rep["exit_code"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
