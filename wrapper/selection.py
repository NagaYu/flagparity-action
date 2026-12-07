"""Step ② select (BUSINESS-PHASE1-DESIGN.md §1.1, §3.2, §4.2).

free: only paths listed in `files`; globs, `scan`, `include`, `exclude` are ignored with a warning; the valid
      paths are sorted and the first FREE_FILE_LIMIT (3) are checked; the rest are only counted.
paid: `files` (literal paths and globs) and `scan: repo` (.json/.yml/.yaml under the workspace), `include`,
      `exclude`, `max-files`, `max-file-bytes`. Symlinks are never followed.
      The gate settings (`fail-on`, `fail-on-not-judgeable`) and `out-dir` are parsed here too (T-3).

Input errors (§4.4: exit code 2 in the paid tier, never in the free tier):
  input_errors   literal `files` entries that cannot be checked (not found, outside the workspace, a symlink)
  config_errors  paid-tier input values that are not valid (`fail-on` entry, `max-files`, `scan`, `on-error`, ...).
                 The run continues with the default for that input, and the paid step exits 2.

The format is never identified here (D-1 belongs to the detector): every selected file goes to the detector.
"""
import os
import posixpath
import re

FREE_FILE_LIMIT = 3
SCAN_EXTENSIONS = (".json", ".yml", ".yaml")  # the extensions core.identify (D-1) handles
DEFAULT_EXCLUDED_DIRS = (".git", "node_modules", "vendor", "dist")  # §4.2 "など": the list is provisional
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 1048576
GATE_CLASSES = ("F1", "F2", "F3", "F4", "F7")
GLOB_CHARS = set("*?[")


def _lines(s):
    return [x.strip() for x in (s or "").splitlines() if x.strip()]


def glob_regex(pattern):
    """Path glob over workspace-relative POSIX paths: `**` as a whole segment matches zero or more directories,
    `*` and `?` do not cross `/`, `[...]` is a character class. The whole path must match."""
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
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _is_glob(entry):
    return any(c in GLOB_CHARS for c in entry)


def _norm_literal(entry, ws):
    """Workspace-relative POSIX path for a literal `files` entry, or (None, reason)."""
    p = entry.replace("\\", "/")
    if posixpath.isabs(p) or os.path.isabs(entry):
        absp = os.path.normpath(entry)
        wsn = os.path.normpath(ws)
        if absp != wsn and not absp.startswith(wsn.rstrip(os.sep) + os.sep):
            return None, "outside the workspace"
        p = os.path.relpath(absp, wsn).replace(os.sep, "/")
    p = posixpath.normpath(p)
    if p in (".", "") or p == ".." or p.startswith("../"):
        return None, "outside the workspace"
    full = os.path.join(ws, *p.split("/"))
    if os.path.islink(full):
        return None, "a symbolic link (not followed)"
    real_ws = os.path.realpath(ws)
    real = os.path.realpath(full)
    if real != real_ws and not real.startswith(real_ws.rstrip(os.sep) + os.sep):
        return None, "outside the workspace"
    if not os.path.isfile(full):
        return None, "not found (or not a regular file)"
    return p, None


def _int_input(raw, default, name, problems):
    raw = (raw or "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
        if v > 0:
            return v
    except ValueError:
        pass
    problems.append("`%s: %s` is not a positive integer; using %d" % (name, raw, default))
    return default


def _choice(raw, name, allowed, default, problems):
    v = (raw or "").strip().lower()
    if not v:
        return default
    if v in allowed:
        return v
    problems.append("`%s: %s` is not %s; using %s" % (name, v, " or ".join(allowed), default))
    return default


def parse_fail_on(raw, problems):
    raw = (raw or "").strip()
    if not raw:
        return list(GATE_CLASSES)
    if raw.lower() == "none":
        return []
    out = []
    for c in raw.split(","):
        c = c.strip().upper()
        if c in GATE_CLASSES:
            if c not in out:
                out.append(c)
        elif c:
            problems.append("`fail-on` entry %r is not one of %s (or `none`); ignored" % (c, ", ".join(GATE_CLASSES)))
    return out


def glob_ignored(entry):
    """The free tier's warning for a glob in `files` (one per entry; render shows the first LIST_LIMIT, J-77)."""
    return "glob %r is ignored in the free tier: list file paths explicitly" % entry


def select(mode, ws, inputs):
    """inputs: dict with keys files, scan, include, exclude, max_files, max_file_bytes, fail_on, on_error.
    Returns the selection document."""
    warnings = []
    input_errors = []
    config_errors = []
    # in the free tier an invalid value is only a warning (the free tier never exits non-zero for inputs, R-5)
    bad = warnings if mode == "free" else config_errors
    on_error = _choice(inputs.get("on_error"), "on-error", ("warn", "fail"), "warn", bad)
    on_licence_loss = _choice(inputs.get("on_licence_loss"), "on-licence-loss", ("free", "fail"), "free", bad)
    entries = _lines(inputs.get("files"))
    doc = {"mode": mode, "files": [], "warnings": warnings, "input_errors": input_errors,
           "config_errors": config_errors, "on_error": on_error, "on_licence_loss": on_licence_loss,
           "inputs": {"files": entries, "include": _lines(inputs.get("include")),
                      "exclude": _lines(inputs.get("exclude"))}}

    if mode == "free":
        for name in ("scan", "include", "exclude"):
            if (inputs.get(name) or "").strip():
                warnings.append("`%s` is ignored in the free tier (paid: repository scan, include/exclude globs)" % name)
        if (inputs.get("fail_on") or "").strip():
            warnings.append("`fail-on` is ignored in the free tier: the free tier never fails the job (exit code 0)")
        if (inputs.get("fail_on_not_judgeable") or "").strip().lower() not in ("", "false"):
            warnings.append("`fail-on-not-judgeable` is ignored in the free tier: the free tier never fails the job")
        if (inputs.get("out_dir") or "").strip():
            warnings.append("`out-dir` is ignored in the free tier: no machine-readable output (verdict JSON, SARIF, "
                            "JUnit, scan manifest) is written")
        if on_error == "fail":
            warnings.append("`on-error: fail` is ignored in the free tier: the free tier never fails the job (exit code 0)")
        valid = []
        ignored_globs = doc["ignored_globs"] = []  # one warning each, shown by render up to LIST_LIMIT (J-77)
        for e in entries:
            if _is_glob(e):
                ignored_globs.append(e)
                continue
            rel, why = _norm_literal(e, ws)
            if rel is None:
                input_errors.append({"entry": e, "reason": why})
            elif rel not in valid:
                valid.append(rel)
        valid.sort()
        doc["files"] = valid[:FREE_FILE_LIMIT]
        doc["not_checked_free_limit"] = len(valid) - len(doc["files"])
        doc["fail_on"] = []
        doc["fail_on_not_judgeable"] = False
        doc["out_dir"] = None
        return doc

    # ---------------------------------------------------------------- paid
    fail_on = parse_fail_on(inputs.get("fail_on"), config_errors)
    fail_on_nj = _choice(inputs.get("fail_on_not_judgeable"), "fail-on-not-judgeable", ("false", "true"), "false",
                         config_errors) == "true"
    max_files = _int_input(inputs.get("max_files"), DEFAULT_MAX_FILES, "max-files", config_errors)
    max_bytes = _int_input(inputs.get("max_file_bytes"), DEFAULT_MAX_FILE_BYTES, "max-file-bytes", config_errors)
    scan = (inputs.get("scan") or "").strip().lower()
    if scan not in ("", "repo"):
        config_errors.append("`scan: %s` is not supported (only `repo`); no scan" % scan)
        scan = ""
    includes = [glob_regex(p) for p in _lines(inputs.get("include"))]
    excludes = [glob_regex(p) for p in _lines(inputs.get("exclude"))]
    literal, globs = [], []
    for e in entries:
        if _is_glob(e):
            globs.append(glob_regex(e))
        else:
            rel, why = _norm_literal(e, ws)
            if rel is None:
                input_errors.append({"entry": e, "reason": why})
            elif rel not in literal:
                literal.append(rel)

    skipped = []
    walked = []
    if globs or scan:
        prune = not globs and not includes  # only then can default-excluded directories be skipped unseen
        for d, dirs, names in os.walk(ws, followlinks=False):
            if prune:
                dirs[:] = [x for x in dirs if x not in DEFAULT_EXCLUDED_DIRS]
            dirs.sort()
            for name in sorted(names):
                full = os.path.join(d, name)
                walked.append((os.path.relpath(full, ws).replace(os.sep, "/"), full))

    found = []
    for rel, full in walked:
        by_glob = any(g.match(rel) for g in globs)
        by_scan = False
        if scan and rel.lower().endswith(SCAN_EXTENSIONS):
            if includes:
                by_scan = any(g.match(rel) for g in includes)
            else:
                by_scan = not any(part in DEFAULT_EXCLUDED_DIRS for part in rel.split("/")[:-1])
        if not (by_glob or by_scan) or rel in literal:
            continue
        if os.path.islink(full):
            skipped.append({"path": rel, "reason": "symlink"})
            continue
        if any(g.match(rel) for g in excludes):
            skipped.append({"path": rel, "reason": "exclude"})
            continue
        try:
            size = os.path.getsize(full)
        except OSError:
            skipped.append({"path": rel, "reason": "unreadable"})
            continue
        if size > max_bytes:
            skipped.append({"path": rel, "reason": "size"})
            continue
        found.append(rel)

    chosen = sorted(set(literal) | set(found))
    if len(chosen) > max_files:
        for rel in chosen[max_files:]:
            skipped.append({"path": rel, "reason": "limit"})
        chosen = chosen[:max_files]
    doc.update(files=chosen, fail_on=fail_on, fail_on_not_judgeable=fail_on_nj,
               skipped=sorted(skipped, key=lambda x: x["path"]),
               found=len(set(literal) | set(found)), scan=scan or None, max_files=max_files,
               max_file_bytes=max_bytes, out_dir=(inputs.get("out_dir") or "").strip() or None,
               default_excluded_dirs=list(DEFAULT_EXCLUDED_DIRS) if (scan and not includes) else [])
    return doc
