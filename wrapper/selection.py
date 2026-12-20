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

ACTION-AUDIT.md §2.3-§2.6 (AA-3 to AA-6), paid tier:
  AA-3  a glob that is not a valid pattern (`[]`, `[z-a]`) in `files`, `include` or `exclude` is a config error
        (exit 2) and is left out; it used to stop the step (internal error, exit 0).
  AA-4  an `out-dir` with a line break is a config error; the default out-dir is used.
  AA-5  a glob in `files` that matches no file, or that does not match the file whose name it spells literally
        (`flags/[prod].json`), gets a warning; `[[]`, `[*]`, `[?]` match `[`, `*`, `?` literally.
  AA-6  globs are matched in time linear in the path (Glob: a lazily built DFA), not by a backtracking regular
        expression, so repeated `**/` cannot make the step take minutes.
"""
import os
import posixpath
import re
import warnings as _warnings

FREE_FILE_LIMIT = 3
SCAN_EXTENSIONS = (".json", ".yml", ".yaml")  # the extensions core.identify (D-1) handles
DEFAULT_EXCLUDED_DIRS = (".git", "node_modules", "vendor", "dist")  # §4.2 "など": the list is provisional
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 1048576
GATE_CLASSES = ("F1", "F2", "F3", "F4", "F7")
GLOB_CHARS = set("*?[")


def _lines(s):
    return [x.strip() for x in (s or "").splitlines() if x.strip()]


class GlobError(ValueError):
    """A glob that is not a valid pattern (AA-3): a character class that is empty or has a reversed range."""


# token kinds of a glob
_LIT, _ONE, _CLASS, _STAR, _DSTAR, _ANY = range(6)


def _class_rx(body):
    """One character class `[body]` as a compiled regular expression (`!` / `^` first = negation, as before)."""
    if body[:1] in ("!", "^"):
        body = "^" + body[1:]
    # `\` is literal; `[` inside a class is literal (escaped so that `re` does not warn about nested sets)
    src = "[" + body.replace("\\", "\\\\").replace("[", "\\[") + "]"
    try:
        with _warnings.catch_warnings():
            _warnings.simplefilter("ignore")
            return re.compile(src)
    except re.error as e:
        raise GlobError(str(e)) from None


def _tokens(pattern):
    """The glob grammar (unchanged): `**/` as a whole segment = zero or more directories (`(?:[^/]+/)*`), `**` as
    the whole last segment = the rest of the path (`.*`), `*` = `[^/]*`, `?` = `[^/]`, `[...]` = a character class
    (`[!...]` / `[^...]` negated; `]` right after `[`, `[!` or `[^` is part of the class; a `[` without a closing `]`
    is literal), anything else literal. A leading `./` is ignored."""
    pat = pattern.strip()
    while pat.startswith("./"):
        pat = pat[2:]
    out = []
    i, n = 0, len(pat)
    while i < n:
        if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
            out.append((_DSTAR, None))
            i += 3
        elif pat.startswith("**", i) and (i == 0 or pat[i - 1] == "/") and i + 2 == n:
            out.append((_ANY, None))
            i += 2
        elif pat[i] == "*":
            out.append((_STAR, None))
            i += 1
        elif pat[i] == "?":
            out.append((_ONE, None))
            i += 1
        elif pat[i] == "[":
            j = pat.find("]", i + 2 if pat.startswith("[!", i) or pat.startswith("[^", i) else i + 1)
            if j == -1:
                out.append((_LIT, "["))
                i += 1
            else:
                out.append((_CLASS, _class_rx(pat[i + 1:j])))
                i = j + 1
        else:
            out.append((_LIT, pat[i]))
            i += 1
    return out


class Glob:
    """A compiled path glob over workspace-relative POSIX paths; the whole path must match. Matching simulates the
    glob's automaton and caches its transitions (a lazily built DFA), so it takes time linear in the path whatever
    the pattern (AA-6). A state is 2*t (before token t) or 2*t+1 (inside a directory name consumed by `**/` token t).
    Raises GlobError for an invalid character class."""

    def __init__(self, pattern):
        self.pattern = pattern
        self._toks = _tokens(pattern)
        self._accept = 2 * len(self._toks)
        self._start = self._closure({0})
        self._next = {}

    def _closure(self, states):
        out = set(states)
        for t, (kind, _) in enumerate(self._toks):  # epsilon moves only go forward: one pass in token order
            if 2 * t in out and kind in (_STAR, _DSTAR, _ANY):
                out.add(2 * t + 2)
        return frozenset(out)

    def _step(self, states, ch):
        nxt = set()
        for s in states:
            t, inside = divmod(s, 2)
            if t == len(self._toks):
                continue
            kind, arg = self._toks[t]
            if inside:  # `**/`: inside a directory name, until its `/`
                nxt.add(s if ch != "/" else 2 * t)
            elif kind == _LIT:
                if ch == arg:
                    nxt.add(2 * t + 2)
            elif kind == _ONE:
                if ch != "/":
                    nxt.add(2 * t + 2)
            elif kind == _CLASS:
                if arg.match(ch):
                    nxt.add(2 * t + 2)
            elif kind == _STAR:
                if ch != "/":
                    nxt.add(2 * t)
            elif kind == _DSTAR:
                if ch != "/":
                    nxt.add(2 * t + 1)
            else:  # _ANY
                nxt.add(2 * t)
        return self._closure(nxt)

    def match(self, path):
        s = self._start
        nxt = self._next
        for ch in path:
            key = (s, ch)
            n = nxt.get(key)
            if n is None:
                n = nxt[key] = self._step(s, ch)
            if not n:
                return False
            s = n
        return self._accept in s


def glob_regex(pattern):
    """The compiled glob (name kept from v1: the result has `.match(path)`)."""
    return Glob(pattern)


LITERAL_HINT = "to match `[`, `*` or `?` literally, put it in brackets (`[[]`, `[*]`, `[?]`)"


def _compile_globs(entries, name, problems):
    out = []
    for e in entries:
        try:
            out.append(Glob(e))
        except GlobError as err:
            problems.append("`%s` glob %r is not a valid pattern (%s); ignored" % (name, e, err))
    return out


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
    out_dir = (inputs.get("out_dir") or "").strip()
    if "\n" in out_dir or "\r" in out_dir:  # AA-4: a step output cannot hold it
        config_errors.append("`out-dir: %r` is not a single line; using the default ($RUNNER_TEMP/flagparity-out)"
                             % out_dir)
        out_dir = ""
    includes = _compile_globs(_lines(inputs.get("include")), "include", config_errors)
    excludes = _compile_globs(_lines(inputs.get("exclude")), "exclude", config_errors)
    literal, globs = [], []
    for e in entries:
        if _is_glob(e):
            globs.extend(_compile_globs([e], "files", config_errors))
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
    glob_hits = [set() for _ in globs]  # AA-5
    for rel, full in walked:
        hits = [i for i, g in enumerate(globs) if g.match(rel)]
        for i in hits:
            glob_hits[i].add(rel)
        by_glob = bool(hits)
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

    for g, hit in zip(globs, glob_hits):  # AA-5: a glob that selects nothing is not silent
        same, _ = _norm_literal(g.pattern, ws)
        if same is not None and same not in hit:
            warnings.append("glob %r in `files` does not match the file with exactly this name (it matches %d "
                            "file(s)): %s" % (g.pattern, len(hit), LITERAL_HINT))
        elif not hit:
            warnings.append("glob %r in `files` matches no file" % g.pattern)

    chosen = sorted(set(literal) | set(found))
    if len(chosen) > max_files:
        for rel in chosen[max_files:]:
            skipped.append({"path": rel, "reason": "limit"})
        chosen = chosen[:max_files]
    doc.update(files=chosen, fail_on=fail_on, fail_on_not_judgeable=fail_on_nj,
               skipped=sorted(skipped, key=lambda x: x["path"]),
               found=len(set(literal) | set(found)), scan=scan or None, max_files=max_files,
               max_file_bytes=max_bytes, out_dir=out_dir or None,
               default_excluded_dirs=list(DEFAULT_EXCLUDED_DIRS) if (scan and not includes) else [])
    return doc
