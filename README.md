# FlagParity Action

> **FlagParity Action v1, published 2026-12-07 at <https://github.com/NagaYu/flagparity-action>.**
> The Action has been tested on GitHub's hosted Linux, Windows and macOS runners (2026-12-06). The product
> identifiers in `wrapper/licence_config.py` were set on 2026-11-30, so a key that Polar does not find for
> FlagParity's organization and benefit does not open paid features. Nothing here is legal advice.

FlagParity checks feature-flag definition files (flagd JSON, Flipt `features.yml`, GO Feature Flag v1 YAML) in your
GitHub Actions workflow. It reports rules that can never fire, weights that do not mean what they say, variants no
path produces, users whose assignment changes between engine versions, and settings the engine silently ignores.
Every finding carries the evidence needed to reproduce it.

The checks are done by the FlagParity v1.0 detector, bundled byte for byte
(<https://github.com/NagaYu/flagparity>). Its README explains how it was evaluated and what is **not** claimed
(for example, no measured real-world precision or recall for F1, F2 and F7). The verdicts this Action writes are
the same bytes as `python3 -m flagparity check` on the same files.

## What it checks

| Class | Finding | Gate (paid) |
|---|---|---|
| F1 | A rule / branch that no context can reach in any modelled engine (an earlier rule captures everything it matches, or its condition is unsatisfiable) | yes |
| F2 | An allocation whose declared weights do not mean what they say | yes |
| F3 | A variant that no reachable rule, positive-weight allocation or default produces, on a flag that has targeting or an allocation | yes |
| F4 | Users whose assignment differs between two modelled engine versions / engines | yes |
| F7 | Configuration the engine loads without error but never evaluates | yes |
| F5 | Mixed variant value types | no: information only, never annotated |

Each verdict per flag × class is `detected`, `clean`, `not-applicable` or `not-judgeable` (always with a reason).
A file that is not a flag definition (for example `package.json`) is listed as "not identified as a flag
definition (D-1)" and is never judged.

Supported versions (the scope of the paid licence, `LICENSE-PAID-TERMS.md` §3): flagd up to v0.19.x, Flipt up to
v2.14.x, GO Feature Flag up to v1.59.x. Newer versions may behave differently from what is modelled.

## Free and paid

| | Free (no key, or a key that is no longer valid) | Paid (licence key) |
|---|---|---|
| Files | paths listed in `files` only; the first **3** in sorted order | `files` (paths and globs), `scan: repo`, `include`, `exclude`, up to `max-files` (default 5000) |
| Classes | all (F1, F2, F3, F4, F7, F5) | all |
| Job summary | per file and flag, every class, with the evidence | same |
| Annotations | at most **10** detection annotations, always `warning` | all detections; `error` for classes in `fail-on`, `warning` otherwise |
| Gate | **none: the step exits 0** whatever is found | `fail-on`: exit 1 on a detection in those classes |
| Machine-readable output | **none** (no verdict JSON, SARIF, JUnit or counts) | `verdicts.json`, `flagparity.sarif` (SARIF 2.1.0), `junit.xml`, `scan-manifest.json`, and step outputs |
| Step outputs | `licence-state` only | `licence-state`, `verdict-path`, `sarif-path`, `junit-path`, `scan-manifest-path`, `detected-count`, `gate` |

In the free tier, inputs that belong to the paid tier (`scan`, `include`, `exclude`, globs in `files`, `fail-on`,
`fail-on-not-judgeable`, `out-dir`, `on-error: fail`) are ignored with a warning. The summary starts with a note
saying why the run was free and what a licence adds. The free tier is for reading the results; using its summary
or annotations to fail jobs or block merges is not permitted (`EULA.md`). Commercial use of the free tier is
allowed (`EULA.md` §2).

Price: US$240 per GitHub account for 12 months, a one-time purchase that does not renew automatically; refund within
14 days (`LICENSE-PAID-TERMS.md` §11). The account is the GitHub account name (owner name) you give at checkout.
Taxes are calculated and shown by the merchant of record at checkout. The merchant of record is Polar. Buy a
licence:
<https://buy.polar.sh/polar_cl_7Xdx43sVAa9Kw7SpOefxczmBHQgEqrWBc3CJJ0T34Pc>

## Quick start

Free tier (no key):

```yaml
name: flag files
on: [pull_request]
permissions:
  contents: read
jobs:
  flagparity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<commit SHA>   # pin the version you use
      - uses: NagaYu/flagparity-action@v1
        with:
          files: |
            flags/flags.json
            config/features.yml
```

Paid tier: store the licence key as a repository or organisation secret (for example `FLAGPARITY_LICENCE_KEY`)
and pass it as `licence-key`.

```yaml
      - uses: NagaYu/flagparity-action@v1
        id: flagparity
        with:
          licence-key: ${{ secrets.FLAGPARITY_LICENCE_KEY }}
          scan: repo
          fail-on: F1,F2,F3,F4,F7
```

Uploading the SARIF file to code scanning is your own, optional step (the Action never uploads anything). Code
scanning must be available for the repository (on private repositories, GitHub Code Security must be enabled).

```yaml
      - uses: github/codeql-action/upload-sarif@<commit SHA>
        if: ${{ always() && steps.flagparity.outputs.sarif-path != '' }}
        with:
          sarif_file: ${{ steps.flagparity.outputs.sarif-path }}
```

Measured on 2026-12-07: SARIF files written on `ubuntu-latest` and on `windows-latest` were sent to code scanning of
a public repository (through GitHub's REST API, not through `upload-sarif`). Each result became one alert, at the
file and line given in the SARIF file, and the Windows results got the same paths as the Linux ones (see "How the
Action runs"). The upload step is expected to need the `security-events: write` permission.

Pinning: the Action pins its own dependencies to full commit SHAs (`actions/setup-python` v7.1.0,
`actions/cache/restore` and `actions/cache/save` v6.1.0). You can pin this Action to a commit SHA the same way.

## Inputs

| Input | Tier | Default | Meaning |
|---|---|---|---|
| `licence-key` | — | empty | The licence key, from a secret. Empty = free tier. Leading and trailing whitespace (including a trailing newline) is removed |
| `files` | both | empty | Newline-separated paths relative to the workspace. Free: explicit paths only. Paid: globs allowed |
| `scan` | paid | empty | `repo`: every `.json`, `.yml` and `.yaml` file in the workspace |
| `include` | paid | empty | Newline-separated globs that narrow `scan: repo` |
| `exclude` | paid | empty | Newline-separated globs removed from glob and scan results |
| `max-files` | paid | `5000` | At most this many files are checked (the rest are listed as skipped) |
| `max-file-bytes` | paid | `1048576` | Files found by a glob or the scan that are larger than this are skipped |
| `fail-on` | paid | empty | Comma-separated gate classes (`F1,F2,F3,F4,F7`). Empty = all five. `none` = no gate |
| `fail-on-not-judgeable` | paid | `false` | `true`: a `not-judgeable` verdict in a `fail-on` class also fails the gate |
| `out-dir` | paid | empty | Where the paid files are written. Empty = `$RUNNER_TEMP/flagparity-out`; a relative path is under the workspace. It must be a single line |
| `on-licence-loss` | both | `free` | `free`: a key that is no longer usable (invalid or expired) gives a free run that exits 0. `fail`: the step exits 1 |
| `on-error` | both | `warn` | `warn`: an internal error is reported as a warning. `fail` (paid only): exit 2 |

## Outputs

| Output | Tier | Value |
|---|---|---|
| `licence-state` | both | The licence state of this run (see below) |
| `verdict-path` | paid | Path of `verdicts.json` (`flagparity.verdict/v1`, byte-identical to the detector CLI). Empty when there is no verdict |
| `sarif-path` | paid | Path of `flagparity.sarif` (SARIF 2.1.0). Empty when there is no verdict |
| `junit-path` | paid | Path of `junit.xml`. Empty when there is no verdict |
| `scan-manifest-path` | paid | Path of `scan-manifest.json` (`flagparity.scan-manifest/v1`) |
| `detected-count` | paid | Number of detected flag × class verdicts over F1, F2, F3, F4 and F7 in files identified as flag definitions (F5 is not counted) |
| `gate` | paid | `pass` or `fail`; empty when the gate could not be evaluated |

In the free tier every output except `licence-state` is empty.

## Choosing files

**Free tier.** Only the paths you list in `files` are checked. A path that does not exist, is outside the
workspace or is a symbolic link is skipped with a warning and does not count toward the 3. Duplicates are
removed, the remaining paths are sorted, and the first 3 are checked; the summary says how many more were listed.

**Paid tier.**

- Paths in `files` are always checked (unless `max-files` is reached). A path that does not exist, is outside the
  workspace or is a symbolic link is an input error (exit 2).
- Globs in `files` (`*` and `?` do not cross `/`; `**/` matches zero or more directories; `[...]` is a character
  class, `[!...]` its negation; the whole workspace-relative path must match; a leading `./` is ignored) match
  files anywhere in the workspace, including the default-excluded directories below. An entry with `*`, `?` or `[`
  is always a glob: to match one of these characters literally, put it in brackets (`[[]`, `[*]`, `[?]`; a file
  named `flags/[prod].json` is `flags/[[]prod].json`).
- A glob that is not a valid pattern (an empty class `[]`, or a reversed range such as `[z-a]`) in `files`,
  `include` or `exclude` is an input error (exit 2); the other inputs are still used.
- A glob in `files` that matches no file gets a warning, and so does one that does not match the file whose name
  it spells (the exit code does not change).
- `scan: repo` takes every file whose name ends in `.json`, `.yml` or `.yaml` (any case), except under
  directories named `.git`, `node_modules`, `vendor` or `dist` at any depth. With `include`, only scan results
  matching an `include` glob are kept, and the default exclusions no longer apply.
- `exclude` removes matching files from glob and scan results (not from explicit paths).
- Symbolic links are never followed. Files from globs or the scan larger than `max-file-bytes` are skipped.
- Every selected file goes to the detector; deciding whether a file is a flag definition is the detector's job.
  Files that are not flag definitions appear in `verdicts.json` but not in the SARIF, JUnit or annotations.
- `scan-manifest.json` lists every selected file, every skipped file with its reason (`exclude`, `size`, `limit`,
  `symlink`, `unreadable`) and every input error.

If `out-dir` is inside the workspace, a later `scan: repo` in the same job will pick up the JSON files written
there. The default (`$RUNNER_TEMP/flagparity-out`) is outside the workspace. An `out-dir` inside the workspace that
is, or is reached through, a symbolic link, is an input error (exit 2) and nothing is written; files already in
`out-dir` with the names of the outputs (links included) are replaced, never written through. An `out-dir` with a
line break is an input error, and the default is used.

## Licence states

| `licence-state` | Tier | When | What you see |
|---|---|---|---|
| `FREE_NO_KEY` | free | `licence-key` is empty, for example a pull request from a fork (GitHub does not pass secrets to those runs) | Note at the top of the summary |
| `FREE_INVALID` | free | The licence service said the key is not valid (not found, revoked or disabled) | Note in the summary and a `FlagParity licence` warning annotation |
| `FREE_EXPIRED` | free | The licence expired and its 14-day grace period has ended | Note in the summary and a warning annotation |
| `PAID_VERIFIED` | paid | The licence service confirmed the key on this run | Summary header with state, expiry date and the first 8 hex digits of the key's hash |
| `PAID_CACHED` | paid | A confirmation of the same key less than 24 hours old was found in the cache; no request was made | Same |
| `PAID_EXPIRY_GRACE` | paid | The licence expired less than 14 days ago | Warning at the top of the summary (with the date the grace period ends) and a warning annotation |
| `PAID_UNVERIFIED` | paid | The licence service could not be reached or its answer could not be read, and nothing known says the licence has expired | Warning at the top of the summary and a warning annotation (fail-open) |

- **Expiry notice.** From 30 days before the expiry date (when the expiry date is known), the summary shows when
  the licence expires. Licences do
  not renew: buy a new key and replace the secret.
- **Grace period.** For 14 days after the expiry date the paid features stay on, with a warning on every run.
  After that the run is free (`FREE_EXPIRED`). The grace period is a courtesy of the implementation and does not
  extend the licence (`LICENSE-PAID-TERMS.md` §4).
- **Fail-open.** If the licence service does not answer (network failure, timeout, server error), answers that
  it is limiting requests (HTTP 429), or its answer cannot be read, the run keeps the paid features on
  (`PAID_UNVERIFIED`) instead of failing your CI, unless a cached record shows that the licence expired more than
  14 days ago (then `FREE_EXPIRED`). The summary says whether the cause was "no answer in time" (also shown for a
  rate limit) or "a problem on the Action's side (not your key)". When the rate limit asks to wait longer than the
  time left (Polar's limit blocks an address for about 60 seconds, measured 2026-11-30), the Action does not wait.
- **Losing the licence.** When a run falls back to the free tier, the gate is off and the step exits 0. The
  summary note, the warning annotation and the `licence-state` output make this visible. To fail the step
  instead, set `on-licence-loss: fail` (exit 1 for `FREE_INVALID` and `FREE_EXPIRED`; `FREE_NO_KEY` still exits 0,
  so pull requests from forks do not fail).

## Exit codes

| Code | When |
|---|---|
| 0 | Free tier (always, except the `on-licence-loss: fail` case below). Paid tier: nothing in `fail-on` was detected, or there is no gate (`fail-on: none`), or an internal error with `on-error: warn` |
| 1 | Paid tier: something in `fail-on` was detected (with `fail-on-not-judgeable: true`, also a `not-judgeable` verdict in those classes). Free tier: `on-licence-loss: fail` and the state is `FREE_INVALID` or `FREE_EXPIRED` |
| 2 | Paid tier: an input error (a `files` path that cannot be checked, an invalid input value, an unusable `out-dir`), or an internal error with `on-error: fail` |

- Input errors win over the gate: a run with an input error exits 2 even if the gate also failed (the `gate`
  output still says `fail`). The run still completes with the defaults for the invalid inputs, so the summary and
  outputs are there.
- With `on-error: warn`, a paid run whose verdict was produced still evaluates the gate, so it can exit 1.
- When the detector could not run (for example, the bundled files do not match their checksums), no verdict, SARIF
  or JUnit file is written, `gate` and `detected-count` are empty and the summary says "Gate: not evaluated".
- When the detector fails on some of the files (it stops on a file it cannot process, such as JSON nested
  100,000 deep), the Action finds those files, checks the others without them, and reports each one as an internal
  error ("the detector failed on FILE, which was left out"). The gate is evaluated on the files that were checked;
  with `on-error: fail` the step exits 2. If no file can be checked, it is the case above.
- If the summary, the annotations or the step outputs cannot be written, that is an internal error, and the exit
  code is still the one in the table: a failed gate never exits 0 because a message could not be written (the step
  outputs may then be missing).

## The licence key, the network and the cache

What the Action sends, and when:

- Without a key, the Action's own code makes no network request. (`actions/setup-python`, which the Action uses to
  get Python 3.12, may download Python onto the runner.)
- With a key, the Action asks the licence service of the merchant of record whether the key is valid. The request
  contains the key, the seller's organisation identifier and the product's benefit identifier, and nothing else
  about you: no repository, organisation or user name, no file content. The `User-Agent` is `flagparity-action`.
  The service is Polar (https://api.polar.sh).
- From the answer, only the key's status, its benefit identifier and its expiry date are read; the rest (including
  customer details the service returns) is discarded and never written or printed.
- At most 3 requests are made, within 30 seconds in all, on a run that needs to verify. No request is made when the
  cache answers (below).
- The key is never printed, written to a file or put in an error message. The summary shows only the first 8 hex
  digits of a SHA-256 hash of it.

What is cached:

- After a definitive answer from the licence service (valid, or not valid), the Action saves a small record in your
  repository's GitHub Actions cache (`actions/cache`), under a key starting with `flagparity-lic-v1-`. The record
  holds: a SHA-256 hash of the provider, seller identifier and key; the provider name; the state; the last answer
  (`VALID` or `INVALID`); when it was checked; when the key was last valid; and the expiry date. It does not hold
  the key or anything about the customer.
- A run that finds a "valid" record for the same key less than 24 hours old uses it without asking
  (`PAID_CACHED`). A "not valid" record is also used for 24 hours.
- Nothing is saved when the service did not answer. Caches follow GitHub's rules (they are scoped to branches and
  removed when unused for 7 days); when there is no usable record, the Action simply asks again.
- The Action's working files (including the licence state) are deleted at the end of the step; only the paid
  outputs in `out-dir` remain.
- Anyone who can run workflows in your repository can write its caches. The cache record is not signed. Editing it
  to turn on paid features is not permitted by the licence.

Renewing: buy a new key, then replace the secret. A new key has a different hash, so old cache records do not
apply to it.

Self-hosted and offline runners: if the licence service cannot be reached, runs are `PAID_UNVERIFIED` (fail-open)
unless a cached record shows the licence has expired; technically this can continue past the end of the licence
term, but the licence still ends then (`LICENSE-PAID-TERMS.md` §4).

Do not use `pull_request_target` to make secrets available to pull requests from forks: it runs with your secrets
on behalf of untrusted code. Fork pull requests run in the free tier.

## Many jobs: verify once, before a matrix

On a day with no usable cache record, every job that uses the Action verifies the key itself (up to 3 requests
each); the jobs do not wait for each other's cache record. If you run the Action in many jobs at once (a matrix),
verify once in a job that runs first, and let the other jobs start after it. That job saves the cache record,
and the later jobs find it (`PAID_CACHED`, no request):

```yaml
jobs:
  licence:
    runs-on: ubuntu-latest
    steps:
      - uses: NagaYu/flagparity-action@v1   # no files: only the licence is checked and cached
        with:
          licence-key: ${{ secrets.FLAGPARITY_LICENCE_KEY }}
  check:
    needs: licence
    runs-on: ubuntu-latest
    strategy:
      matrix:
        dir: [service-a, service-b, service-c]
    steps:
      - uses: actions/checkout@<commit SHA>
      - uses: NagaYu/flagparity-action@v1
        with:
          licence-key: ${{ secrets.FLAGPARITY_LICENCE_KEY }}
          files: ${{ matrix.dir }}/flags/**/*.json
```

The first job checks no files, so its gate passes and it exits 0. This pattern was measured with the local runner
emulation (`tests/test_t7.py`); on GitHub's runners, a cache record saved by one step and found by a later step in
the same job was measured (`PAID_VERIFIED`, then `PAID_CACHED`), but not yet across jobs as above.

Polar limits verification requests per IP address (measured 2026-11-30: a fourth request within about one second
blocks that address for about 60 seconds). GitHub's hosted runners usually have different addresses; self-hosted
runners behind one address that verify at the same moment can hit this limit, and those runs are
`PAID_UNVERIFIED`.

## Paid output files

| File | Content |
|---|---|
| `verdicts.json` | The detector's verdict document, copied byte for byte. Same bytes as `python3 -m flagparity check FILE... --root WORKSPACE` with the v1.0 detector, whatever the licence state |
| `scan-manifest.json` | `flagparity.scan-manifest/v1`: the inputs, the default-excluded directories that applied, counts (`found` = `selected` + `skipped`), selected files, skipped files with reasons, input errors |
| `flagparity.sarif` | SARIF 2.1.0. One rule per class (`FP-F1` … `FP-F7`, `FP-F5`), one result per detected flag × class. Level: `error` for `fail-on` classes, `warning` for the others, `note` for F5 |
| `junit.xml` | One test suite per file identified as a flag definition, one test case per flag × gate class (F1, F2, F3, F4, F7). Detected in `fail-on`: `<failure>`; detected outside `fail-on`: passes, with the finding in `<system-out>`; `not-applicable` / `not-judgeable`: `<skipped>` with the reason. No time fields |

SARIF locations: verdicts carry no line numbers, so the line is the first line where the flag key appears as a
whole token in the file (`properties.location_method: "key-text-search"`). This is an estimate: if the key occurs
earlier (for example as a variant name), that line is used; a key in several Flipt documents points at its first
occurrence; a key written with JSON escapes is not found. When the key is not found, or the file's bytes differ
from the ones the verdict was made from, the location is line 1 (`location_found: false`). No column is given.
If GitHub's limits (25,000 results, 10 MB) would be exceeded, the `error` results are kept first, then `warning`,
then `note`, and the number dropped is recorded in `run.properties.truncated`.

These files are written only when there is a verdict. They depend only on the verdict and the gate settings, not on
the licence state or the time.

## Annotations and the summary

- Detection annotations are attached to the file (no line number). F5 is never annotated.
- Operational messages (ignored inputs, input errors, licence warnings, internal errors) are separate annotations
  and do not count toward the free tier's 10.
- The job summary is kept under 1,000,000 bytes (GitHub allows 1 MiB per step). If it would be larger, the evidence
  is left out first, then file sections from the end; the full results are in `verdicts.json` (paid).
- Input errors (`files` entries that cannot be checked) are listed in the summary up to the first 20, then a count;
  each of those 20 gets an annotation, and one more annotation gives the count. All of them are in
  `scan-manifest.json` (`input_errors`, paid). The exit code does not depend on this (paid: 2).
- In the free tier, each glob in `files` gets a warning that it is ignored; these are listed in the summary up to the
  first 20, then a count, and each of those 20 gets an annotation, with one more annotation for the count. The exit
  code is 0 as always in the free tier.
- Files not identified as flag definitions are listed with the reason (free: all; paid: up to 20, then a count).

## How the Action runs

- A composite action. It installs Python 3.12 with `actions/setup-python` (without changing `PATH` for your later
  steps) and runs the bundled detector as a separate process. The detector receives only the list of files
  and the workspace root; it does not see the licence state, the key or the time.
- Before every run, the bundled files are checked against `vendor/MANIFEST.sha256`. If they do not match, the
  detector is not run and this is reported as an internal error (`on-error`).
- The file list is not put on the detector's command line. The detector's arguments (the file paths, the workspace
  root and the path of its output file; nothing else) are written to a file in the Action's work directory under
  `$RUNNER_TEMP`, and the detector is started with a short, fixed command line that reads them, so the number and
  the length of the paths do not count toward the operating system's command-line limit. The detector gets the same
  arguments as `python3 -m flagparity check FILE... --root WORKSPACE`, and the file is removed when it ends.
- The detector writes its verdict to its standard output, which the Action opens as the verdict file. For every
  input the detector CLI can write, the file is the CLI's output byte for byte. A flag key or file name with a lone
  surrogate (a key written in JSON as `"\ud800"`, or a Linux file name that is not UTF-8), which the CLI v1.0 cannot
  write, is written as a JSON escape (`\ud800`) and reads back as the same string; the summary and annotations show
  it as the text `\ud800`.
- Tested on GitHub's hosted runners `ubuntu-latest`, `windows-latest` and `macos-latest`, with the Python that
  `actions/setup-python` installs for `3.12` (3.12.16 on Linux, 3.12.10 on Windows and macOS, 2026-12-06). The Action's
  own code runs in Python's UTF-8 mode, so annotations, step outputs and the summary are UTF-8 on every runner,
  Windows included, whatever characters your flag keys and file names contain.
- On Windows, the verdict JSON uses the backslash as the path separator and has CRLF line endings (it is the
  detector's output, byte for byte), and so does the job summary's list of files. The SARIF file, the JUnit file
  and the annotations use `/` on every runner, so code scanning puts Windows results on the repository's files,
  with the same fingerprints as Linux results. Before this was changed, code scanning recorded a Windows result's
  path with backslashes, which matched no file in the repository, and the same finding got a second alert
  (measured 2026-12-07).

## Limits

- Enforcement is by licence, not by technology. The Action's code is public; the licence check proves that you
  hold a licence, it is not a lock.
- The paid features are the ones listed above. There is no version filtering, baseline, offline licence file or
  hosted service.
- Support and fixes: reports of wrong or missed findings within the supported versions are welcome; whether and
  when they are fixed is not promised (`LICENSE-PAID-TERMS.md` §7). The support e-mail address is
  <flagparity@icloud.com> (the GitHub Marketplace listing page gives the same contact).

## Licences

- Free use: `EULA.md`.
- Paid licence: `LICENSE-PAID-TERMS.md` (the same version you accept when you buy).
- Bundled third-party material (PyYAML, MIT) and the pinned third-party Actions: `THIRD_PARTY.md`.
- The FlagParity detector itself is proprietary (all rights reserved); its own repository's `LICENSE` covers use
  outside this Action.
