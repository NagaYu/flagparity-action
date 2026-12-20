# FlagParity Action — developer notes

FlagParity Action v1, published 2026-12-07 at <https://github.com/NagaYu/flagparity-action>. The design and
test records named below (`BUSINESS-*.md`, T-n, J-n) are kept in the private development repository and are not
part of this repository.
This file is a developer note. The customer-facing documents are `README.md`, `EULA.md` (free tier),
`LICENSE-PAID-TERMS.md` (paid licence) and `THIRD_PARTY.md`. `tests/test_t7.py` checks their claims against the
code and against Action runs.

## Layout

| Path | What |
|---|---|
| `action.yml` | composite action (R-1). `actions/setup-python` pinned to the v7.1.0 commit SHA, Python `3.12`, `update-environment: false`; `actions/cache/restore` and `actions/cache/save` pinned to the v6.1.0 commit SHA (T-5) |
| `vendor/flagparity/`, `vendor/vectors/fidelity.json` | detector v1.0, byte-identical to the published release (checked against `publish/EXPORT_MANIFEST.json`) |
| `vendor/yaml/` | PyYAML 6.0.3 (MIT), pure-Python files and `LICENSE` only (no C extension) |
| `vendor/MANIFEST.sha256` | sha256 of every bundled file; checked at the start of every run (`wrapper init`) |
| `wrapper/` | the Action's own code, standard library only: `selection` (②), `detect` (③), `render` (④), `outputs` (④ paid outputs and the gate, T-3), `licence` (① state machine, cache record, retries; T-5), `licence_state` (`flagparity.licence-state/v1`), `licence_config` (endpoint and Polar identifiers), `licence_verify` (MoR-independent validate interface, T-4) and `polar` (Polar adapter, T-4) |
| `tools/build_vendor.py` | rebuilds `vendor/` (development only) |
| `tests/` | `run_local.py` (runs `action.yml` locally the way the runner does), `test_action.py` (T-1, T-2, I-1), `test_t3.py` (T-3, I-3), `test_t4.py` (T-4: fake Polar server on 127.0.0.1, key-leak checks), `test_t5.py` (T-5: §2.5 rows as Action runs, retries, parallel 429, cache, key leaks over the whole Action) `test_t6.py` and `t6_scale.py` (T-6: scale), `test_t7.py` (T-7: the documents against the code), `test_j75_j76.py` and `t7_measure.py` (J-75 argument file, J-76 input-error cap), `test_j78.py` (J-78: no retry into Polar's 60 s 429 lockout), `test_j80.py` and `j80_mutants.py` (J-80: Windows' cp1252 / CRLF stdout reproduced with a non-UTF-8 locale; the mutation check of the fix), `test_j81.py` and `j81_mutants.py` (J-81: `/` in the paths of the SARIF file, the JUnit file and the annotations on Windows, with `render.SEP` standing in for Windows; the mutation check of the fix), `test_aa.py` and `aa_mutants.py` (AA-1 to AA-6 of the adversarial audit: detector failures isolated, lone surrogates, out-dir links and line breaks, invalid and unmatched globs, linear-time glob matching, and BZ-25: a failure in render still exits as the gate decides; the mutation check of the fixes), `t8_sandbox_measure.py` (T-8: measurements against the Polar sandbox, not a test) and `licence_harness.py` (the fake server, the test copy of the Action, cache material) |

The detector is never imported by the wrapper. It runs as a separate process with `vendor/` as the working
directory and receives nothing but the file list: the arguments of
`python -E -s -m flagparity check FILE... --root $GITHUB_WORKSPACE --out $WORK/verdicts.json` are written to
`$WORK/detector-args.json` (a JSON list of strings, paths only) and the process is started as
`python -E -s -c <launcher> $WORK/detector-args.json`; the launcher sets `sys.argv` and runs `flagparity` with
`runpy`, as `-m` does (J-75, `wrapper/detect.py`). The file is removed when the detector ends.

AA-1 (`ACTION-AUDIT.md` in the development repository): the launcher takes `--out OUT` out of the list and opens OUT
as the detector's stdout (same encoding and newlines as the CLI's own `open(out, "w", encoding="utf-8")`, with
`errors='backslashreplace'`), so the detector writes through its documented stdout form. The file is the CLI's,
byte for byte, for every input the CLI can write; a lone surrogate (a key written in JSON as `"\ud800"`, a POSIX
file name that is not UTF-8), which makes the CLI v1.0 fail, becomes the JSON escape. When the detector fails on two
or more files, `detect.run_isolated` halves the list to find the files it fails on (at most 64 runs), runs it again
without them and reports each as an internal error of the detect step. The bundled detector itself is unchanged.
The wrapper writes every text through `gh.safe` (summary, annotations, step outputs) or with `backslashreplace`
(work-directory JSON, out-dir files), and the SARIF uri of a non-UTF-8 name is the percent-encoded original bytes.

The wrapper's own steps run as `python -E -s -X utf8 -m wrapper <step> --work $WORK` (`action.yml`): UTF-8 mode
makes the step's stdout UTF-8 on every runner (on Windows it is a cp1252 pipe otherwise, and `-E` ignores
`PYTHONUTF8`), and `python -m wrapper` sets stdout's newline to LF (J-80). The detector's process is started without
`-X utf8`: it writes only its `--out` file, as UTF-8 (measured on the three runners, `BUSINESS-VERIFY-3RUNNER-FIX.md`).

## Paid outputs and the gate (T-3)

Paid tier only, written to `out-dir` (empty = `$RUNNER_TEMP/flagparity-out`; relative = under the workspace):

| File | Step output | What |
|---|---|---|
| `verdicts.json` | `verdict-path` | the detector's verdict file, copied byte for byte (I-1) |
| `scan-manifest.json` | `scan-manifest-path` | `flagparity.scan-manifest/v1`: selected files, skipped files and why, input errors |
| `flagparity.sarif` | `sarif-path` | SARIF 2.1.0, one rule per class, one result per detected flag × class; line = first whole-token occurrence of the flag key (`location_method: key-text-search`, line 1 when not found) |
| `junit.xml` | `junit-path` | a testsuite per identified file, a testcase per flag × F1/F2/F3/F4/F7 |

Every file is written as `NAME.tmp` (whatever had that name, a link included, is removed first and the file is
created with `O_EXCL`) and moved over `NAME` with `os.replace`, so a link of the checked-out content is replaced, never
written through. An `out-dir` inside the workspace that is, or is reached through, a symbolic link (or a Windows
junction) is an input error and nothing is written (AA-2, `outputs.check_out_dir`).

Also `detected-count` and `gate` (`pass` / `fail`). verdict, SARIF and JUnit are written only when there is a
verdict. Exit code of the step: free 0 (1 only with `on-licence-loss: fail` after the licence was lost); paid 2 on
an input error or on an internal error with `on-error: fail`, 1 when something in `fail-on` is detected, else 0.

## Licence (T-5)

`licence-key` (from a secret) is read by the `licence-prep` and `licence` steps only. `wrapper/licence.py` strips
leading/trailing whitespace (J-51), restores the licence cache record with `actions/cache/restore` (pinned to the
v6.1.0 commit), runs the §2.5 state machine (`wrapper/licence_verify.py` + `wrapper/polar.py`, at most 3 requests in
30 s; a 429 whose Retry-After is longer than the time left ends it at once, J-78), writes `licence.json` and, after a definitive answer, saves the new record with `actions/cache/save`. The
endpoint is Polar production, fixed in `wrapper/licence_config.py`, together with `ORGANIZATION_ID` / `BENEFIT_ID`
(the owner's Polar organisation and licence-key benefit, set by T-9). There is no way to set the licence state from outside: the
tests make every state from a fake Polar server on 127.0.0.1 and cache entries (`tests/licence_harness.py`), running
a copy of the Action whose `licence_config.py` is the only changed file.

## Run locally

```bash
FLAGPARITY_TEST_PYTHON=$(command -v python3.12) python3 -m unittest discover -s action/tests -v
```

Optional: `FLAGPARITY_TEST_SARIF_SCHEMA=<sarif-schema-2.1.0.json>` (the OASIS schema; needs the `jsonschema` package in
the test interpreter) validates every SARIF file written; `FLAGPARITY_TEST_EXTRA_PYTHONS` adds the cross-version check.

```bash
python3 action/tests/run_local.py --workspace action/tests/fixtures/workspace --python "$(command -v python3.12)" --inputs '{"files": "flags/flagd-0372.json\nflags/flipt-0077.yaml"}'
```

Rebuild `vendor/` (from the project root; needs an installed PyYAML 6.0.3 wheel):

```bash
python3 -I action/tools/build_vendor.py --stage publish/stage --manifest publish/EXPORT_MANIFEST.json --pyyaml-site "$(python3 -c 'import yaml,os;print(os.path.dirname(os.path.dirname(yaml.__file__)))')"
```
