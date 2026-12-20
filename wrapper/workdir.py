"""The per-run work directory (under $RUNNER_TEMP) shared by the composite steps, and its files.

  licence.json    flagparity.licence-state/v1   (step ① licence; given from outside in this build)
  selection.json  internal                      (step ② select)
  verdicts.json   flagparity.verdict/v1         (step ③ detect; the detector's own output file)
  detector-args.json  the detector's arguments   (step ③ detect, J-75; paths only; removed when the detector ends)
  errors.json     internal                      (any step's internal error, read by ④ render)
"""
import json
import os

LICENCE = "licence.json"
SELECTION = "selection.json"
VERDICTS = "verdicts.json"
ERRORS = "errors.json"


def path(work, name):
    return os.path.join(work, name)


def write_json(work, name, doc):
    tmp = path(work, name + ".tmp")
    # backslashreplace (AA-1): a lone surrogate (only ever inside a JSON string) is written as its JSON escape
    with open(tmp, "w", encoding="utf-8", errors="backslashreplace") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, path(work, name))


def read_json(work, name):
    with open(path(work, name), encoding="utf-8") as fh:
        return json.load(fh)


def record_error(work, step, message):
    errs = []
    try:
        errs = read_json(work, ERRORS)
    except (OSError, ValueError):
        pass
    errs.append({"step": step, "message": message})
    write_json(work, ERRORS, errs)


def errors(work):
    try:
        return read_json(work, ERRORS)
    except (OSError, ValueError):
        return []
