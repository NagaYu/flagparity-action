"""GitHub Actions plumbing: workflow commands, step outputs, job summary. Standard library only."""
import os
import sys


def _esc_data(s):
    return str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s):
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def command(name, message, **props):
    """Write one workflow command (::warning file=..,title=..::message). Values are escaped so that text taken
    from the customer's files (flag keys, variant names) cannot end the command or start a new one."""
    p = ",".join("%s=%s" % (k, _esc_prop(v)) for k, v in props.items() if v is not None)
    sys.stdout.write("::%s%s::%s\n" % (name, (" " + p) if p else "", _esc_data(message)))
    sys.stdout.flush()


def warning(message, **props):
    command("warning", message, **props)


def error(message, **props):
    command("error", message, **props)


def notice(message, **props):
    command("notice", message, **props)


def set_output(name, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    value = str(value)
    if "\n" in value or "\r" in value:
        raise ValueError("multi-line step outputs are not used by this action")
    with open(path, "a", encoding="utf-8", newline="\n") as fh:   # LF on every runner (J-80 follow-up, BZ-19)
        fh.write("%s=%s\n" % (name, value))


def append_summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        sys.stdout.write(text)
        return
    with open(path, "a", encoding="utf-8", newline="\n") as fh:   # LF on every runner (J-80 follow-up, BZ-19)
        fh.write(text)


_MD_SPECIAL = set("\\`*_[]|~$")
_MD_ENTITY = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}


def md(s):
    """Escape arbitrary text (from the customer's files) for GitHub-flavoured Markdown, for use inside a line
    (never at the start of one): emphasis, code, links, HTML, table cells, strikethrough and math characters are
    backslash-escaped, &, < and > become HTML entities, and line breaks become spaces."""
    out = []
    for ch in str(s):
        if ch in "\r\n":
            out.append(" ")
        elif ch in _MD_ENTITY:
            out.append(_MD_ENTITY[ch])
        elif ch in _MD_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)
