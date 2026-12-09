# ============================================================
# Script:       evidence.py
# Purpose:      Run a vendor's check command against the files network-snapshot saved and record
#               the exact lines it would print, each with its file and line number (ADR 0002).
#               'show running-config' is answered from the saved config, with the IOS output
#               filters include, exclude, section and begin; any other show command from its own
#               saved output, with the same filters.
# Usage:        import evidence
#               evidence.run("show running-config | include ip http", folder, "show-running-config-view-full.txt")
#               # {"command", "status": "ran", "file", "matched": 2, "lines": [{"line": 147, "text": "..."}]}
# Author:       G Talks Tech
# Notes:        Read-only: works from files, never connects to a device. Secrets on a line are
#               hidden (lib/devicefacts mask) before the line is recorded. A command whose output
#               was not saved, or that uses a filter this script does not copy, is said so, never
#               answered with a guess.
# ============================================================
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from devicefacts.mask import mask
from snapshotfiles import slug

RAN, MISSING, UNSUPPORTED = "ran", "no saved output", "not supported"
MAX_LINES = 200         # lines recorded per command; 'matched' still counts them all
MAX_PATTERN = 300
SPARSE = 5              # a saved file with fewer lines than this is not trusted to show "nothing"
FILTERS = ("include", "exclude", "begin", "section")
# IOS: '_' stands for a delimiter (a space, comma, brace, parenthesis, or the start or end of the line)
_DELIM = r"(?:^|$|[\s,{}()])"
_REPEAT = "*+{"


def norm(command):
    """A command with its spaces squeezed: how two spellings of one command are compared."""
    return " ".join(str(command).split())


def split(command):
    """(the show command, the filter word or None, the filter's pattern). IOS takes one output
    filter: everything after its keyword is the pattern, '|' and every space in it included."""
    base, bar, tail = str(command).strip().partition("|")
    tail = tail.lstrip()
    words = base.split()
    if words and "show".startswith(words[0].lower()) and len(words[0]) >= 2:
        words[0] = "show"
    base = " ".join(words)
    if not bar:
        return base, None, ""
    word, _, pattern = tail.partition(" ")
    kind = next((f for f in FILTERS if word and f.startswith(word.lower())), word.lower())
    if kind == "section" and pattern.split(" ", 1)[0] in ("include", "exclude"):
        how, _, pattern = pattern.partition(" ")
        if how == "exclude":
            kind = "section exclude"
    return base, kind, pattern


def _is_running_config(base):
    w = base.lower().split()
    return len(w) == 2 and w[0] == "show" and len(w[1]) >= 3 and "running-config".startswith(w[1])


def source_file(base, folder, config_file):
    """(the saved file that holds this command's output or None, the file name it would have).
    The command's own file first; plain 'show running-config' is the platform's config file."""
    own = Path(folder) / slug(base)
    if own.is_file():
        return own, own.name
    if _is_running_config(base) and config_file:
        cfg = Path(folder) / config_file
        return (cfg if cfg.is_file() else None), cfg.name
    return None, own.name


def _translate(pattern):
    """An IOS pattern as a Python one: '_' outside a [...] class and not after a backslash becomes
    the delimiter match. Refuses a repeated group that holds a repeat, a choice or another group:
    such a pattern, which no check command needs, can take forever on a long line, and the
    pattern comes from fetched advisory text."""
    out, groups, i, in_class = [], [], 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            if pattern[i + 1:i + 2] == "]":      # a ']' first in a class is a literal
                out.append(c)
                i, c = i + 1, "]"
        elif c == "(":
            if groups:
                groups[-1] = True
            groups.append(False)
        elif c == ")" and groups:
            risky = groups.pop()
            if risky and pattern[i + 1:i + 2] in tuple(_REPEAT):
                raise ValueError("the filter's pattern is one this script does not run")
        elif c in _REPEAT + "|" and groups:
            groups[-1] = True
        out.append(_DELIM if c == "_" and not in_class else c)
        i += 1
    return "".join(out)


def _regex(pattern):
    if not pattern.strip():
        raise ValueError("the filter has no pattern")
    if len(pattern) > MAX_PATTERN:
        raise ValueError("the filter's pattern is one this script does not run")
    try:
        return re.compile(_translate(pattern))
    except re.error as e:
        raise ValueError(f"the filter's pattern is not a regular expression this script reads ({e})") from None


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def select(lines, kind, pattern):
    """The 0-based indexes of the lines an IOS output filter prints. section: each matching line
    and the lines under it (indented further), as 'show running-config | section' does."""
    if kind is None:
        return list(range(len(lines)))
    rx = _regex(pattern)
    hit = [bool(rx.search(ln)) for ln in lines]
    if kind == "include":
        return [i for i, h in enumerate(hit) if h]
    if kind == "exclude":
        return [i for i, h in enumerate(hit) if not h]
    if kind == "begin":
        first = next((i for i, h in enumerate(hit) if h), None)
        return [] if first is None else list(range(first, len(lines)))
    if kind == "section":
        out, i = [], 0
        while i < len(lines):
            if not hit[i]:
                i += 1
                continue
            depth = _indent(lines[i])
            out.append(i)
            i += 1
            while i < len(lines) and lines[i].strip() and _indent(lines[i]) > depth:
                out.append(i)
                i += 1
        return out
    raise ValueError(f"the output filter '| {kind}' is not one this script copies")


def read_lines(path, cache=None):
    """A saved file as lines. cache: a dict that keeps each file for the run."""
    key = str(path)
    if cache is not None and key in cache:
        return cache[key]
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    if cache is not None:
        cache[key] = lines
    return lines


def run(command, folder, config_file=None, cache=None):
    """One check command against one device's saved files. Returns {command, status, file,
    matched, lines: [{line, text}], truncated, note}: status 'ran' (lines holds what the device
    would print, [] when nothing), 'no saved output' (the snapshot has no file for the command) or
    'not supported' (not a show command, or a filter this script does not copy). line is the
    1-based line number in file; text has its secrets hidden."""
    out = {"command": str(command).strip(), "status": RAN, "file": None, "matched": 0, "lines": [], "truncated": False,
           "note": None}
    base, kind, pattern = split(command)
    if not base.lower().startswith("show "):
        return {**out, "status": UNSUPPORTED, "note": "not a show command"}
    path, name = source_file(base, folder, config_file)
    out["file"] = name
    if path is None:
        return {**out, "status": MISSING, "note": f"the snapshot has no saved output of '{base}' ({name})"}
    lines = read_lines(path, cache)
    if sum(1 for ln in lines if ln.strip()) < (SPARSE if _is_running_config(base) else 1):
        # an empty or cut-short file would make every filter print nothing
        return {**out, "status": MISSING, "note": f"the saved file {name} is empty or nearly empty"}
    try:
        picked = select(lines, kind, pattern)
    except ValueError as e:
        return {**out, "status": UNSUPPORTED, "note": str(e)}
    picked = [i for i in picked if lines[i].strip()]
    out["matched"] = len(picked)
    out["truncated"] = len(picked) > MAX_LINES
    out["lines"] = [{"line": i + 1, "text": mask(lines[i].rstrip())} for i in picked[:MAX_LINES]]
    return out


def line_at(folder, name, number, cache=None):
    """Line `number` (1-based) of the saved file `name` in a device folder, or None when the name
    is not a plain file name of that folder or the line does not exist."""
    name = str(name or "")
    if not name or Path(name).name != name or name in (".", ".."):
        return None
    path = Path(folder) / name
    if not path.is_file():
        return None
    lines = read_lines(path, cache)
    try:
        n = int(number)
    except (TypeError, ValueError):
        return None
    return lines[n - 1] if 1 <= n <= len(lines) else None
