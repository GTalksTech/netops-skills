# ============================================================
# Script:       evidence.py
# Purpose:      Run a vendor's check command against the files network-snapshot saved and record
#               the exact lines it would print, each with its file and line number (ADR 0004).
#               IOS: 'show running-config' is answered from the saved config, with the IOS output
#               filters include, exclude, section and begin; any other show command from its own
#               saved output, committed or kept as device state, with the same filters. ASA
#               (syntax=ASA): also 'show running-config <section>', from the saved config.
#               FortiOS (syntax=FORTIOS): 'show' and 'show <config path>' are answered from the
#               saved full 'show', with the grep filter (-i, -v, -f, -A, -B, -C); any other show
#               or get command from its own saved output, with the same filter.
# Usage:        import evidence
#               evidence.run("show running-config | include ip http", folder, "show-running-config-view-full.txt")
#               # {"command", "status": "ran", "file", "matched": 2, "lines": [{"line": 147, "text": "..."}]}
#               evidence.run("show system interface | grep -f allowaccess", folder, "show.txt", syntax=evidence.FORTIOS)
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
from snapshotfiles import saved_path, slug

RAN, MISSING, UNSUPPORTED = "ran", "no saved output", "not supported"
NO_OUTPUT = "(no output)"   # what network-snapshot saves for a command that printed nothing
MAX_LINES = 200         # lines recorded per command; 'matched' still counts them all
MAX_PATTERN = 300
SPARSE = 5              # a saved file with fewer lines than this is not trusted to show "nothing"
FILTERS = ("include", "exclude", "begin", "section")
IOS, FORTIOS = "ios", "fortios"     # whose CLI a check command is written for: the platform's config parser
ASA = "asa"
# 'show running-config <section>' that Cisco's advisories give for ASA and FTD. An advisory that
# covers IOS XE as well gives both CLIs' checks, and these say nothing about an IOS device. On an ASA
# each prints the config lines that start with those words.
ASA_SECTIONS = {"aaa-server", "crypto", "group-policy", "http", "snmp-server", "ssh", "telnet", "tunnel-group", "webvpn"}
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
    return len(w) == 2 and w[0] == "show" and len(w[1]) >= 3 and "running-configuration".startswith(w[1])


def _asa_section(base):
    """The words after 'show running-config' when they name an ASA section, else None."""
    w = base.lower().split()
    return " ".join(w[2:]) if len(w) > 2 and _is_running_config(" ".join(w[:2])) and w[2] in ASA_SECTIONS else None


def asa_section(lines, words):
    """The 0-based indexes 'show running-config <words>' prints on an ASA: each top-level line that
    starts with those words, and the lines indented under it."""
    out, inside = [], False
    for i, ln in enumerate(lines):
        if not ln.startswith(" "):
            inside = ln.lower().split()[:len(words.split())] == words.split()
        if inside:
            out.append(i)
    return out


def source_file(base, folder, config_file):
    """(the saved file that holds this command's output or None, the file name it would have).
    The command's own file first; plain 'show running-config' is the platform's config file."""
    own = saved_path(folder, slug(base))        # VPN status is kept as device state, out of git
    if own.is_file():
        return own, own.name
    if _is_running_config(base) and config_file:
        cfg = Path(folder) / config_file
        return (cfg if cfg.is_file() else None), cfg.name
    return None, own.name


def _translate(pattern, underscore=True):
    """An IOS pattern as a Python one: '_' outside a [...] class and not after a backslash becomes
    the delimiter match (underscore=False, FortiOS grep: '_' is a plain character). Refuses a repeated group that holds a repeat, a choice or another group:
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
        out.append(_DELIM if c == "_" and underscore and not in_class else c)
        i += 1
    return "".join(out)


def _regex(pattern, underscore=True, flags=0):
    if not pattern.strip():
        raise ValueError("the filter has no pattern")
    if len(pattern) > MAX_PATTERN:
        raise ValueError("the filter's pattern is one this script does not run")
    try:
        return re.compile(_translate(pattern, underscore), flags)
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


# ---------- FortiOS: 'show <config path>' from the saved full 'show', and the grep filter ----------
_FGT_SCOPES = ((), ("config global",), ("config vdom", "edit"))     # where a config section can sit
_FGT_ESCAPED = re.compile(r"\\.")      # a backslash and the character it escapes: \" and \\ are no quote
MAX_UNSET = 50


def fortios_blocks(lines):
    """Every block of a saved FortiOS 'show': (the scope it sits in, its opening line, the index
    of that line, the index of the 'end' or 'next' that closes it). The opening line is 'config
    <path>' in lower case, or 'edit' without its name; scope is the opening lines above it. A
    quoted value that runs over several lines (a certificate, a replacement message) is skipped
    whole, so an 'end' inside it closes nothing."""
    out, stack, in_string = [], [], False
    for i, raw in enumerate(lines):
        odd = _FGT_ESCAPED.sub("", raw).count('"') % 2 == 1
        if in_string:
            in_string = not odd
            continue
        in_string = odd
        s = " ".join(raw.split())
        if s.startswith("config "):
            stack.append((s.lower(), i))
        elif s.startswith("edit "):
            stack.append(("edit", i))
        elif s in ("next", "end") and stack:
            if s == "end" and stack[-1][0] == "edit":       # an entry closed by 'end' with no 'next'
                head, start = stack.pop()
                out.append((tuple(h for h, _ in stack), head, start, i))
            if stack and (s == "end") == (stack[-1][0] != "edit"):
                head, start = stack.pop()
                out.append((tuple(h for h, _ in stack), head, start, i))
    return out


def fortios_section(blocks, path):
    """(the blocks 'show <path>' prints from a saved full 'show', how many VDOMs lack one). The
    blocks: every 'config <path>' block at the top of the config, of 'config global' or of a VDOM
    (a multi-VDOM 'show' holds one per VDOM). A per-VDOM section that some VDOM with config in it
    does not have is counted: there it is unset or hidden, which the other VDOMs' lines do not show."""
    want = "config " + " ".join(path.lower().split())
    found = [b for b in blocks if b[1] == want and b[0] in _FGT_SCOPES]
    per_vdom = [b for b in found if b[0] == _FGT_SCOPES[2]]
    vdoms = [(start, end) for scope, head, start, end in blocks if head == "edit" and scope == ("config vdom",)
             and any(s == _FGT_SCOPES[2] and start < a < end for s, _, a, _ in blocks)]
    lacking = sum(1 for start, end in vdoms if not any(start < b[2] < end for b in per_vdom)) \
        if per_vdom and len(per_vdom) == len(found) else 0
    return found, lacking


def fortios_unset(blocks, section, hits):
    """Where a setting is at its default inside the blocks 'show <path>' printed: the index of each
    table entry ('edit') with no matching line, or of the block itself when it has no entries and
    no matching line. FortiOS prints only what is set, so these places say nothing by themselves."""
    out = []
    for scope, head, start, end in section:
        entries = [(a, b) for s, h, a, b in blocks if h == "edit" and s == scope + (head,) and start < a < end]
        places = entries or [(start, end)]
        out += [a for a, b in places if not any(a < i < b for i in hits)]
    return sorted(out)


def split_fortios(command):
    """(the show or get command, the filter word or None, the filter's options, its pattern).
    options: i, v and f as True, A, B and C as a number of lines. Raises ValueError for a grep
    option or pattern this script does not copy."""
    base, bar, tail = str(command).strip().partition("|")
    base = " ".join(base.split())
    if not bar:
        return base, None, {}, ""
    word, _, rest = tail.strip().partition(" ")
    word, rest, opts = word.lower(), rest.strip(), {}
    while word == "grep" and rest.startswith("-"):
        opt, _, rest = rest.partition(" ")
        rest = rest.strip()
        context = re.fullmatch(r"-([ABC])(\d*)", opt)
        if context:
            n = context.group(2)
            if not n:
                n, _, rest = rest.partition(" ")
                rest = rest.strip()
            if not n.isdigit():
                raise ValueError(f"the grep option {opt} needs a number of lines")
            opts[context.group(1)] = min(int(n), MAX_LINES)
        elif re.fullmatch(r"-[ivf]+", opt):
            opts.update({c: True for c in opt[1:]})
        else:
            raise ValueError(f"the grep option '{opt}' is not one this script copies")
    if len(rest) >= 2 and rest[0] == rest[-1] and rest[0] in "\"'":
        rest = rest[1:-1]
    elif " " in rest:
        raise ValueError("a grep pattern with a space in it must be in quotes")
    return base, word, opts, rest


def select_fortios(lines, picked, opts, pattern, blocks=None):
    """Of `picked` (the indexes of the lines the command prints unfiltered), the ones FortiOS
    grep prints. -f also prints the 'config' and 'edit' line above each match and the 'next' or
    'end' that closes it: the device shows a match in its place in the config."""
    rx = _regex(pattern, underscore=False, flags=re.I if opts.get("i") else 0)
    hits = [k for k, i in enumerate(picked) if bool(rx.search(lines[i])) != bool(opts.get("v"))]
    before, after = (opts.get(x, opts.get("C", 0)) for x in ("B", "A"))
    keep = {picked[j] for k in hits for j in range(max(0, k - before), min(len(picked), k + after + 1))}
    if opts.get("f") and hits:
        printed, at = set(picked), sorted(picked[k] for k in hits)
        for _, _, start, end in fortios_blocks(lines) if blocks is None else blocks:
            if start in printed and end in printed and any(start < i < end for i in at):
                keep.update((start, end))
    return sorted(keep)


def _refused(out, base, name):
    """No evidence: the last snapshot was refused this command, so its saved file is an older one."""
    return {**out, "status": MISSING, "file": name, "lines": [], "matched": 0,
            "note": f"the device refused '{base}' in the last snapshot; the saved {name} is from an earlier one and "
                    "may no longer be true"}


def _run_fortios(out, folder, config_file, cache, refused=()):
    """run() for a FortiOS command. 'show' and 'show <config path>' read the saved full 'show'
    (the platform's config file); a path the saved config has no block for gives no evidence: the
    device prints nothing set there, or the snapshot account cannot see it. Any other show or get
    command reads its own saved output only."""
    try:
        base, kind, opts, pattern = split_fortios(out["command"])
    except ValueError as e:
        return {**out, "status": UNSUPPORTED, "note": str(e)}
    words = base.lower().split()
    if not words or words[0] not in ("show", "get"):
        return {**out, "status": UNSUPPORTED, "note": "not a show or get command"}
    if kind not in (None, "grep"):
        return {**out, "status": UNSUPPORTED, "note": f"the output filter '| {kind}' is not one this script copies"}
    own = Path(folder) / slug(base)
    cfg = Path(folder) / config_file if config_file else None
    # 'show full-configuration' prints the defaults too, which the saved 'show' does not hold
    is_config = words[0] == "show" and words[1:2] != ["full-configuration"]
    from_config = is_config and bool(cfg) and cfg.is_file() and (not own.is_file() or own == cfg)
    path, out["file"] = (cfg, cfg.name) if from_config else (own, own.name)
    if not path.is_file():
        return {**out, "status": MISSING, "note": f"the snapshot has no saved output of '{base}' ({own.name})"}
    if path != cfg and path.name in refused:
        return _refused(out, base, path.name)
    lines = read_lines(path, cache)
    if sum(1 for ln in lines if ln.strip()) < (SPARSE if from_config else 1):
        return {**out, "status": MISSING, "note": f"the saved file {path.name} is empty or nearly empty"}
    if is_config:
        out["defaults_hidden"] = True       # 'show' prints only what is set: nothing printed is not 'off'
    blocks = fortios_blocks(lines)
    picked, section = list(range(len(lines))), []
    if from_config and len(words) > 1:
        section, lacking = fortios_section(blocks, " ".join(words[1:]))
        picked = sorted(i for _, _, start, end in section for i in range(start, end + 1))
        name = "config " + " ".join(words[1:])
        if not picked or lacking:
            where = f"has no '{name}' section" if not picked else f"has no '{name}' section in {lacking} of its VDOMs"
            return {**out, "status": MISSING, "file": own.name,
                    "note": f"the saved config ({path.name}) {where}: nothing is set there, or the snapshot account "
                            f"cannot see it. The snapshot has no saved output of '{base}' ({own.name}) to tell which"}
    try:
        if kind:
            shown = picked
            picked = select_fortios(lines, picked, opts, pattern, blocks)
            if section and not opts.get("v"):
                rx = _regex(pattern, underscore=False, flags=re.I if opts.get("i") else 0)
                unset = fortios_unset(blocks, section, [i for i in shown if rx.search(lines[i])])
                out["unset_count"] = len(unset)
                out["unset"] = [{"line": i + 1, "text": mask(lines[i].rstrip())} for i in unset[:MAX_UNSET]]
    except ValueError as e:
        return {**out, "status": UNSUPPORTED, "note": str(e)}
    return _record(out, lines, picked)


def _record(out, lines, picked):
    """The picked lines of a saved file as a ran command's result: blank lines left out, and the
    snapshot's own '(no output)' note, which the device never printed."""
    picked = [i for i in picked if lines[i].strip() and lines[i].strip() != NO_OUTPUT]
    out["matched"] = len(picked)
    out["truncated"] = len(picked) > MAX_LINES
    out["lines"] = [{"line": i + 1, "text": mask(lines[i].rstrip())} for i in picked[:MAX_LINES]]
    return out


def run(command, folder, config_file=None, cache=None, syntax=IOS, refused=()):
    """One check command against one device's saved files. Returns {command, status, file,
    matched, lines: [{line, text}], truncated, note}: status 'ran' (lines holds what the device
    would print, [] when nothing), 'no saved output' (the snapshot has no file for the command) or
    'not supported' (not a show command, or a filter this script does not copy). line is the
    1-based line number in file; text has its secrets hidden. syntax: whose CLI the command is
    written for: IOS, ASA (IOS filters, and a config section read from the saved config), FORTIOS
    (show and get, with grep), or None for another CLI, read with the IOS filters. A FortiOS
    result read from a saved 'show' also has defaults_hidden, and a grep on a config section has
    unset: the entries (or the block) of that section where no line matched (fortios_unset).
    refused: the file names of the commands the device refused in the last snapshot. A file still
    saved for one of them is an older run's and is no evidence ('no saved output')."""
    out = {"command": str(command).strip(), "status": RAN, "file": None, "matched": 0, "lines": [], "truncated": False,
           "note": None}
    if syntax == FORTIOS:
        return _run_fortios(out, folder, config_file, cache, refused)
    base, kind, pattern = split(command)
    if not base.lower().startswith("show "):
        return {**out, "status": UNSUPPORTED, "note": "not a show command"}
    section = _asa_section(base)
    if section and syntax == IOS:
        return {**out, "status": UNSUPPORTED, "note": f"'{base}' is the advisory's check for ASA and FTD, not for IOS"}
    path, name = source_file(base, folder, config_file)
    if section and syntax == ASA and path is None:
        base = "show running-config"
        path, name = source_file(base, folder, config_file)
    else:
        section = None
    out["file"] = name
    if path is None:
        return {**out, "status": MISSING, "note": f"the snapshot has no saved output of '{base}' ({name})"}
    if name in refused and name != config_file:     # a refused config command is a gap of its own (coverage.py)
        return _refused(out, base, name)
    lines = read_lines(path, cache)
    if sum(1 for ln in lines if ln.strip()) < (SPARSE if _is_running_config(base) else 1):
        # an empty or cut-short file would make every filter print nothing
        return {**out, "status": MISSING, "note": f"the saved file {name} is empty or nearly empty"}
    try:
        shown = asa_section(lines, section) if section else range(len(lines))
        picked = [shown[i] for i in select([lines[i] for i in shown], kind, pattern)]
    except ValueError as e:
        return {**out, "status": UNSUPPORTED, "note": str(e)}
    return _record(out, lines, picked)


def line_at(folder, name, number, cache=None):
    """Line `number` (1-based) of the saved file `name` in a device folder, or None when the name
    is not a plain file name of that folder or the line does not exist."""
    name = str(name or "")
    if not name or Path(name).name != name or name in (".", ".."):
        return None
    path = saved_path(folder, name)
    if not path.is_file():
        return None
    lines = read_lines(path, cache)
    try:
        n = int(number)
    except (TypeError, ValueError):
        return None
    return lines[n - 1] if 1 <= n <= len(lines) else None
