#!/usr/bin/env python3
# ============================================================
# Script:       inventory.py
# Purpose:      Add devices to the snapshot repo's inventory.yaml from a pasted list or a CSV.
#               Shows what it would add; saves only with --write, after the user's yes (ADR 0002).
#               Only ever adds: existing entries, tags, comments and layout stay as they are.
# Usage:        python inventory.py add (--from FILE | --from -) --site SITE --username USER
#                 [--credential NAME] [--repo PATH | --network NAME] [--write]
#               In another script:
#                 plan = inventory.plan(repo, devices, site, username, credential)
#                 inventory.write(plan)      # only once the user approved that plan
#               devices: [{name, host, platform, site}]; platform is a profile name or what
#               someone wrote, site falls back to the run's. A device may carry its own username and
#               credential; the others get the run's.
# Input:        A CSV with headers, comma or tab lines (name, address, platform[, site]), or
#               "core-01 10.0.0.1 cisco ios" lines. Blank lines and # lines are skipped.
# Dependencies: pyyaml
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        One JSON report on stdout. A device is added only when nothing about it is open:
#               clashes, unknown platforms and lines that can't be used are listed, never guessed or
#               merged. Names and addresses are untrusted text (they can come from a device), so
#               they are validated before use. An inventory that can't be read or safely edited gives
#               one JSON line on stderr, exit code 3, and is left alone.
# ============================================================
import argparse
import codecs
import csv
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

prereq.require_packages("network-setup")
import yaml
import platforms
import snapshotrepo

HEADER = "# The devices the network-ops skills connect to. Passwords are not stored here.\n"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")          # it becomes a folder name
RESERVED = re.compile(r"(con|prn|aux|nul|com\d|lpt\d)(\..*)?", re.I)   # not usable on Windows
LABEL = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
BREAK = re.compile("\r\n|[\n\r\x85\u2028\u2029]")              # what YAML calls a line break
# column headers, lower case with single spaces, the preferred one first
COLUMNS = {"name": ("name", "device name", "hostname", "host name", "device"),
           "host": ("ip", "ip address", "management ip", "mgmt ip", "management ip address", "management address",
                    "mgmt address", "address", "host"),
           "platform": ("device type", "platform", "os", "type"),
           "vendor": ("vendor", "manufacturer"),
           "site": ("site", "location")}
HEADER_WORDS = {w for names in COLUMNS.values() for n in names for w in n.split()}


class InventoryError(snapshotrepo.RepoError):
    """Nothing was written. `code`: bad_inventory (it can't be read), cannot_edit (its layout can't
    be added to safely), inventory_changed, write_failed, bad_list, bad_value, no_snapshot_repo."""


# ---------- reading the list ----------
def decode(raw):
    """Text from a file or stdin: UTF-8, UTF-16 with a BOM (PowerShell), else Windows-1252 (Excel)."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _cells(line):
    """The cells of a comma, tab or semicolon line, or None for a line with none of them."""
    delimiter = next((d for d in "\t,;" if d in line), None)
    if not delimiter:
        return None
    return [c.strip() for c in next(csv.reader([line], delimiter=delimiter, strict=True, skipinitialspace=True))]


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return "%" not in text      # an IPv6 zone may hold any character
    except ValueError:
        return False


def _header(cells):
    """{field: [column numbers, the preferred one first]} when this line is a header, else None."""
    heads = [" ".join(re.split(r"[\s_-]+", c.lower())) for c in cells]
    found = {f: [heads.index(n) for n in names if n in heads] for f, names in COLUMNS.items()}
    if sum(bool(cols) for cols in found.values()) < 2:
        return None
    if not found["name"] and len(found["host"]) > 1 and "host" in heads:
        found["name"] = [found["host"].pop()]       # "Host, IP": the host column is the name
    missing = [label for f, label in (("name", "name"), ("host", "address")) if not found[f]]
    if missing:
        raise InventoryError("bad_list", f"the list's header line has no {' or '.join(missing)} column")
    return found


def _platform_cells(cells, vendor):
    """One platform from a row's platform, OS and type cells, read together with its vendor cell. Cells
    that disagree are handed on together, so the user is asked."""
    def named(cell):
        alone = platforms.from_name(cell)
        if not vendor or cell in platforms.PROFILES or cell.lower().startswith(vendor.lower()):
            return alone
        return platforms.from_name(f"{vendor} {cell}")
    known = {p for p in map(named, cells) if p}
    return known.pop() if len(known) == 1 else " ".join(dict.fromkeys(v for v in [vendor] + cells if v))


def parse(text):
    """(devices, problems) from a pasted list or a CSV."""
    devices, problems, columns, first = [], [], None, True
    for number, line in enumerate(re.split(r"\r\n|\r|\n", text.lstrip("\ufeff")), 1):
        line = line.strip(" ") if "\t" in line else line.strip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        was_first, first = first, False
        try:
            cells = _cells(line)
        except csv.Error:
            # with a header, only the first cell: a column this script doesn't use may hold a password
            shown = re.split(r"[\t,;]", line)[0] if columns else line
            problems.append(_problem(number, shown, "a quote is not closed, or the line is not valid CSV"))
            continue
        if was_first:
            columns = _header(cells) if cells else None
            words = re.split(r"[\s_-]+", line.lower())
            if columns or (not cells and len(words) > 1 and set(words) <= HEADER_WORDS):
                continue
        if columns:
            def pick(field):
                return [cells[i] for i in columns[field] if cells and i < len(cells) and cells[i]]
            name, host, site = (next(iter(pick(f)), "") for f in ("name", "host", "site"))
            platform = _platform_cells(pick("platform"), next(iter(pick("vendor")), ""))
            shown = ", ".join(v for v in (name, host, platform, site) if v)
        else:
            if cells:
                while cells and not cells[-1]:
                    cells.pop()
                if len(cells) > 4:
                    problems.append(_problem(number, ", ".join(cells[:4]), "more than 4 columns and no header "
                                             "line: use name, address, platform, site"))
                    continue
            else:
                cells = line.split(None, 2)
            name, host, platform, site = (cells + [""] * 4)[:4]
            if _is_ip(name) and not _is_ip(host):
                name, host = host, name
            shown = line
        devices.append({"name": name, "host": host, "platform": platform, "site": site, "line": number, "text": shown})
    return devices, problems


# ---------- checking each device ----------
def _problem(line, text, why):
    return {"line": line, "text": text[:200], "why": why}


def _bad_name(value):
    """Why this can't be a device or site name (both become folder names), or None."""
    if not NAME.fullmatch(value):
        return "must be 1 to 63 letters, digits, dots, dashes or underscores, starting with a letter or digit"
    if value.endswith("."):
        return "can't end in a dot"
    if RESERVED.fullmatch(value):
        return "is a name Windows reserves"
    return None


def _valid_host(value):
    if _is_ip(value):
        return True
    labels = value.split(".")
    # an all-digit last label is a mistyped address (10.0.0.256), never a DNS name
    return len(value) <= 253 and all(LABEL.fullmatch(x) for x in labels) and not labels[-1].isdigit()


def _address(host):
    """An address in one form, so two spellings of it compare equal."""
    text = str(host).strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.rstrip(".").lower()


def _same(a, b):
    """What two entries share: a list of "name" and "address"."""
    return ([w for w, x, y in (("name", str(a["name"]).lower(), str(b["name"]).lower()),
                               ("address", _address(a["host"]), _address(b["host"]))) if x == y])


# ---------- the inventory file ----------
def _read(path):
    """(text or None, data) of the inventory. Raises when it can't be used."""
    if not path.exists():
        return None, {}
    try:
        with open(path, encoding="utf-8", newline="") as f:      # keep the line endings as they are
            text = f.read()
        data = yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as e:
        where = getattr(e, "problem_mark", None)
        why = (getattr(e, "problem", None) or (str(e).splitlines() or ["?"])[0])
        raise InventoryError("bad_inventory", f"{path} can't be read: {why}"
                             + (f" (line {where.line + 1})" if where else "") + "; it was left as it is")
    data = {} if data is None else data
    ok = isinstance(data, dict) and isinstance(data.get("defaults") or {}, dict) and all(
        isinstance(data.get(k) or [], list) and all(isinstance(d, dict) for d in data.get(k) or [])
        for k in ("devices", "fmc", "checkpoint_mgmt"))
    if not ok:
        raise InventoryError("bad_inventory", f"{path} is not an inventory (expected defaults: and a list under "
                             "devices:); it was left as it is")
    return text, data


def _digest(text):
    return None if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()


def _listed(data):
    """Everything the inventory already names. An FMC is included: its name is a folder too."""
    defaults = data.get("defaults") or {}
    rows = [("devices", {**defaults, **d}) for d in data.get("devices") or []]
    rows += [("fmc", d) for d in data.get("fmc") or []]
    return [{"name": d.get("name", ""), "host": d.get("host", ""), "platform": d.get("device_type"), "under": under}
            for under, d in rows]


def _entry_line(entry):
    return yaml.safe_dump(entry, default_flow_style=True, sort_keys=False, allow_unicode=True,
                          width=float("inf")).strip()


def _next_line(text, pos):
    """Where the line after the one holding pos starts (pos itself when a line starts there)."""
    if pos and BREAK.fullmatch(text[pos - 1]):
        return pos
    m = BREAK.search(text, pos)
    return m.end() if m else len(text)


def _put_lines(text, pos, lines, eol):
    if pos and not BREAK.fullmatch(text[pos - 1]):
        lines = [""] + lines                                      # the file has no final newline
    return text[:pos] + eol.join(lines) + eol + text[pos:]


def _insert(text, entries, key="devices"):
    """(new text, the YAML lines added) with the entries at the end of devices:, or of another list."""
    lines = [_entry_line(e) for e in entries]
    first = BREAK.search(text)
    eol = first.group() if first else "\n"
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    is_map = isinstance(root, yaml.MappingNode)
    left = root.start_mark.column if is_map else 0
    pairs = [(k, v) for k, v in root.value if k.value == key] if is_map else []
    if not pairs:
        added = [" " * left + f"{key}:"] + [" " * (left + 2) + "- " + x for x in lines]
        return _put_lines(text, len(text), added, eol), added
    node = pairs[-1][1]
    start, end = node.start_mark.index, node.end_mark.index
    if not (isinstance(node, yaml.SequenceNode) and node.value):   # nothing listed yet
        if root.flow_style or BREAK.search(text, start, end):
            return _insert_in_brackets(text, start, end, lines)
        added = [" " * (left + 2) + "- " + x for x in lines]
        if end > start:                                           # [], null or ~ gives way to the list
            head = text[:start].rstrip(" ")
            text, start = head + text[end:], len(head)
        return _put_lines(text, _next_line(text, start), added, eol), added
    if node.flow_style:
        return _insert_in_brackets(text, start, end, lines)
    inside = _tokens(text, start, end)
    column = next(t for t in inside if isinstance(t, yaml.BlockEntryToken)).start_mark.column
    pos = _next_line(text, inside[-1].end_mark.index)
    note = re.compile(r" {%d,}#[^\r\n]*(\r\n|\n|\r|$)" % (column + 1))
    while note.match(text, pos):                                  # a comment that belongs to the last entry
        pos = note.match(text, pos).end()
    added = [" " * column + "- " + x for x in lines]
    return _put_lines(text, pos, added, eol), added


def _tokens(text, start, end):
    """What is really written between two positions (YAML also puts empty markers at the end)."""
    return [t for t in yaml.scan(text, Loader=yaml.SafeLoader) if start <= t.start_mark.index < end]


def _insert_in_brackets(text, start, end, lines):
    """For a list written as devices: [{...}, {...}]."""
    inside = _tokens(text, start, end)
    if len(inside) < 2 or not isinstance(inside[-1], yaml.FlowSequenceEndToken):
        raise ValueError("devices: is not a list that can be added to")
    last = inside[-2]
    pos = last.end_mark.index
    glue = {yaml.FlowSequenceStartToken: "", yaml.FlowEntryToken: " "}.get(type(last), ", ")
    return text[:pos] + glue + ", ".join(lines) + text[pos:], lines


def _build(path, text, data, entries, key="devices"):
    """(new text, lines added), proven by reading it back: the old data with the entries at the
    end of devices: (or another list), and nothing else different."""
    lines = [_entry_line(e) for e in entries]
    try:
        if text is None:
            text = HEADER + "defaults: " + _entry_line(data["defaults"]) + "\n"
            new, _ = _insert(text, entries)
            added = new.splitlines()
        else:
            new, added = _insert(text, entries, key)
        same = yaml.safe_load(new) == {**data, key: (data.get(key) or []) + entries}
    except (ValueError, IndexError, StopIteration, yaml.YAMLError):
        same = False
    if not same:
        raise InventoryError("cannot_edit", f"{path} is laid out in a way that can't be added to safely, so it was "
                             f"left as it is; the user can add these lines under {key}: themselves", lines=lines)
    return new, added


def _swap(path, text, data, old, new, key):
    """The text with one entry of a list replaced, proven by reading it back: nothing else is different."""
    line, fresh = _entry_line(old), _entry_line(new)
    changed = text.replace(line, fresh) if text.count(line) == 1 else text
    try:
        same = yaml.safe_load(changed) == {**data, key: [new if x == old else x for x in data[key]]}
    except yaml.YAMLError:
        same = False
    if not same:
        raise InventoryError("cannot_edit", f"{path} is laid out in a way that can't be changed safely, so it was left as "
                             f"it is; the user can put this line in place of {old['name']}'s under {key}: themselves", lines=["- " + fresh])
    return changed, ["- " + fresh]


# ---------- the plan ----------
def plan(repo, devices, site, username, credential=None):
    """What adding these devices would do. Changes nothing. Returns:
    path, sha256 (the file as it was read; None when there is none), new_defaults (for a new file)
    add           the entries write() saves, and preview, their exact YAML lines
    already       same name and address as an entry in the inventory, or as an earlier line
    clashes       same name or same address as something different, each with what it clashes `with`
    ask_platform  no platform given, or one that is unknown or could be several
    problems      {line, text, why}: can't be used as it is
    written       false; write() makes it true"""
    repo = Path(repo)
    if not repo.is_dir():
        raise InventoryError("no_snapshot_repo", f"there is no folder at {repo}", path=str(repo))
    if _bad_name(str(site)):
        raise InventoryError("bad_value", f"site {str(site)[:80]!r} {_bad_name(str(site))}")
    own = [(d["username"], d.get("credential")) for d in devices if d.get("username")]
    for what, value in [("username", username or ""), ("credential", credential)] + [
            pair for u, c in own for pair in (("username", u), ("credential", c))]:
        if value is not None and not (value and value == value.strip() and value.isprintable()):
            raise InventoryError("bad_value", f"{what} is empty, or has a space at an end or a control character in it")
    path = repo / "inventory.yaml"
    text, data = _read(path)
    if text is None:
        data = {"defaults": {"username": username}}
    out = {"kind": "inventory-plan", "path": str(path), "sha256": _digest(text),
           "new_defaults": data["defaults"] if text is None else None, "add": [], "already": [], "clashes": [],
           "ask_platform": [], "problems": [], "preview": [], "written": False}

    good = []
    for d in devices:
        d = {**d, **{k: str(d.get(k) or "").strip() for k in ("name", "host", "platform", "site")}}
        d["site"] = d["site"] or str(site)
        why = None
        if not d["name"] or not d["host"]:
            why = "needs a name and an address"
        elif _bad_name(d["name"]):
            why = "the name " + _bad_name(d["name"])
        elif not _valid_host(d["host"]):
            why = "the address is not a valid IP address or DNS name"
        elif _bad_name(d["site"]):
            why = "the site " + _bad_name(d["site"])
        if why:
            shown = str(d.get("text") or " ".join(d[k] for k in ("name", "host", "platform") if d[k]))
            out["problems"].append(_problem(d.get("line"), shown, why))
            continue
        d["profile"] = platforms.from_name(d["platform"])
        good.append(d)

    listed = _listed(data)
    kept = []
    for d in good:
        if any(len(_same(d, x)) == 2 and x["under"] == "devices" for x in listed):
            out["already"].append({**_show(d), "where": "inventory"})
            continue
        twin = next((k for k in kept if len(_same(d, k)) == 2 and d["site"].lower() == k["site"].lower()
                     and (d["profile"] == k["profile"] or not d["profile"] or not k["profile"])), None)
        if twin:                                                  # the same device twice in the list
            if d["profile"] and not twin["profile"]:
                twin.update(profile=d["profile"], platform=d["platform"])
            out["already"].append({**_show(d), "where": "list"})
        else:
            kept.append(d)
    for d in kept:
        rivals = [{"name": x["name"], "host": x["host"], "platform": x["platform"], "where": "inventory",
                   "same": _same(d, x)} for x in listed if _same(d, x)]
        rivals += [{**_show(x), "where": "list", "same": _same(d, x)} for x in kept if x is not d and _same(d, x)]
        if rivals:
            out["clashes"].append({**_show(d), "with": rivals})
        elif not d["profile"]:
            out["ask_platform"].append(_show(d))
        else:
            account = (d["username"], d.get("credential")) if d.get("username") else (username, credential)
            out["add"].append(_entry(d, data.get("defaults") or {}, *account))
    if out["add"]:
        out["preview"] = _build(path, text, data, out["add"])[1]
    return out


def _show(d):
    return {"name": d["name"], "host": d["host"], "platform": d["platform"], "site": d["site"], "line": d.get("line")}


def _entry(d, defaults, username, credential):
    entry = {"name": d["name"], "host": d["host"], "site": d["site"], "device_type": d["profile"]}
    if defaults.get("username") != username:
        entry["username"] = username
        # the default credential belongs to the default account: don't inherit its password
        if defaults.get("credential") and not credential:
            credential = username
    if credential and credential != (defaults.get("credential") or username):
        entry["credential"] = credential
    return entry


def write(plan):
    """Save a plan's `add` entries, once the user approved it. Returns the plan with written: true
    (false when there was nothing to add). Refused when the file changed since the plan."""
    if not plan["add"]:
        return plan
    path = Path(plan["path"])
    text, data = _read(path)
    if _digest(text) != plan["sha256"]:
        raise InventoryError("inventory_changed", f"{path} changed since this was shown: plan again")
    if text is None:
        data = {"defaults": plan["new_defaults"]}
    if plan.get("replaces"):
        new, _ = _swap(path, text, data, plan["replaces"], plan["add"][0], plan["key"])
    else:
        new, _ = _build(path, text, data, plan["add"], plan.get("key", "devices"))
    target = Path(os.path.realpath(path))                         # a link stays a link
    tmp = target.with_name(target.name + ".adding")
    try:
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        if target.exists():
            shutil.copymode(target, tmp)
        os.replace(tmp, target)
    except OSError as e:
        if tmp.exists():
            tmp.unlink()
        raise InventoryError("write_failed", f"{path} could not be saved: {e.strerror}; it was left as it is")
    return {**plan, "written": True}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Add devices to the inventory from a list. Shows the result; saves "
                                 "it only with --write.")
    sub = ap.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="add devices from a pasted list or a CSV")
    add.add_argument("--from", dest="source", required=True, metavar="FILE", help="the list; - reads it from stdin")
    add.add_argument("--site", required=True, help="the site for devices whose line names none")
    add.add_argument("--username", required=True, help="the read-only account the devices are read with")
    add.add_argument("--credential", help="the stored password's name, when it is not the username")
    where = add.add_mutually_exclusive_group()
    where.add_argument("--repo", help="the snapshot repo; default: the one chosen on first use")
    where.add_argument("--network", help="this network's snapshot repo")
    add.add_argument("--write", action="store_true", help="save it (only after the user approved what was shown)")
    args = ap.parse_args(argv)
    try:
        loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
        try:
            raw = sys.stdin.buffer.read() if args.source == "-" else Path(args.source).expanduser().read_bytes()
        except OSError as e:
            raise InventoryError("bad_list", f"{args.source} can't be read: {e.strerror}")
        devices, problems = parse(decode(raw))
        report = plan(loc["path"], devices, args.site, args.username, args.credential)
        report["problems"] = sorted(problems + report["problems"], key=lambda p: p["line"])
        if args.write:
            report = write(report)
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)
    snapshotrepo.announce(loc)
    print(json.dumps({**report, **snapshotrepo.report_fields(loc), "platforms": platforms.PROFILES}, indent=1))


if __name__ == "__main__":
    main()
