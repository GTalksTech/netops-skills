# ============================================================
# Script:       seenneighbors.py
# Purpose:      The neighbors in the saved CDP and LLDP output that no inventory device matches: seen, but
#               not audited.
# Usage:        rows, read = seenneighbors.read(repo, inventory, devices)
#               # rows: [{what: "neighbor", kind, name, address, platform, why, seen_from: [{device, port}]}]
#               # read: {"read": [device], "not_read": [device], "no_name": how many gave no name}
# Author:       G Talks Tech
# Notes:        Reads files only and never scans. The parsers are lib/topology's; kind is worked out here, from
#               what the neighbor says it is. Phones, access points and hosts keep their own kind, so the
#               report can count them instead of listing them beside routers. A neighbor that does not say
#               what it is counts as a network device: it is never dropped on a guess. "AIR-AP3802I" with
#               "Router Trans-Bridge" was read in a post (https://community.cisco.com/t5/switching/
#               access-point-getting-mac-address-as-name-in-cdp-neighbours/m-p/4450121, 2026-12-23), so the
#               model decides for an access point. The other patterns were not read from a device.
#               Names match without their domain and in any case, as in lib/topology and lib/hosttable. An
#               inventory device is known by its inventory name, its configured host name and its address.
# ============================================================
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import topology
from snapshotfiles import slug

DEVICE, PHONE, AP, HOST = KINDS = ("network device", "phone", "access point", "host")
_START = {"cdp": r"(?=^Device ID:)", "lldp": r"(?=^Local Intf:|^Interface \S+ detected)"}
_PARSE = {"cdp": topology.parsers.cdp, "lldp": topology.parsers.lldp}
_HOSTNAME = re.compile(r'^\s*(?:set )?hostname "?([^"\s]+)', re.M)
_CONFIGS = ("show running-config view full", "show running-config", "show")


def _key(name):
    return topology.short_host(name).casefold()


def _text(folder, commands):
    """The first of these commands' saved output, or None."""
    for c in commands if isinstance(commands, tuple) else (commands,):
        path = folder / slug(c)
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    return None


def _kind(block, name):
    """What a neighbor says it is. CDP spells its capabilities out; LLDP gives letters (R router, B bridge,
    W access point, T telephone, S station)."""
    cdp = re.search(r"Capabilities:[ \t]*([^\r\n]*)", block)
    lldp = re.search(r"^Enabled Capabilities:[ \t]*([^\r\n]*)", block, re.M)
    model = re.search(r"Platform:\s*([^,\r\n]+)", block)
    says = "" if lldp else cdp.group(1) if cdp else ""
    letters = set(re.findall(r"\b[A-Z]\b", lldp.group(1))) if lldp else set()
    model = model.group(1) if model else ""
    if "T" in letters or re.search(r"\bPhone\b", f"{says} {model}") or re.fullmatch(r"SEP[0-9A-F]{12}", name, re.I):
        return PHONE
    if "W" in letters and "R" not in letters or re.search(r"\b(AIR-(CAP|AP|LAP|SAP)|C91\d\d|CW91\d\d)", model):
        return AP
    if letters == {"S"} or says.split() == ["Host"]:
        return HOST
    return DEVICE


def _entries(protocol, text):
    """Each neighbor of one saved output, as (topology's row or None when it gives no name, its text)."""
    for block in re.split(_START[protocol], text, flags=re.M)[1:]:
        yield next(iter(_PARSE[protocol](block)), None), block


def _known(repo, inventory):
    """(names, addresses) of every inventory device, in or out of this run."""
    names, addresses = set(), set()
    defaults = inventory.get("defaults") if isinstance(inventory.get("defaults"), dict) else {}
    for d in [d for k in ("devices", "fmc") for d in inventory.get(k) or [] if isinstance(d, dict) and d.get("name")]:
        d = {**defaults, **d}
        names.add(_key(d["name"]))
        if d.get("host"):
            names.add(_key(d["host"]))
            addresses.add(str(d["host"]).strip())
        folder = _folder(repo, d)
        config = _text(folder, _CONFIGS) if folder else None
        said = _HOSTNAME.search(config) if config else None
        if said:
            names.add(_key(said.group(1)))
    return names, addresses


def _folder(repo, device):
    """A device's saved files, or None when its inventory name or site is no plain folder name."""
    folder = Path(repo) / str(device.get("site", "unassigned")) / str(device["name"])
    return folder if folder.resolve().parent.parent == Path(repo).resolve() else None


def read(repo, inventory, devices):
    """The unknown neighbors of these devices, network devices first, and where neighbors could be read."""
    names, addresses = _known(repo, inventory)
    rows, seen, missing, no_name = {}, [], [], 0
    for d in devices:
        folder, on = _folder(repo, d), False
        for protocol in _START:
            text = _text(folder, topology.CMD[protocol]) if folder else None
            if text is None or re.search(r"(CDP|LLDP) is (not enabled|disabled)", text, re.I) or not text.strip() \
                    or text.lstrip().startswith("(no output)"):
                continue
            on = True
            for n, block in _entries(protocol, text):
                if n is None:
                    no_name += 1
                    continue
                address = re.search(r"^\s*(?:IP address|IP|IPv4 address):\s*(\d+\.\d+\.\d+\.\d+)", block, re.M)
                address = address.group(1) if address else None
                if _key(n["remote"]) in names or address in addresses:
                    continue
                row = rows.setdefault(_key(n["remote"]), {
                    "what": "neighbor", "kind": DEVICE, "name": n["remote"], "address": None, "platform": None,
                    "why": "no inventory device has this name or address", "seen_from": []})
                kind, port = _kind(block, n["remote"]), {"device": d["name"], "port": n["local_intf"]}
                row["kind"] = kind if kind != DEVICE else row["kind"]
                row["address"], row["platform"] = row["address"] or address, row["platform"] or n["platform"] or None
                if port not in row["seen_from"]:
                    row["seen_from"].append(port)
        (seen if on else missing).append(d["name"])
    return (sorted(rows.values(), key=lambda r: (KINDS.index(r["kind"]), r["name"].casefold())),
            {"read": seen, "not_read": missing, "no_name": no_name})
