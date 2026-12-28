# ============================================================
# Script:       checkpoint.py
# Purpose:      The Check Point management servers the inventory lists under 'checkpoint_mgmt:'. A
#               gateway's own command line does not show its VPN settings: they are kept on the
#               management server, as VPN communities. Reads the inventory; never connects.
# Usage:        entries, problems = devicefacts.checkpoint.entries(inventory)
#               entries, problems = devicefacts.checkpoint.in_scope(inventory, devices)
# Author:       G Talks Tech
# Notes:        network-snapshot's collector (scripts/checkpoint_api.py) reads each server and saves the
#               VPN settings in the folder of each gateway (snapshotfiles.CHECKPOINT_VPN). See lib/README.md.
# ============================================================
from .fmc import _bad_name

PLATFORM = "checkpoint_gaia"
KEY = "checkpoint_mgmt"


def entries(inventory):
    """The inventory's management servers ('checkpoint_mgmt:' list, next to 'devices:'): ([entry], [problem]).
    Each needs name, host and username. Optional: credential (the stored password's name, default the username),
    site, port, ca_file, verify_tls, domain (a multi-domain server) and gateways ({name of the gateway's object:
    name in the inventory}, for the ones whose names and addresses both differ)."""
    raw = (inventory or {}).get(KEY) or []
    if not isinstance(raw, list):
        return [], [f"inventory {KEY}: must be a list of management servers (name, host, username)"]
    out, problems = [], []
    for i, e in enumerate(raw, 1):
        if not isinstance(e, dict):
            problems.append(f"inventory {KEY} entry {i} is not a mapping: left out")
            continue
        missing = [k for k in ("name", "host", "username") if not e.get(k)]
        if missing:
            problems.append(f"inventory {KEY} entry {e.get('name') or i} has no {', '.join(missing)}: left out")
            continue
        if _bad_name(e["name"]) or _bad_name(e.get("site", "unassigned")):
            problems.append(f"inventory {KEY} entry {e['name']!r}: name or site contains '..', '/', '\\' or ':': left out")
            continue
        if e.get("gateways") is not None and not isinstance(e["gateways"], dict):
            problems.append(f"inventory {KEY} entry {e['name']}: gateways: must map object names to inventory names: ignored")
            e = {k: v for k, v in e.items() if k != "gateways"}
        out.append({"site": "unassigned", **e})
    return out, problems


def in_scope(inventory, devices):
    """The management servers a run reads, and the problems with any left out: every one of them when the run has a
    Check Point gateway, whatever its site, because one server can manage gateways of several sites."""
    if not any(d.get("device_type") == PLATFORM for d in devices):
        return [], []
    return entries(inventory)
