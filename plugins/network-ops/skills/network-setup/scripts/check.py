#!/usr/bin/env python3
# ============================================================
# Script:       check.py
# Purpose:      What the network-ops skills need on this computer, and what is still missing.
#               Checks Python, git, the Python packages, the snapshot repo, the inventory and
#               the device passwords, and whether a login has worked (as access.py last saw it),
#               then the optional extras that fit the inventory. Prints one JSON report. Installs
#               nothing, asks nothing and never contacts a device.
# Usage:        python check.py [--repo PATH | --network NAME] [--credential NAME]
#                 --credential NAME   also look for this password (before the inventory names it)
# Dependencies: The Python standard library only, until the packages are found: this script is
#               what tells the user they are missing. git and the packages are what it checks for.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Each item: {id, required, status, detail, fix, for}. status is "ready", "missing" or
#               "waiting" (it can't be checked until an earlier item is ready). "ready" at the top is
#               true when every required item is. A password is only ever reported as found, and by
#               which method. The one thing a run may write is the settings file, when it brings
#               over what an older version saved elsewhere (lib/snapshotrepo).
# ============================================================
import argparse
import importlib.util
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

MIN_PYTHON = (3, 9)
SNAPSHOT = Path(__file__).resolve().parents[2] / "network-snapshot" / "scripts" / "snapshot.py"
ACCESS = Path(__file__).resolve().parent / "access.py"
PSIRT_NAMES = ("cisco-psirt-client-id", "cisco-psirt-client-secret")
SNAPSHOTS = "every skill that reads your network"


def quoted(*words):
    """A command line to show the user, each path in quotes."""
    return " ".join(f'"{w}"' if re.search(r"[\s\\/]", str(w)) else str(w) for w in words)


def item(id, status, detail, fix=None, required=True, purpose=SNAPSHOTS):
    return {"id": id, "required": required, "status": status, "detail": detail, "fix": fix, "for": purpose}


def check_python():
    have = ".".join(str(n) for n in sys.version_info[:3])
    if sys.version_info[:2] < MIN_PYTHON:
        return item("python", "missing", f"this is Python {have}; the skills need 3.9 or newer",
                    "install a current Python, then run this check with it")
    return item("python", "ready", f"Python {have} at {sys.executable}")


def check_git():
    found = shutil.which("git")
    if found:
        return item("git", "ready", found, purpose="keeping snapshots and their history")
    return item("git", "missing", "git is not on the PATH", "install git from https://git-scm.com, then "
                "open a new terminal", purpose="keeping snapshots and their history")


def check_packages():
    missing = prereq.missing_packages()
    if missing:
        return item("packages", "missing", "not installed for this Python: " + ", ".join(missing),
                    quoted(sys.executable, "-m", "pip", "install", "-r", prereq.REQUIREMENTS))
    return item("packages", "ready", "all installed")


def check_repo(repo, network):
    """(item, the repo folder or None)."""
    import snapshotrepo
    fix = quoted(sys.executable, SNAPSHOT, "--set-repo", "PATH")
    try:
        loc = snapshotrepo.resolve(repo=repo, network=network)
    except snapshotrepo.RepoError as e:
        known = e.code == "no_snapshot_repo" and not e.extra.get("networks")
        return item("snapshot_repo", "missing", "no folder chosen yet" if known else e.message,
                    fix if known else None), None
    if not loc["path"].is_dir():
        return item("snapshot_repo", "missing", f"{loc['path']} is saved as your snapshot repo, but there is "
                    "no folder there", fix + " --replace"), None
    detail = f"{loc['path']} (network: {loc['network'] or 'unnamed'})"
    return item("snapshot_repo", "ready", f"{loc['note']} {detail}" if loc.get("note") else detail), loc["path"]


def read_inventory(repo):
    """(item, inventory, devices with the defaults filled in)."""
    import yaml
    path = repo / "inventory.yaml"
    if not path.is_file():
        return item("inventory", "missing", f"no inventory at {path}"), {}, []
    try:
        inv = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        listed = inv.get("devices") or []
        devices = [{**(inv.get("defaults") or {}), **d} for d in listed]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError, TypeError) as e:
        return item("inventory", "missing", f"{path} can't be read: {(str(e).splitlines() or ['?'])[0]}",
                    "correct the file; it is left as it is"), {}, []
    if not devices:
        if inv.get("fmc"):      # enough for a snapshot (prereq.read_inventory)
            return item("inventory", "ready", f"no devices, {len(inv['fmc'])} FMC in {path}"), inv, []
        return item("inventory", "missing", f"{path} lists no devices"), inv, []
    return item("inventory", "ready", f"{len(devices)} device(s) in {path}"), inv, devices


def found_by_discovery(repo):
    """What discover.py found and has not saved yet, for the inventory item's detail."""
    try:
        with open(repo / ".snapshot" / "setup" / "discovery.json", encoding="utf-8") as f:
            count = len(json.load(f)["devices"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return ""
    return f"; discovery has already logged in to {count} device(s) (discover.py --status)" if count else ""


def check_passwords(inv, devices, extra):
    """One item for every password the devices and their management servers need (and any asked for by name)."""
    import credentials
    from devicefacts import checkpoint
    servers = [str(e.get("credential") or e["username"]) for e in checkpoint.in_scope(inv, devices)[0]]
    names = [str(d.get("credential") or d["username"]) for d in devices if d.get("credential") or d.get("username")]
    own = names + extra
    names = list(dict.fromkeys(own + servers))
    nameless = [str(d.get("name")) for d in devices if not (d.get("credential") or d.get("username"))]
    if not names and not nameless:
        return item("password", "waiting", "to check it before there is an inventory, add --credential USERNAME")
    try:
        creds = credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError as e:
        return item("password", "missing", f"the inventory's credentials block: {e}", "correct that block")
    found, lost, usable = [], [], False
    for n in names:
        try:
            creds.get(n)
            found.append(f"'{n}' found in {creds.source(n)}")
            usable = usable or n in own
        except credentials.CredentialError:
            lost.append(n)
    detail = found + [f"'{n}' not found" for n in lost]
    if nameless:
        detail.append("no username for " + ", ".join(nameless))
    # like a snapshot, setup works with the devices it can reach: one usable password for a device is enough
    if not usable:
        fix = "; ".join(quoted(sys.executable, SNAPSHOT, "--set-credential", n) for n in lost)
        return item("password", "missing", "; ".join(detail), fix or "add a username to the inventory")
    return {**item("password", "ready", "; ".join(detail)), "not_found": lost}


def check_login(folder, devices, repo, network):
    """Whether a device has let the skills in, from access.py's last results. Contacts nothing."""
    import access
    last = access.last_results(folder, devices)
    names = [str(d.get("name")) for d in devices]
    worked = [n for n in names if last.get(n, {}).get("status") == "ok"]
    failed = [{"device": n, "status": last[n].get("status"), "reason": last[n].get("reason")}
              for n in names if n in last and n not in worked]
    untested = [n for n in names if n not in last]
    detail = [f"{len(worked)} of {len(names)} device(s) logged in"] if last else ["no login tried yet"]
    detail += [f"{f['device']}: {str(f['status']).replace('_', ' ')}" for f in failed]
    if last and untested:
        detail.append("not tested: " + ", ".join(untested))
    where = ["--repo", repo] if repo else ["--network", network] if network else []
    fix = None if worked else quoted(sys.executable, ACCESS, *where)
    return {**item("login", "ready" if worked else "missing", "; ".join(detail), fix), "failed": failed}


def extras(inv, devices):
    """The optional items that fit this inventory."""
    import credentials
    from devicefacts import checkpoint, fortigate_api
    types = {str(d.get("device_type") or "") for d in devices}
    out = []
    try:
        creds = credentials.Credentials(inv.get("credentials"))
    except credentials.CredentialError:
        creds = credentials.Credentials()

    def have(name):
        try:
            return bool(creds.get(name))
        except credentials.CredentialError:
            return False

    def add(id, ready, detail, purpose, fix=None):
        out.append(item(id, "ready" if ready else "missing", detail, None if ready else fix, required=False, purpose=purpose))

    add("openpyxl", importlib.util.find_spec("openpyxl") is not None, "Python package openpyxl",
        "vulnerability scan and post-quantum check: an Excel workbook in place of CSV files",
        quoted(sys.executable, "-m", "pip", "install", "openpyxl"))

    if any(t.startswith("cisco_") for t in types):
        add("cisco_psirt_key", all(have(n) for n in PSIRT_NAMES), "free Cisco PSIRT API key, from https://apiconsole.cisco.com",
            "vulnerability scan: exact matching for each Cisco software version")
    add("nvd_key", bool(os.environ.get("NVD_API_KEY")), "free NVD API key, from "
        "https://nvd.nist.gov/developers/request-an-api-key (environment variable NVD_API_KEY)",
        "vulnerability scan: faster advisory downloads")
    forti = [d for d in devices if d.get("device_type") == "fortinet"]
    if any(t == checkpoint.PLATFORM for t in types):
        listed, problems = checkpoint.entries(inv)
        add("checkpoint_mgmt", listed, "; ".join(problems) or (f"{len(listed)} management server(s) listed" if listed else
            "the Check Point management server is not in the inventory"),
            "post-quantum check: a Check Point's VPN settings, which are kept on its management server and not on the gateway")
    if forti:
        add("fortigate_api_user", any(fortigate_api.configured(d) for d in forti), "read-only FortiGate API user",
            "vulnerability scan: reads the FortiGate's attack log")
    return out


def report(repo=None, network=None, names=()):
    items = [check_python(), check_git()]
    if items[0]["status"] == "ready":
        items.append(check_packages())
    later = [("snapshot_repo", "checked once the packages are installed"),
             ("inventory", "checked once the snapshot repo is chosen"),
             ("password", "to check it before there is an inventory, add --credential USERNAME"),
             ("login", "tested once the inventory and a password are ready")]
    folder, inv, devices, fmcs = None, {}, [], []
    if len(items) == 3 and items[2]["status"] == "ready":
        found, folder = check_repo(repo, network)
        items.append(found)
        later = later[1:]
        if folder:
            found, inv, devices = read_inventory(folder)
            if not devices and found["status"] == "ready":
                fmcs = [{**(inv.get("defaults") or {}), **f} for f in inv["fmc"]]
            elif not devices:
                found["detail"] += found_by_discovery(folder)
            items.append(found)
            later = later[1:]
        if devices or fmcs or names:
            password = check_passwords(inv, devices + fmcs, list(names))
            items += [item(i, "waiting", why) for i, why in later if i not in ("password", "login")] + [password]
            later = later[-1:]
            if not devices and not fmcs:     # discovery logs in, so the password comes before the inventory it builds
                items[-2:] = [items[-1], items[-2]]
            if devices and password["status"] == "ready":
                items.append(check_login(folder, devices, repo, network))
                later = []
            elif fmcs and password["status"] == "ready":
                items.append(item("login", "ready", "nothing to log in to over SSH: an FMC is read through its API, "
                                  "at the first snapshot"))
                later = []
    items += [item(i, "waiting", why) for i, why in later]
    ready = all(i["status"] == "ready" for i in items)
    if devices or fmcs:
        items += extras(inv, devices)
    return {"kind": "setup-check", "ready": ready,
            "next": next((i["id"] for i in items if i["required"] and i["status"] == "missing"), None),
            "repo": str(folder) if folder else None, "python": sys.executable, "items": items}


def main(argv=None):
    ap = argparse.ArgumentParser(description="What the network-ops skills need here, and what is missing.")
    ap.add_argument("--repo", help="the snapshot repo to check; default: the one chosen on first use")
    ap.add_argument("--network", help="check this network's snapshot repo")
    ap.add_argument("--credential", action="append", default=[], metavar="NAME",
                    help="also look for this password (a username or credential name)")
    args = ap.parse_args(argv)
    print(json.dumps(report(args.repo, args.network, args.credential), indent=1))


if __name__ == "__main__":
    main()
