#!/usr/bin/env python3
# ============================================================
# Script:       discover.py
# Purpose:      Log in to one approved device, read its CDP and LLDP neighbors, and report the
#               network devices next to it for the engineer to approve. It logs in to nothing else:
#               a neighbor's address is only ever printed, never contacted (docs/adr/0006).
# Usage:        python discover.py --start ADDRESS --username USER [--credential NAME]
#                                  [--platform PROFILE] [--repo PATH | --network NAME]
#                 --credential NAME    what the password is stored under; default: the username
#                 --platform PROFILE   the device's platform (such as cisco_ios); default: work it out
# Dependencies: pyyaml, keyring and netmiko (through lib/devicelogin and lib/credentials).
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Prints one JSON report: devices, candidates, unsure, no_address, ignored, failures.
#               A failure's status is login_refused, timed_out, unknown_platform, no_password or failed.
#               What was found is kept in <snapshot repo>/.snapshot/setup/discovery.json, which git
#               ignores; it holds no password. Only show, get and display commands are sent (a platform's
#               Netmiko driver also turns off paging for its own session, as in a snapshot). Netmiko's
#               SSHDetect is not used, because it also sends shell commands. A refused login is never
#               tried again.
#               Everything a device says about itself or a neighbor is untrusted: it is checked
#               before it is used, shown or saved, and free text is never repeated.
# ============================================================
import argparse
import ipaddress
import json
import os
import re
import sys

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import identify

UNREADABLE = "(unreadable name)"
# Sent in this order to a device whose platform isn't known, until one answer names it.
PROBES = ("show version", "get system status", "display version")
VERSION_COMMANDS = PROBES + ("show system info", "show system information")
PROBE = {"netmiko_device_type": "terminal_server"}  # logs in, changes no paging, sends no command
PAGER = re.compile(r"(?:-+\s*\(?more\b[^\n]*|<-+ *more[^\n]*|\(END\)|lines \d+-\d+[^\n]*|press any key[^\n]*|\n:)\s*$", re.I)
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9/._:-]{0,63}")
MODEL = re.compile(r"(?:[Cc]isco )?[A-Za-z0-9][A-Za-z0-9./+-]{1,29}")

# How phones, access points and servers name themselves. In public ntc-templates neighbor samples: IP Phone,
# AIR-, AP3G2-K9W8, "ArubaOS (MODEL", VMware and Linux. The other words were not found in what a neighbor
# sends: unconfirmed, written from memory.
ACCESS_POINT = re.compile(r"\bAIR-(?!CT)|(?<!-)\bC91\d\d|\bCW91\d\d|\bCisco AP Software|\bAP\w+-K9W\d|\bFortiAP|"
                          r"\bArubaOS \(MODEL|\bMeraki (?:MR|CW)\d|\bAccess Point\b", re.I)
PHONE = re.compile(r"\bIP Phone\b", re.I)
HOST = re.compile(r"\bVMware\b|\bESXi?\b|\bLinux\b|\bWindows\b|\bProxmox\b|\bFreeBSD\b", re.I)


# ---------- checking what a device said ----------
def clean_address(text):
    """The address as an ipaddress object, or None when it is not one a device can be reached at."""
    try:
        addr = ipaddress.ip_address(str(text))
    except ValueError:
        return None
    addr = getattr(addr, "ipv4_mapped", None) or addr
    bad = (addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local
           or (addr.version == 4 and addr.is_reserved))
    return None if bad else addr


def clean(pattern, text):
    return text if pattern.fullmatch(text or "") else None


def sighting(entry, protocol, device):
    """One CDP or LLDP entry, reduced to checked values: this is all that is kept of it."""
    caps, model, text = entry["capabilities"], entry["platform"], f"{entry['platform']}\n{entry['description']}"
    platform = identify.from_neighbor(model, entry["description"])
    system = None if platform else identify.unsupported(text)
    known = platform or system
    # CDP: a Cisco access point says Trans-Bridge, seen in a user's post, not in a Cisco document:
    # https://community.cisco.com/t5/wireless/wireless-endpoint-cannot-communicate-with-default-gateway/m-p/2472339
    # So Trans-Bridge is not taken as a sign of a switch. Some old Cisco switches say "Trans-Bridge Switch":
    # https://www3-realm.cisco.com/en/US/docs/wireless/access_point/12.3_4_JA/configuration/guide/s34cdp.html
    if protocol == "cdp":
        network = bool({"Router", "Switch"} & set(caps)) if caps else None
        phone, radio = "Phone" in caps and not network, False
    else:
        network = bool({"B", "R"} & set(caps)) if caps else None
        phone, radio = "T" in caps and not known, "W" in caps and not known
    kind = None
    if radio or ACCESS_POINT.search(text):
        kind = "access_points"
    elif phone or PHONE.search(text):
        kind = "phones"
    elif not known and HOST.search(text):
        kind = "hosts"
    address = clean_address(entry["address"])
    return {"name": clean(identify.NAME, entry["remote"]), "address": str(address) if address else None,
            "platform": platform, "system": system, "model": clean(MODEL, model), "kind": kind, "network": network,
            "seen_from": {"device": device["name"], "address": device["address"],
                          "interface": clean(INTERFACE, entry["local_intf"]), "protocol": protocol}}


# ---------- logging in ----------
def _why_no_login(error, address, credential):
    """(status, why) for an exception. Its own text is not repeated: a device may have written it."""
    names = {c.__name__ for c in type(error).__mro__}
    if names & {"NetmikoAuthenticationException", "AuthenticationException"}:
        return "login_refused", (f"{address} refused the username or password (credential '{credential}'). "
                                 "It was tried once and not again")
    if "NetmikoTimeoutException" in names and "SSHException" in str(error):
        return "failed", f"{address} answered, but SSH could not be set up with it"
    if "NetmikoTimeoutException" in names and "DNS failure" in str(error):
        return "failed", f"the name {address} was not found in DNS"
    if names & {"NetmikoTimeoutException", "TimeoutError"}:
        return "timed_out", f"{address} did not answer on SSH"
    if "ReadTimeout" in names:
        return "timed_out", f"{address} stopped answering after the login"
    if "ReadOnlyRefused" in names:  # the FortiGate guard's own words
        return "failed", str(error)
    return "failed", f"{address}: {type(error).__name__}"


def log_in(address, profile, account, work):
    """Log in to one device once and return (status, why, work(conn)). The one place a connection is
    opened."""
    import devicelogin
    conn = None
    try:
        dev = {"host": address, "username": account["username"]}
        conn = devicelogin.connect(profile, devicelogin.conn_params(dev, profile, account["password"]))
        return "ok", None, work(conn)
    except Exception as e:  # one bad device never stops a round
        return (*_why_no_login(e, address, account["credential"]), None)
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:  # already gone
                pass


def probe(conn):
    """What a device of unknown platform runs: {platform, system}. Only the first page of each answer
    is read, and nothing more is typed once a pager is waiting for a key."""
    from snapshotfiles import check_command
    try:
        ready = identify.looks_like_prompt(conn.find_prompt())
    except ValueError:  # Netmiko found no prompt
        ready = False
    if ready:
        for cmd in PROBES:
            text = conn.send_command_timing(check_command(cmd), read_timeout=60, strip_prompt=False,
                                            strip_command=False)
            platform, system = identify.from_version(text), identify.unsupported(text)
            if platform or system:
                return {"platform": platform, "system": system}
            if PAGER.search(text.rstrip(" ")):
                break
    return {"platform": None, "system": None}


def neighbor_commands(profile):
    """(the profile's CDP and LLDP commands whose output can be read, whether it has others)."""
    from topology import parsers
    readable = {"show cdp neighbors detail": ("cdp", parsers.cdp),
                "show lldp neighbors detail": ("lldp", parsers.lldp)}
    own = [e["cmd"] for e in profile["commands"] if re.search(r"\b(?:cdp|lldp)\b", e["cmd"])]
    return [(c, *readable[c]) for c in own if c in readable], bool(own)


def read_device(conn, address, platform, profile, sure):
    """(the device, its sightings), or ("unknown_platform", why) when it is not the expected platform.
    `sure`: the engineer named the platform, so output that names none does not stop the read."""
    import devicelogin
    from snapshotfiles import check_command
    from topology import parsers

    def send(cmd):
        return conn.send_command(check_command(cmd), read_timeout=120)

    commands = {e["cmd"] for e in profile["commands"]}
    text = "\n".join(send(c) for c in [c for c in VERSION_COMMANDS if c in commands][:1])
    seen = identify.from_version(text)
    other = seen or identify.unsupported(text)
    if other and seen != platform:
        return "unknown_platform", (f"{address} was expected to be {platform}, but its version output looks like "
                                    f"{other}. Its neighbors were not read")
    if not seen and not sure:
        return "unknown_platform", f"{address} was expected to be {platform}, but its version output doesn't confirm it"
    name = identify.hostname(conn.find_prompt(), platform)
    device = {"name": parsers.short_host(name) if name else UNREADABLE, "address": address, "platform": platform,
              "platform_confirmed": bool(seen), "serial": identify.serial(text)}
    usable, any_own = neighbor_commands(profile)
    if not usable:
        why = ("neighbors can't be read on this platform yet" if any_own else
               "this platform's profile collects no CDP or LLDP")
        return {**device, "neighbors": {"read": False, "why": why}}, []
    found, notes, read = [], [], False
    for cmd, protocol, parse in usable:
        out, label = send(cmd), protocol.upper()
        if devicelogin.is_unsupported(out, profile):
            notes.append(f"{label}: the device refused '{cmd}' (not supported there, or not allowed for this account)")
        elif re.search(rf"{label} is (?:not enabled|disabled)", out, re.I):
            notes.append(f"{label} is off on this device")
        else:
            read = True
            entries = parse(out)
            listed = len(re.findall(r"^(?:Device ID:|Local Intf:|\s+Neighbor \S+/)", out, re.M))
            if listed > len(entries):
                notes.append(f"{label}: {listed - len(entries)} neighbor(s) could not be read, often because "
                             "they sent no name")
            found += [sighting(e, protocol, device) for e in entries]
    return {**device, "neighbors": {"read": read, "why": "; ".join(notes) or None}}, found


def visit(address, account, platform=None, advertised=None):
    """Log in to one approved address. {address, status, why, device, sightings}. The platform is the
    engineer's word, else what a neighbor advertised, else found by asking the device."""
    import devicelogin
    fail = {"address": address, "device": None, "sightings": []}
    expected = platform or advertised
    if not expected:
        status, why, found = log_in(address, PROBE, account, probe)
        if status == "ok" and not found["platform"]:
            status, why = "unknown_platform", (
                f"{address} runs {found['system']}, which has no platform profile" if found["system"] else
                f"the platform of {address} could not be worked out")
        if status != "ok":
            return {**fail, "status": status, "why": why}
        expected = found["platform"]
    profile = devicelogin.load_profile(expected)
    status, why, value = log_in(address, profile, account,
                                lambda conn: read_device(conn, address, expected, profile, bool(platform)))
    if status == "ok" and value[0] == "unknown_platform":
        status, why = value
    if status != "ok":
        return {**fail, "status": status, "why": why}
    return {"address": address, "status": "ok", "why": None, "device": value[0], "sightings": value[1]}


def discover_round(approved, account, platforms=None, advertised=None):
    """One hop: visit each approved address, and no other. `platforms` and `advertised` map an
    address to a profile name. Returns what `visit` returned for each."""
    platforms, advertised = platforms or {}, advertised or {}
    return [visit(a, account, platforms.get(a), advertised.get(a)) for a in dict.fromkeys(approved)]


# ---------- what was found ----------
def _groups(sightings):
    """The sightings of one neighbor together: the same short name, or for a name that can't be shown
    the same address (else the same port)."""
    groups = {}
    for s in sightings:
        seen = s["seen_from"]
        key = (("name", s["name"].lower()) if s["name"] else ("address", s["address"]) if s["address"] else
               ("port", seen["address"], seen["interface"]))
        groups.setdefault(key, []).append(s)
    return groups.values()


def _judge(group, platforms, systems):
    """(kind to ignore, None), (None, why it is unsure) or (None, None) for a network device."""
    kinds = {s["kind"] for s in group}
    for kind in ("access_points", "phones"):
        if kind in kinds:
            return kind, None
    network = {s["network"] for s in group}
    known = platforms or systems
    if not known and ("hosts" in kinds or (False in network and True not in network)):
        return "hosts", None
    if systems:
        return None, f"runs {systems[0]}, which has no platform profile"
    if len(platforms) > 1:
        return None, f"advertised as more than one platform ({', '.join(platforms)})"
    if True not in network:
        return None, ("did not say it is a router or switch" if None in network else
                      "says it is not a router or switch, but its platform is network gear")
    if not known:
        return None, "platform not recognized"
    if not group[0]["name"]:
        return None, "its name has characters that are not allowed in a device name"
    return None, None


def summarize(devices, sightings):
    """The lists the engineer looks at, from every device read and every neighbor seen."""
    out = {"candidates": [], "unsure": [], "no_address": [],
           "ignored": {"phones": 0, "access_points": 0, "hosts": 0}}
    visited = {d["address"] for d in devices}
    names = {d["name"].lower(): d["platform"] for d in devices}
    for group in _groups(sightings):
        def values(key):
            return list(dict.fromkeys(s[key] for s in group if s[key]))
        platforms, addresses, name = values("platform"), values("address"), group[0]["name"]
        if visited & set(addresses) or (name and platforms and names.get(name.lower()) == platforms[0]):
            continue  # already logged in to
        kind, why = _judge(group, platforms, values("system"))
        if kind:
            out["ignored"][kind] += 1
            continue
        public = {a: ipaddress.ip_address(a).is_global for a in addresses}
        address = next((a for a in addresses if not public[a]), addresses[0] if addresses else None)
        row = {"name": name or UNREADABLE, "address": address, "addresses": addresses,
               "platform": platforms[0] if len(platforms) == 1 else None, "model": next(iter(values("model")), None),
               "public": bool(address and public[address]), "suggested": False,
               "seen_from": [dict(t) for t in dict.fromkeys(tuple(s["seen_from"].items()) for s in group)]}
        if why:
            out["unsure"].append({**row, "why": why})
        elif not address:
            out["no_address"].append({**row, "why": "reported no address it can be reached at"})
        else:
            out["candidates"].append({**row, "suggested": not row["public"]})
    return out


def save_progress(repo, devices, sightings):
    """Keep what was found in the snapshot repo's uncommitted folder. The file is replaced whole, so a
    stop halfway leaves the old one."""
    path = repo / ".snapshot" / "setup" / "discovery.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"kind": "discovery-progress", "version": 1, "devices": devices,
                               "sightings": sightings}, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path


def get_account(repo, username, credential):
    """({username, credential, password}, None), or (None, why there is no password)."""
    import credentials
    import yaml
    path, settings = repo / "inventory.yaml", None
    try:
        if path.is_file():
            settings = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("credentials")
        password = credentials.Credentials(settings).get(credential)
    except credentials.CredentialError as e:
        return None, str(e)
    except (OSError, UnicodeDecodeError, yaml.YAMLError, AttributeError):
        return None, f"{path} can't be read, and it may say where passwords are kept"
    return {"username": username, "credential": credential, "password": password}, None


def main(argv=None):
    import devicelogin
    import snapshotrepo
    ap = argparse.ArgumentParser(description="Find the network devices next to one approved device.")
    ap.add_argument("--start", required=True, metavar="ADDRESS", help="the device to log in to")
    ap.add_argument("--username", required=True, help="the read-only account")
    ap.add_argument("--credential", metavar="NAME", help="what its password is stored under; default: the username")
    ap.add_argument("--platform", metavar="PROFILE", help="the device's platform; default: work it out")
    ap.add_argument("--repo", help="the snapshot repo; default: the one chosen on first use")
    ap.add_argument("--network", help="use this network's snapshot repo")
    args = ap.parse_args(argv)
    if not (clean_address(args.start) or re.fullmatch(r"(?!-)(?=.*[A-Za-z])[A-Za-z0-9.-]{1,253}", args.start)):
        ap.error("--start must be a device's IP address or DNS name")
    profiles = sorted(p.stem for p in devicelogin.PLATFORMS.glob("*.yaml"))
    if args.platform and args.platform not in profiles:
        ap.error(f"--platform must be one of: {', '.join(profiles)}")
    try:
        loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
        if not loc["path"].is_dir():
            raise snapshotrepo.RepoError("no_snapshot_repo", f"there is no folder at {loc['path']}")
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)
    snapshotrepo.announce(loc)

    account, why = get_account(loc["path"], args.username, args.credential or args.username)
    if account:
        results = discover_round([args.start], account, platforms={args.start: args.platform})
    else:
        results = [{"address": args.start, "status": "no_password", "why": why, "device": None, "sightings": []}]
    devices = [r["device"] for r in results if r["device"]]
    sightings = [s for r in results for s in r["sightings"]]
    progress = None
    if devices:
        try:
            progress = str(save_progress(loc["path"], devices, sightings))
        except OSError as e:
            print(f"what was found could not be saved: {type(e).__name__}", file=sys.stderr)
    print(json.dumps({"kind": "discovery", **snapshotrepo.report_fields(loc), "progress": progress, "devices": devices,
                      **summarize(devices, sightings),
                      "failures": [{k: r[k] for k in ("address", "status", "why")} for r in results
                                   if r["status"] != "ok"]}, indent=1))


if __name__ == "__main__":
    main()
