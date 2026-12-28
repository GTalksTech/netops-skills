#!/usr/bin/env python3
# ============================================================
# Script:       discover.py
# Purpose:      Find the network's devices one hop at a time. Logs in to the approved addresses, reads
#               their CDP and LLDP neighbors, and lists the devices next to them for the engineer to
#               approve. A neighbor's address is only ever printed, never contacted, until it comes
#               back on the command line (docs/adr/0006). Then saves what it logged in to as the
#               inventory.
# Usage:        python discover.py --start ADDRESS --username USER [--credential NAME] [--platform PROFILE] [--fresh]
#               python discover.py --approve ADDR [ADDR ...] [--typed ADDR ...] [--platform ADDR=PROFILE ...]
#                                  [--username USER] [--credential NAME] [--password-fixed]
#               python discover.py --status
#               python discover.py --save --site SITE [--site-for NAME=SITE ...] [--skip NAME ...] [--write]
#               Each also takes --repo PATH or --network NAME.
#                 --approve           log in to these addresses from the last report, and no other
#                 --typed             the same, for an address the engineer gave (a device that reported none)
#                 --username          default for --approve: the account the earlier rounds used
#                 --credential NAME   what the password is stored under; default: the username
#                 --platform          a device's platform (such as cisco_ios); default: work it out
#                 --password-fixed    go on after a round in which every login was refused
#                 --fresh             forget what earlier runs found
#                 --status            print the report again; contacts nothing
#                 --save              show the inventory entries; saved only with --write
#                 --site-for, --skip  by device name or address
# Dependencies: pyyaml, keyring and netmiko (through lib/devicelogin and lib/credentials).
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# Notes:        Prints one JSON report: counts, devices, candidates, unsure, no_address, in_inventory,
#               clashes, ignored, failures, stopped. A failure's status is login_refused, timed_out,
#               unknown_platform, no_password, not_tried or failed. When it can't start, it prints one
#               JSON line on stderr and exits 3 (not_approved, password_refused, no_discovery, ...).
#               Logins run in parallel through logins.py: until the password has worked, one device at
#               a time. A refused login is never tried again unless its address is approved again.
#               What was found is kept in <snapshot repo>/.snapshot/setup/discovery.json after every
#               login, outside git; it holds no password, and is checked again when read back.
#               Only show, get and display commands are sent (a platform's Netmiko driver also turns off
#               paging for its own session, as in a snapshot). Netmiko's SSHDetect is not used, because
#               it also sends shell commands.
#               Everything a device says about itself or a neighbor is untrusted: it is checked
#               before it is used, shown or saved, and free text is never repeated.
# ============================================================
import argparse
import ipaddress
import json
import os
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

import pluginlib  # noqa: F401  (puts plugins/network-ops/lib on sys.path)
import prereq

prereq.require_packages("network-setup")
import access
import check
import credentials
import devicelogin
import identify
import inventory
import logins
import platforms
import snapshotrepo
from snapshotfiles import check_command
from topology import parsers

PROGRESS = Path(".snapshot") / "setup" / "discovery.json"

UNREADABLE = "(unreadable name)"
# Sent in this order to a device whose platform isn't known, until one answer names it.
PROBES = ("show version", "get system status", "display version")
VERSION_COMMANDS = PROBES + ("show system info", "show system information")
ADDRESSES = "show ip interface brief"    # read where the profile has it, to tell a link address
PROBE = {"netmiko_device_type": "terminal_server"}  # logs in, changes no paging, sends no command
PAGER = re.compile(r"(?:-+\s*\(?more\b[^\n]*|<-+ *more[^\n]*|\(END\)|lines \d+-\d+[^\n]*|press any key[^\n]*|\n:)\s*$", re.I)
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9/._:-]{0,63}")
DNS_NAME = re.compile(r"(?!-)(?=.*[A-Za-z])[A-Za-z0-9.-]{1,253}")
SERIAL = re.compile(r"[A-Za-z0-9-]{4,32}")
STATUSES = ("login_refused", "timed_out", "unknown_platform", "failed")
MODEL = re.compile(r"(?:[Cc]isco )?[A-Za-z0-9][A-Za-z0-9./+-]{1,29}")

# How phones, access points and servers name themselves. In public ntc-templates neighbor samples: IP Phone,
# AIR-, AP3G2-K9W8, "ArubaOS (MODEL", VMware and Linux. The other words were not found in what a neighbor
# sends: unconfirmed, written from memory.
ACCESS_POINT = re.compile(r"\bAIR-(?!CT)|(?<!-)\bC91\d\d|\bCW91\d\d|\bCisco AP Software|\bAP\w+-K9W\d|\bFortiAP|"
                          r"\bArubaOS \(MODEL|\bMeraki (?:MR|CW)\d|\bAccess Point\b|"
                          # Huawei: an AP sends the same VRP text as a switch. The AirEngine 9700 is a controller.
                          r"\bAirEngine(?![ -]?97)|\bHuawei (?:AP|AD)\d{3,4}|\bAP\d{4}[A-Z]{2}\b", re.I)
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


def clean_host(text):
    """An address someone typed or a device was reached at: an IP address in one form, or a DNS name."""
    addr = clean_address(text)
    return str(addr) if addr else clean(DNS_NAME, text)


def clean(pattern, text):
    return text if isinstance(text, str) and pattern.fullmatch(text) else None


def is_public(address):
    """Not the engineer's own network: a public address, or one from the carriers' shared range (RFC 6598)."""
    addr = ipaddress.ip_address(address)
    return addr.is_global or (addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"))


def on_a_link(address, port, own, login):
    """Whether a neighbor's address is only its end of a routed link: `own` ({interface: address}) has one
    there too. Such an address may not be where the device is managed, and link networks are often reused:
    from the engineer's PC it can even be some other machine. `login`: the address this device was reached
    at; its own network is fine. The brief output has no masks, so the port's network is taken as a /24 and
    any other interface's as a /30; a VLAN interface is a network, not a link."""
    if address is None or address.version != 4:
        return False
    for name, ip in own.items():
        near = 24 if name == port else 30
        if (str(ip) != login and not name.startswith("Vlan")
                and address in ipaddress.ip_network(f"{ip}/{near}", strict=False)):
            return True
    return False


def sighting(entry, protocol, device, own):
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
            "their_port": clean(INTERFACE, entry["remote_intf"]),
            "link": on_a_link(address, entry["local_intf"], own, device["address"]),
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


def probe(conn, job):
    """What a device of unknown platform runs: {platform, system}. Only the first page of each answer
    is read, and nothing more is typed once a pager is waiting for a key."""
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
    readable = {"show cdp neighbors detail": ("cdp", parsers.cdp),
                "show lldp neighbors detail": ("lldp", parsers.lldp)}
    own = [e["cmd"] for e in profile["commands"] if re.search(r"\b(?:cdp|lldp)\b", e["cmd"])]
    return [(c, *readable[c]) for c in own if c in readable], bool(own)


def read_device(conn, job):
    """(the device, its sightings), or ("unknown_platform", why) when it is not the expected platform.
    device["sure"]: the engineer named the platform, so output that names none does not stop the read."""
    address, platform, profile = job.device["host"], job.device["device_type"], job.profile

    def send(cmd):
        return devicelogin.send_read(conn, profile, check_command(cmd), 120)

    commands = {e["cmd"] for e in profile["commands"]}
    text = "\n".join(send(c) for c in [c for c in VERSION_COMMANDS if c in commands][:1])
    seen = identify.from_version(text)
    other = seen or identify.unsupported(text)
    if other and seen != platform:
        return "unknown_platform", (f"{address} was expected to be {platform}, but its version output looks like "
                                    f"{other}. Its neighbors were not read")
    if not seen and not job.device["sure"]:
        return "unknown_platform", f"{address} was expected to be {platform}, but its version output doesn't confirm it"
    name = identify.hostname(conn.find_prompt(), platform)
    device = {"name": parsers.short_host(name) if name else UNREADABLE, "address": address, "addresses": [address],
              "platform": platform, "platform_confirmed": bool(seen), "serial": identify.serial(text),
              "username": job.device["username"], "credential": job.credential,
              "privilege": access.quick_check(conn, job), "tested": datetime.now().isoformat(timespec="seconds")}
    usable, any_own = neighbor_commands(profile)
    if not usable:
        why = ("neighbors can't be read on this platform yet" if any_own else
               "this platform's profile collects no CDP or LLDP")
        return {**device, "neighbors": {"read": False, "why": why}}, []
    own = parsers.brief_ips(send(ADDRESSES)) if ADDRESSES in commands else {}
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
            found += [sighting(e, protocol, device, own) for e in entries]
    return {**device, "neighbors": {"read": read, "why": "; ".join(notes) or None}}, found


def discover_round(approved, account, chosen, advertised, proven, keep):
    """One hop: log in to each approved address, and no other. `chosen` and `advertised` map an address
    to a profile name: the engineer's word, or what a neighbor said. Where neither is known, a first
    login asks the device. `proven`: this password has worked before; if not, one device at a time is
    tried until it does. keep(outcome) is called as each address is done, from several threads.
    Returns [{address, status, why, let_in, device, sightings}] in the order of `approved`."""
    outcomes, found, inside, lock = {}, {}, set(), threading.Lock()

    def job(address, platform):
        device = {"name": address, "host": address, "username": account["username"], "device_type": platform,
                  "sure": address in chosen}
        return logins.Job(device, devicelogin.load_profile(platform) if platform else PROBE, account["password"],
                          account["credential"])

    def done(job, status, value, error):
        address, why, device, sightings = job.device["host"], None, None, []
        if error is not None:
            status, why = _why_no_login(error, address, account["credential"])
        elif status == "not_tried":
            why = "not tried, because the password was refused before it had worked"
        elif not job.device["device_type"]:
            if value["platform"]:
                with lock:
                    found[address] = value["platform"]
                return      # the second login reads it
            status, why = "unknown_platform", (
                f"{address} runs {value['system']}, which has no platform profile" if value["system"] else
                f"the platform of {address} could not be worked out")
        elif value[0] == "unknown_platform":
            status, why = value
        else:
            device, sightings = value
        with lock:
            let_in = address in inside or type(error).__name__ == "ReadOnlyRefused"   # refused by our guard
            outcomes[address] = {"address": address, "status": status, "why": why, "let_in": let_in,
                                 "device": device, "sightings": sightings}
            keep([outcomes[a] for a in approved if a in outcomes])

    def work(conn, job):
        with lock:
            inside.add(job.device["host"])
        return (read_device if job.device["device_type"] else probe)(conn, job)

    limit = logins.REFUSED_LIMIT if proven else 1
    logins.run([job(a, chosen.get(a) or advertised.get(a)) for a in approved], work, limit=limit, on_result=done)
    logins.run([job(a, found[a]) for a in approved if a in found], work, on_result=done)
    return [outcomes[a] for a in approved]


# ---------- what is kept between rounds ----------
def _text(value, limit=200):
    return value if isinstance(value, str) and 0 < len(value) <= limit and value.isprintable() else None


def _checked_device(d):
    near = d["neighbors"]
    out = {"name": UNREADABLE if d["name"] == UNREADABLE else clean(identify.NAME, d["name"]),
           "address": clean_host(d["address"]), "addresses": [clean_host(a) for a in d["addresses"]],
           "platform": d["platform"] if d["platform"] in platforms.PROFILES else None,
           "platform_confirmed": d["platform_confirmed"] is True, "serial": clean(SERIAL, d["serial"]),
           "username": _text(d["username"]), "credential": _text(d["credential"]),
           "privilege": d["privilege"] if type(d["privilege"]) is int else None, "tested": _text(d["tested"], 32),
           "neighbors": {"read": near["read"] is True, "why": _text(near["why"], 1000)}}
    needed = [out[k] for k in ("name", "address", "platform", "username", "credential", "tested")] + out["addresses"]
    return out if all(needed) and out["address"] in out["addresses"] else None


def _checked_sighting(s):
    seen, address = s["seen_from"], clean_address(s["address"])
    name = UNREADABLE if seen["device"] == UNREADABLE else clean(identify.NAME, seen["device"])
    out = {"name": clean(identify.NAME, s["name"]), "address": str(address) if address else None,
           "platform": s["platform"] if s["platform"] in platforms.PROFILES else None,
           "system": s["system"] if s["system"] in identify.UNSUPPORTED else None, "model": clean(MODEL, s["model"]),
           "kind": s["kind"] if s["kind"] in ("access_points", "phones", "hosts") else None,
           "network": s["network"] if isinstance(s["network"], bool) else None,
           "their_port": clean(INTERFACE, s["their_port"]), "link": s.get("link") is not False,
           "seen_from": {"device": name, "address": clean_host(seen["address"]),
                         "interface": clean(INTERFACE, seen["interface"]),
                         "protocol": seen["protocol"] if seen["protocol"] in ("cdp", "lldp") else None}}
    return out if name and out["seen_from"]["address"] and out["seen_from"]["protocol"] else None


def _checked_failure(f):
    out = {"address": clean_host(f["address"]), "status": f["status"] if f["status"] in STATUSES else None,
           "why": _text(f["why"], 1000)}
    return out if all(out.values()) else None


def _checked_refusal(r):
    out = {"username": _text(r["username"]), "credential": _text(r["credential"]),
           "refused_by": [clean_host(a) for a in r["refused_by"]]}
    return out if out["username"] and out["credential"] and all(out["refused_by"]) else None


CHECKS = {"devices": _checked_device, "sightings": _checked_sighting, "failures": _checked_failure,
          "refused": _checked_refusal}


def load_progress(repo):
    """What earlier rounds found, every value checked again: the file may have been changed since. An
    entry that doesn't pass is left out and counted in `dropped`."""
    out, dropped = {k: [] for k in CHECKS}, 0
    try:
        saved = json.loads((repo / PROGRESS).read_text(encoding="utf-8"))
        saved = saved if saved.get("version") == 2 else {}
    except (OSError, ValueError, AttributeError, RecursionError):
        saved = {}
    for kind, check_one in CHECKS.items():
        for entry in saved.get(kind) if isinstance(saved.get(kind), list) else []:
            try:
                good = check_one(entry)
            except (KeyError, TypeError, AttributeError, ValueError):
                good = None
            if good:
                out[kind].append(good)
            else:
                dropped += 1
    return out, dropped


def save_progress(repo, progress):
    """The file is replaced whole, so a stop halfway leaves the old one."""
    path = repo / PROGRESS
    path.parent.mkdir(parents=True, exist_ok=True)
    # a repo made by hand may not ignore .snapshot/, and this must never be committed
    (path.parent / ".gitignore").write_text("*\n", encoding="utf-8")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"kind": "discovery-progress", "version": 2, **progress}, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _same_name(a, b):
    return bool(a and b) and a != UNREADABLE and a.lower() == b.lower()


def _is_same_device(a, b):
    """Two logins reached one device: the same name and the same serial number. An ASA's serial number
    is no proof (identify.serial), and neither is a missing one: those are shown to the engineer."""
    return (_same_name(a["name"], b["name"]) and a["platform"] == b["platform"] != "cisco_asa"
            and bool(a["serial"]) and a["serial"] == b["serial"])


def add_round(progress, outcomes, account):
    """The progress with a round's outcomes added. `progress` itself is left as it is."""
    devices, sightings = [dict(d) for d in progress["devices"]], list(progress["sightings"])
    failures = {f["address"]: f for f in progress["failures"]}
    for o in outcomes:
        failures.pop(o["address"], None)
        new = o["device"]
        if not new:
            if o["status"] in STATUSES:
                failures[o["address"]] = {k: o[k] for k in ("address", "status", "why")}
            continue
        known = next((d for d in devices if o["address"] in d["addresses"]), None)
        twin = known or next((d for d in devices if _is_same_device(d, new)), None)
        if known and known["address"] == o["address"]:
            known.update(new, addresses=known["addresses"])
        elif twin:      # the login on record stays the one to its first address
            twin.update(neighbors=new["neighbors"], addresses=list(dict.fromkeys(twin["addresses"] + [o["address"]])))
        else:
            devices.append(new)
        first = (twin or new)["address"]
        sightings = [s for s in sightings if s["seen_from"]["address"] != first] + [
            {**s, "seen_from": {**s["seen_from"], "address": first}} for s in o["sightings"]]
    refused = [r for r in progress["refused"] if r["username"] != account["username"]]
    no = [o["address"] for o in outcomes if o["status"] == "login_refused"]
    if not any(o["let_in"] for o in outcomes):
        refused = progress["refused"] if not no else refused + [
            {"username": account["username"], "credential": account["credential"], "refused_by": no}]
    return {"devices": devices, "sightings": sightings, "failures": list(failures.values()), "refused": refused}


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


def _unexplained(group, known, sightings):
    """The sightings in the group that are not proven to be one of the `known` devices, which were
    logged in to. The proof: an address of that device, or both ends of the link naming each other."""
    addresses = {a for d in known for a in d["addresses"]}
    back = [s for s in sightings if s["seen_from"]["address"] in {d["address"] for d in known}]

    def proven(s):
        seen = s["seen_from"]
        return s["address"] in addresses or any(
            _same_name(b["name"], seen["device"]) and b["their_port"] and b["their_port"] == seen["interface"]
            and (not s["their_port"] or s["their_port"] == b["seen_from"]["interface"]) for b in back)

    def port(s):
        return s["seen_from"]["address"], s["seen_from"]["interface"]

    ports = {port(s) for s in group if proven(s)}   # CDP and LLDP on one port are one neighbor
    read = any(d["neighbors"]["read"] for d in known)
    return [s for s in group if port(s) not in ports and (s["address"] or read)]


def _values(group, key):
    return list(dict.fromkeys(s[key] for s in group if s[key]))


def summarize(progress, listed=()):
    """The lists the engineer looks at, from every device read and every neighbor seen. `listed`: the
    inventory's devices as (name, address)."""
    devices, sightings = progress["devices"], progress["sightings"]
    tried = {f["address"]: f["status"] for f in progress["failures"]}
    out = {"counts": {}, "devices": [], "candidates": [], "unsure": [], "no_address": [], "in_inventory": [],
           "clashes": [], "ignored": {"phones": 0, "access_points": 0, "hosts": 0}}

    def entry(name, addresses):
        """The inventory's name for it: the same address, or the same name."""
        return next((n for n, h in listed if h in addresses), None) or next(
            (n for n, _ in listed if _same_name(parsers.short_host(n), name)), None)

    def clash(name, same, others, why):
        return {"name": name, "logged_in": [{k: d[k] for k in ("address", "platform", "serial")} for d in same],
                "addresses": others, "why": why}

    for d in devices:
        out["devices"].append({**d, "in_inventory": entry(d["name"], d["addresses"])})
    for d in devices:
        same = [x for x in devices if _same_name(x["name"], d["name"])]
        if len(same) > 1 and same[0] is d:
            out["clashes"].append(clash(d["name"], same, [], (
                "different devices with the same name: their serial numbers differ" if
                len({x["serial"] for x in same if x["platform"] != "cisco_asa" and x["serial"]}) == len(same) else
                "one name at several addresses, and no serial number proves it is one device")))
    for group in _groups(sightings):
        name = group[0]["name"]
        known = [d for d in devices if _same_name(d["name"], name)
                 or set(d["addresses"]) & {s["address"] for s in group}]
        group = _unexplained(group, known, sightings) if known else group
        if not group:
            continue
        platforms_, addresses = _values(group, "platform"), _values(group, "address")
        kind, why = _judge(group, platforms_, _values(group, "system"))
        if kind:
            out["ignored"][kind] += 1
            continue
        left = [a for a in addresses if a not in tried]
        if addresses and not left:
            continue        # listed under failures
        if known:
            out["clashes"].append({**clash(name or UNREADABLE, known, left, (
                "a neighbor with the name of a device already logged in to" + (
                    ", at another address. It may be the same device: approving the address settles it" if left else
                    ", and it reported no address"))),
                "seen_from": [dict(t) for t in dict.fromkeys(tuple(s["seen_from"].items()) for s in group)]})
            continue
        public = {a: is_public(a) for a in left}
        links = {s["address"] for s in group if s["link"]}
        left.sort(key=lambda a: (public[a], a in links))    # the best one first
        address = left[0] if left else None
        row = {"name": name or UNREADABLE, "address": address, "addresses": left,
               "platform": platforms_[0] if len(platforms_) == 1 else None, "model": next(iter(_values(group, "model")), None),
               "public": bool(address and public[address]), "suggested": False,
               "seen_from": [dict(t) for t in dict.fromkeys(tuple(s["seen_from"].items()) for s in group)]}
        before = next((f"{a}: {tried[a].replace('_', ' ')}. It also reported {address}" for a in addresses if a in tried), None)
        if entry(name, left):
            out["in_inventory"].append({**row, "in_inventory": entry(name, left)})
        elif why or before:
            out["unsure"].append({**row, "why": before or why})
        elif address in links:
            out["unsure"].append({**row, "why": (
                f"{address} is its end of a link, not clearly its management address, and from this computer it "
                "may lead to another machine. Ask for its management address and use --typed")})
        elif not address:
            out["no_address"].append({**row, "why": "reported no address it can be reached at"})
        else:
            out["candidates"].append({**row, "suggested": not row["public"]})
    names = {s["address"]: s["name"] for s in sightings if s["name"]}
    out["failures"] = [{"name": names.get(f["address"]), **f} for f in progress["failures"]]
    out["stopped"] = [{**r, "why": (
        f"every login for '{r['username']}' in the last round was refused, so no more are made: more could lock the "
        "account. Check the username and the stored password first. If the password is right and only these devices "
        "don't know the account, leave them out. Then run again with --password-fixed")} for r in progress["refused"]]
    out["counts"] = {"logged_in": len(devices), "suggested": sum(c["suggested"] for c in out["candidates"]),
                     "to_decide": (sum(not c["suggested"] for c in out["candidates"]) + len(out["unsure"])
                                   + len(out["no_address"]) + len(out["clashes"])), "failed": len(out["failures"])}
    return out


def may_approve(progress):
    """{address: the platform its neighbors named, or None} for each address the last report listed."""
    out = {f["address"]: None for f in progress["failures"]}
    rows = summarize(progress)
    for row in rows["candidates"] + rows["unsure"]:
        out.update({a: row["platform"] for a in row["addresses"]})
    for row in rows["clashes"]:
        out.update({a: None for a in row["addresses"]})
    return out


# ---------- the inventory ----------
def save_inventory(repo, progress, args):
    """The plan for adding what was logged in to; saved with --write. Then the logins count as tested."""
    _, _, listed = check.read_inventory(repo)
    hosts = {clean_host(str(d.get("host"))): str(d.get("name")) for d in listed}

    def pick(text):
        got = [d for d in progress["devices"] if text in d["addresses"] or _same_name(d["name"], text)]
        if not got:
            access.fail("unknown_device", "discovery has not logged in to a device with the name or address "
                        + json.dumps(text))
        return [d["address"] for d in got]

    skip, sites = {a for t in args.skip for a in pick(t)}, {}
    for text in args.site_for:
        name, _, site = text.rpartition("=")
        sites.update({a: site for a in pick(name)})
    already, todo = [], []
    for d in progress["devices"]:
        here = next((hosts[a] for a in d["addresses"] if a in hosts), None)
        if d["address"] in skip:
            continue
        if here:
            already.append({"name": here, "found_as": d["name"], "host": d["address"], "platform": d["platform"], "where": "inventory"})
        else:
            todo.append({"name": d["name"], "host": d["address"], "platform": d["platform"],
                         "site": sites.get(d["address"], args.site), "username": d["username"],
                         "credential": d["credential"]})
    first = progress["devices"][0]
    plan = inventory.plan(repo, todo, args.site, first["username"])
    if args.write:
        plan = inventory.write(plan)
    plan["already"] = already + plan["already"]
    plan["skipped"] = [d["name"] for d in progress["devices"] if d["address"] in skip]
    plan["logins_kept"] = keep_logins(repo, progress) if args.write else 0
    return plan


def keep_logins(repo, progress):
    """Record each discovery login for access.py and check.py, for the inventory devices it proves: the
    same address and account, and no result on record. How many were added."""
    _, _, devices = check.read_inventory(repo)
    last, proven = access.last_results(repo, devices), []
    for d in devices:
        made = next((p for p in progress["devices"] if p["address"] == str(d.get("host")) and p["platform"] ==
                     d.get("device_type") and p["username"] == str(d.get("username"))
                     and p["credential"] == logins.credential_name(d)), None)
        if made and str(d.get("name")) not in last:
            proven.append((d, {"device": str(d["name"]), "status": "ok", "reason": None,
                               "value": made["privilege"], "tested": made["tested"]}))
    if proven:
        access.save(repo, [d for d, _ in proven], [r for _, r in proven])
    return len(proven)


# ---------- the command ----------
def get_account(repo, username, credential):
    """({username, credential, password}, None), or (None, why there is no password)."""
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


def inventory_devices(repo):
    _, _, devices = check.read_inventory(repo)
    return [(str(d.get("name")), clean_host(str(d.get("host")))) for d in devices]


def go(args, repo, progress, approved, chosen):
    """One round, saved as it goes. (progress, what this run has to add to the report)."""
    used = {(d["username"], d["credential"]) for d in progress["devices"] if args.username in (None, d["username"])}
    if not args.username and len(used) != 1:
        access.fail("no_username", ("earlier rounds used more than one account" if used else "no login has worked yet")
                    + ", so name the one to use with --username")
    username, credential = used.pop() if len(used) == 1 else (args.username, args.username)
    credential = args.credential or credential
    if not args.password_fixed and any(r["username"] == username for r in progress["refused"]):
        access.fail("password_refused", next(s["why"] for s in summarize(progress)["stopped"]
                                             if s["username"] == username))
    account, why = get_account(repo, username, credential)
    if not account:
        return progress, {"failures": [{"name": None, "address": a, "status": "no_password", "why": why}
                                       for a in approved]}
    proven = not args.password_fixed and any(
        (d["username"], d["credential"]) == (username, credential) for d in progress["devices"])
    state = {"progress": progress}
    empty = {**{k: [] for k in CHECKS}, "refused": progress["refused"]}

    def keep(outcomes):
        # --fresh forgets the earlier finds only once there is something to put in their place
        base = empty if args.fresh and any(o["device"] for o in outcomes) else progress
        state["progress"] = add_round(base, outcomes, account)
        try:
            save_progress(repo, state["progress"])
            state.pop("not_saved", None)
        except OSError as e:
            state["not_saved"] = f"{repo / PROGRESS}: {e.strerror or type(e).__name__}"

    outcomes = discover_round(approved, account, chosen, may_approve(progress), proven, keep)
    more = {"not_saved": state["not_saved"]} if "not_saved" in state else {}
    return state["progress"], {**more, "failures": [
        {"name": None, **{k: o[k] for k in ("address", "status", "why")}} for o in outcomes if o["status"] == "not_tried"]}


def run(args, start, chosen):
    loc = snapshotrepo.resolve(repo=args.repo, network=args.network)
    if not loc["path"].is_dir():
        raise snapshotrepo.RepoError("no_snapshot_repo", f"there is no folder at {loc['path']}",
                                     path=str(loc["path"]))
    repo = loc["path"]
    progress, dropped = load_progress(repo)
    if not start and not any(progress.values()):
        access.fail("no_discovery", "nothing is saved from an earlier discovery here: run it with --start first")
    if args.save and not progress["devices"]:
        access.fail("no_discovery", "discovery has not logged in to any device yet, so there is nothing to save")
    snapshotrepo.announce(loc)
    if args.save:
        print(json.dumps({**save_inventory(repo, progress, args), **snapshotrepo.report_fields(loc)}, indent=1))
        return
    more, visited = {}, []
    if not args.status:
        allowed, been = may_approve(progress), {a for d in progress["devices"] for a in d["addresses"]}
        wrong = [a for a in args.approve if a not in allowed and a not in been]
        if wrong:
            access.fail("not_approved", f"not in the saved list of found devices: {', '.join(wrong)}. Nothing was "
                        "contacted. Use an address from --status, or --typed for one the user gave")
        visited = [a for a in args.approve if a in been]
        approved = list(dict.fromkeys([start] * bool(start) + [a for a in args.approve if a not in been] + args.typed))
        if approved:
            progress, more = go(args, repo, progress, approved, chosen)
    report = {"kind": "discovery", **snapshotrepo.report_fields(loc),
              "progress": str(repo / PROGRESS) if (repo / PROGRESS).is_file() else None,
              **summarize(progress, inventory_devices(repo))}
    report["failures"] += more.pop("failures", [])
    if visited:
        report["already_logged_in"] = visited
    if dropped:
        report["dropped"] = f"{dropped} saved entries did not pass the checks and were left out"
    print(json.dumps({**report, **more}, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find the network's devices from approved ones, one hop at a time.")
    ap.add_argument("--start", metavar="ADDRESS", help="the first device to log in to")
    ap.add_argument("--approve", nargs="+", action="extend", default=[], metavar="ADDR",
                    help="log in to these addresses from the last report")
    ap.add_argument("--typed", nargs="+", action="extend", default=[], metavar="ADDR",
                    help="log in to these addresses, which the user gave")
    ap.add_argument("--status", action="store_true", help="print the saved report; contacts nothing")
    ap.add_argument("--save", action="store_true", help="show the inventory entries for the devices logged in to")
    ap.add_argument("--username", help="the read-only account; default: the one used so far")
    ap.add_argument("--credential", metavar="NAME", help="what its password is stored under; default: the username")
    ap.add_argument("--platform", action="append", default=[], metavar="[ADDR=]PROFILE",
                    help="a device's platform; default: work it out")
    ap.add_argument("--password-fixed", action="store_true", help="go on after every login of a round was refused")
    ap.add_argument("--fresh", action="store_true", help="with --start: forget what earlier runs found")
    ap.add_argument("--site", help="with --save: the devices' site")
    ap.add_argument("--site-for", action="append", default=[], metavar="NAME=SITE", help="with --save: one device's site")
    ap.add_argument("--skip", nargs="+", action="extend", default=[], metavar="NAME", help="with --save: leave it out")
    ap.add_argument("--write", action="store_true", help="with --save: save it (only after the user approved it)")
    ap.add_argument("--repo", help="the snapshot repo; default: the one chosen on first use")
    ap.add_argument("--network", help="use this network's snapshot repo")
    args = ap.parse_args(argv)
    if sum(map(bool, (args.start, args.approve or args.typed, args.status, args.save))) != 1:
        ap.error("use one of --start, --approve (and --typed), --status or --save")
    if args.start and not args.username:
        ap.error("--start needs --username")
    if args.save != bool(args.site) or (not args.save and (args.write or args.site_for or args.skip)):
        ap.error("--save needs --site; --site, --site-for, --skip and --write go with --save")
    if args.fresh and not args.start:
        ap.error("--fresh goes with --start")
    if any("=" not in s for s in args.site_for):
        ap.error("--site-for must be NAME=SITE")
    start = clean_host(args.start) if args.start else None
    if args.start and not start:
        ap.error("--start must be a device's IP address or DNS name")
    for given in (args.approve, args.typed):
        if not all(clean_host(a) for a in given):
            ap.error("--approve and --typed take devices' IP addresses (or DNS names)")
        given[:] = [clean_host(a) for a in given]
    if any(a and not (_text(a) and a == a.strip()) for a in (args.username, args.credential)):
        ap.error("--username and --credential must be plain text")
    chosen = {}
    for text in args.platform:
        address, _, profile = text.rpartition("=")
        address = clean_host(address) if address else start
        if address not in [start] * bool(start) + args.approve + args.typed:
            ap.error("--platform must be ADDR=PROFILE, with an address given to --approve or --typed")
        if profile not in platforms.PROFILES:
            ap.error(f"--platform must be one of: {', '.join(platforms.PROFILES)}")
        chosen[address] = profile
    try:
        run(args, start, chosen)
    except snapshotrepo.RepoError as e:
        snapshotrepo.fail(e)


if __name__ == "__main__":
    main()
