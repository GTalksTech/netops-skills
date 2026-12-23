# ============================================================
# Script:       vpnproof.py
# Purpose:      What a live VPN negotiated: the status output network-snapshot keeps as device state
#               (Cisco) and the filtered output an engineer supplies (FortiGate), with its age, a check
#               that it holds no key, and which method each of the two key exchanges used.
# Usage:        files, supply = vpnproof.live_files(device, vpn_settings, repo, folder, now)
#               vpnproof.negotiated(end, remotes, files)   # {phase: {method, rows}}
# Author:       G Talks Tech
# Notes:        Reads files only. Formats, all read with a web tool on 2026-12-23:
#               Cisco 'show crypto ikev2 sa detail' and 'show crypto ipsec sa detail':
#               https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html
#               and https://www.cisco.com/c/en/us/support/docs/security-vpn/ipsec-architecture-implementation/214938-configuring-ikev2-vrf-aware-svti.html
#               (their samples show SPIs, which are names, and no key).
#               FortiGate 'diagnose vpn ike gateway list', whose full output prints SK_ei, SK_er and more:
#               https://docs.fortinet.com/document/fortigate/8.0.0/new-features/316673
# ============================================================
import datetime as dt
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from snapshotfiles import slug, state_dir
from topology import norm_intf

PHASES = {"first_exchange": "First key exchange (IKE)", "data_tunnel": "Data tunnel (IPsec)"}
MAX_AGE_HOURS = 7 * 24              # older live output says nothing about today
SUPPLIED = "supplied"               # the folder for output an engineer ran and saved
ML_KEM, OLDER = "ML-KEM", "no ML-KEM"
STANDARD = re.compile(r"ML-KEM-(512|768|1024)\b", re.I)

_LONG_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?(?:[0-9A-Fa-f]{32,}|[0-9A-Fa-f]{16,}(?:-[0-9A-Fa-f]{8,})+|"
                       r"(?:[0-9A-Fa-f]{2}:){15,}[0-9A-Fa-f]{2})(?![0-9A-Za-z])")
_LABELED = re.compile(r"\b(SK_\w+|SKEYSEED|psksecret|ppk-secret)(\s*[:=]?\s*)(?!<hidden>)(?=\S*\d|\S{12})\S+", re.I)


def hide_keys(text):
    """Text with anything that looks like a session key replaced by <hidden>."""
    return _LONG_HEX.sub("<hidden>", _LABELED.sub(r"\1\2<hidden>", str(text)))


# ---------- the files, their age, and whether they may be read ----------
def _time(path):
    try:
        t = dt.datetime.fromisoformat(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    return t.astimezone().replace(tzinfo=None) if t.tzinfo else t


def _row(path, command, taken, now, supplied):
    hours = (now - taken).total_seconds() / 3600 if taken else None
    why = None
    if hours is None or hours < -24:
        why = "it has no usable time, so its age is not known"
    elif hours > MAX_AGE_HOURS:
        why = f"it is {int(hours // 24)} days old, and live output counts for {MAX_AGE_HOURS // 24} days"
    return {"command": command, "path": str(path), "taken": taken.isoformat(timespec="minutes") if taken else None,
            "supplied": supplied, "why_not": why}


# What the filtered FortiGate command prints, and nothing else: a line of any other shape may be a key.
_FGT_LINE = re.compile(
    r"name: [\w.-]{1,35}|addr: \S{2,60} -> \S{2,60}|created: \d+s ago|status: [a-z]{4,12}(?: [\d-]+s ago(?: = \d+ms)?)?|"
    r"PQC-KEM \((?:IKE|all IPsec)\): (?:yes|no)|\S{1,64}(?: \([\w-]{1,32}\))? [#$](?: diagnose vpn ike gateway list \| grep '[^']{1,80}')?")


def _unfiltered(path):
    """The numbers of the lines the filtered command never prints."""
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    return [n for n, ln in enumerate(lines, 1) if ln.strip() and
            (_LONG_HEX.search(ln) or not _FGT_LINE.fullmatch(ln.strip()))]


def live_files(device, cfg, repo, folder, now):
    """({file name: {command, path, taken, supplied, why_not}}, supply): the live output of one device. A
    file with why_not is never read. supply: the command an engineer runs where network-snapshot may
    not, {command, save_as, saved, problem}, or None."""
    out, supply = {}, None
    state = state_dir(repo, device["site"], device["name"])
    for cmd in cfg.get("live_commands") or []:
        path = state / slug(cmd)
        if path.is_file():
            taken = _time(state / f"_taken-{path.name}") or _time(state / "_taken.txt")
            out[path.name] = _row(path, cmd, taken, now, False)
    if cfg.get("supplied"):
        path = Path(folder) / SUPPLIED / f"{device['name']}-vpn-status.txt"
        supply = {"device": device["name"], "command": cfg["supplied"], "save_as": str(path), "saved": path.is_file(),
                  "problem": None}
        if path.is_file():
            row = out[path.name] = _row(path, cfg["supplied"], dt.datetime.fromtimestamp(path.stat().st_mtime), now, True)
            bad = _unfiltered(path)
            if bad:
                supply["problem"] = row["why_not"] = (
                    f"{path} has {len(bad)} line(s) the filtered command never prints (the first is line {bad[0]}), and they "
                    "may hold session keys. Nothing was read from it. Delete the file, run the filtered command and save "
                    "only its output")
    return out, supply


# ---------- what was negotiated ----------
def _lines(files, wanted):
    """[(file name, its lines)] of the usable files whose command is wanted ('' = supplied)."""
    return [(n, Path(f["path"]).read_text(encoding="utf-8-sig", errors="replace").splitlines()) for n, f in files.items()
            if not f["why_not"] and (f["supplied"] if not wanted else wanted in f["command"])]


def _ikev2(files):
    """The IKEv2 sessions that are up: [{local, remote, interface, method, at}]."""
    out = []
    for name, lines in _lines(files, "ikev2"):
        cur = None
        for n, ln in enumerate(lines, 1):
            m = re.match(r"\s*\d+\s+(\S+)/\d+\s+(\S+)/\d+\s+\S+\s+(\S+)\s*$", ln)
            if m:
                cur = {"local": m.group(1), "remote": m.group(2), "interface": None, "method": OLDER, "at": (name, n)}
                if m.group(3) == "READY":
                    out.append(cur)
            m = re.match(r"\s*PQC Key Exchange:\s*(.+)", ln)
            if m and cur and STANDARD.search(m.group(1)):
                cur.update(method=STANDARD.search(m.group(1)).group(0).upper(), at=(name, n))
    return out


def _ipsec(files):
    """The IPsec tunnels that are up and made a key exchange of their own, one row per pair of traffic
    selectors. Cisco: "PQC for IPsec only applies after a rekey", so an earlier one proves nothing."""
    out = []
    for name, lines in _lines(files, "ipsec"):
        interface = cur = None
        for n, ln in enumerate(lines, 1):
            m = re.match(r"\s*interface:\s*(\S+)", ln)
            if m:
                interface, cur = norm_intf(m.group(1)), None
            m = re.match(r"\s*local crypto endpt\.:\s*([^\s,]+),\s*remote crypto endpt\.:\s*([^\s,]+)", ln)
            if m:
                cur = {"local": m.group(1), "remote": m.group(2), "interface": interface, "method": OLDER, "at": (name, n)}
                out.append(cur)
            m = re.match(r"\s*current outbound spi:\s*0x([0-9A-Fa-f]+)", ln)
            if m and cur and not int(m.group(1), 16):
                out.remove(cur)                     # configured, but no tunnel is up
                cur = None
            m = re.match(r"\s*PFS \(Y/N\):\s*(\w)", ln)
            if m and cur and m.group(1).upper() == "N":
                out.remove(cur)                     # no key exchange of its own yet: ML-KEM shows after a rekey
                cur = None
            elif m and cur:
                pq = re.search(r"PQC Key Exchange:\s*(\S+)", ln)
                pq = pq and STANDARD.search(pq.group(1))
                cur.update(method=pq.group(0).upper() if pq else OLDER, at=(name, n))
    return out


def _cisco(end, remotes, files):
    def mine(r, interface):
        if end["locals"] and r["local"] not in end["locals"]:
            return False
        if interface and r["interface"] and r["interface"] != end["interface"]:
            return False
        return r["remote"] in remotes if remotes is not None else r["remote"] not in end["others"]
    return {"first_exchange": [r for r in _ikev2(files) if mine(r, False)],
            "data_tunnel": [r for r in _ipsec(files) if mine(r, True)]}


def _fortinet(end, remotes, files):
    """PQC-KEM says only yes or no. It means ML-KEM when the tunnel's config names no other method."""
    out = {p: [] for p in PHASES}
    labels = {"PQC-KEM (IKE)": "first_exchange", "PQC-KEM (all IPsec)": "data_tunnel"}
    for name, lines in _lines(files, ""):
        mine = up = False
        remote = None
        for n, ln in enumerate(lines, 1):
            key, _, value = ln.strip().partition(": ")
            if key == "name":
                mine, up, remote = bool(re.fullmatch(re.escape(end["tunnel"]) + r"(_\d+)?", value)), False, None
            elif key == "addr":
                remote = value.split(" -> ")[-1].rsplit(":", 1)[0]
            elif key == "status":
                up = value.startswith("established")
            elif key in labels and mine and up and (remotes is None or not end["dynamic"] or remote in remotes):
                phase = labels[key]
                sure = value == "yes" and end["phases"][phase]["only_standard"]
                if value == "no" or sure:
                    out[phase].append({"local": None, "remote": remote, "method": ML_KEM if sure else OLDER, "at": (name, n)})
    return out


READERS = {"cisco_ios": _cisco, "fortinet": _fortinet}


def sessions(end, remotes, files):
    """{phase: [live sessions of this VPN end]}. remotes: only sessions with these addresses; None =
    every session that can be this end's."""
    return READERS[end["platform"]](end, remotes, files)


def negotiated(end, remotes, files):
    """{phase: {method, rows: [(file, line)]}} for each phase live output says something about. One
    session without ML-KEM decides: the method is then 'no ML-KEM'."""
    out = {}
    for phase, rows in sessions(end, remotes, files).items():
        if rows:
            worst = next((r for r in rows if r["method"] == OLDER), rows[0])
            out[phase] = {"method": worst["method"], "rows": [r["at"] for r in rows if r["method"] == worst["method"]]}
    return out
