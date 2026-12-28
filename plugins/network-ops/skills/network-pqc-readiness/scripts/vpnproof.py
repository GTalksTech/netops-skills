# ============================================================
# Script:       vpnproof.py
# Purpose:      What a live VPN negotiated: the status output network-snapshot keeps as device state
#               (Cisco) and the filtered output an engineer supplies (FortiGate, Check Point), with its age, a check
#               that it holds no key, and which method each of the two key exchanges used.
# Usage:        files, supply = vpnproof.live_files(device, vpn_settings, repo, folder, now, tunnel_names)
#               vpnproof.negotiated(end, remotes, files)   # {phase: {method, rows}}
#               vpnproof.first_only(live)                  # ML-KEM in the first key exchange, none in the data tunnel
#               vpnproof.pre_shared_key(end, remotes, files)       # whether the live sessions use a PPK
# Author:       G Talks Tech
# Notes:        Reads files only. Formats, all read with a web tool on 2026-12-23:
#               Cisco 'show crypto ikev2 sa detail' and 'show crypto ipsec sa detail':
#               https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html
#               and https://www.cisco.com/c/en/us/support/docs/security-vpn/ipsec-architecture-implementation/214938-configuring-ikev2-vrf-aware-svti.html
#               (their samples show SPIs, which are names, and no key).
#               FortiGate 'diagnose vpn ike gateway list', whose full output prints SK_ei, SK_er and more:
#               https://docs.fortinet.com/document/fortigate/8.0.0/new-features/316673
#               That page prints "PPK:" twice, once for the gateway and once after the status of each session.
#               Check Point: 'vpn tu tlist' does not show ML-KEM. The VPN log on the management or log server does, one entry
#               per key exchange (R82.10 in the lab, 2026-12-24). The filtered command prints of each entry its time, the
#               gateway, the far end, the community, the event and the key exchange methods.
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
    return {"as_of": now.isoformat(), "command": command, "path": str(path), "taken": taken.isoformat(timespec="minutes") if taken else None,
            "supplied": supplied, "why_not": why}


# What the filtered FortiGate command prints, and nothing else: a line of any other shape may be a key. A name of
# other characters, such as spaces, is checked against the saved config.
_FGT_LINE = re.compile(
    r"name: (?![0-9A-Fa-f]{16,}$)[\w.-]{1,35}|addr: \S{2,60} -> \S{2,60}|created: \d+s ago|"
    r"status: [a-z]{4,12}(?: [\d-]+s ago(?: = \d+ms)?|, state \d{1,3}, started \d+s ago)?|(?:PPK|PQC-KEM \((?:IKE|all IPsec)\)): (?:yes|no)|"
    r"\S{1,64}(?: \([\w-]{1,32}\))? [#$](?: diagnose vpn ike gateway list \| grep '[^']{1,80}')?|"
    r"diagnose vpn ike gateway list \| grep '[^']{1,80}'")


def _is_tunnel(name, tunnel):
    """Whether a live session's name is this tunnel's: FortiOS adds a number for each dial-up peer."""
    return bool(re.fullmatch(re.escape(tunnel) + r"(_\d+)?", name))


# One VPN log entry of a Check Point, as the filtered command prints it: time | gateway | far end | community | event | methods
_CP_ENTRY = re.compile(r"(\d{1,2}[A-Z][a-z]{2}\d{4} \d{1,2}:\d\d:\d\d) \| ([\d.a-fA-F:]{2,45}) \| ([\d.a-fA-F:]{2,45}) \| "
                       r"((?![0-9A-Fa-f]{16,} )[^|]{1,100}) \| ([\w\[\]():/ -]{4,120}) \| (KE: [\w().,:+ -]{4,400}|-)")
AUTHENTICATED = "Auth exchange: Completed successfully"
_CP_PROMPT = re.compile(r"\[Expert@[\w.-]{1,64}(?::\d+)?\]# ?")


def _unfiltered(path, tunnels, platform, command):
    """The numbers of the lines the filtered command never prints. tunnels: the names the saved config has."""
    def fine(ln):
        if platform == "checkpoint_gaia":
            return _CP_ENTRY.fullmatch(ln) or _CP_PROMPT.sub("", ln, count=1) in ("", command)
        key, _, value = ln.partition(": ")
        return _FGT_LINE.fullmatch(ln) or key == "name" and any(_is_tunnel(value, t) for t in tunnels)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    return [n for n, ln in enumerate(lines, 1) if ln.strip() and
            (_LONG_HEX.search(ln) or not fine(ln.strip()))]


def live_files(device, cfg, repo, folder, now, tunnels=()):
    """({file name: {command, path, taken, supplied, why_not}}, supply): the live output of one device. A
    file with why_not is never read. tunnels: the device's tunnel names in the saved config. supply: the
    command an engineer runs where network-snapshot may not, {command, save_as, saved, problem}, or None."""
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
            bad = _unfiltered(path, tunnels, device["platform"], cfg["supplied"])
            if bad:
                supply["problem"] = row["why_not"] = (
                    f"{path} has {len(bad)} line(s) the filtered command never prints (the first is line {bad[0]}), and they "
                    "may hold session keys. Nothing was read from it. Delete the file, run the filtered command and save "
                    "only its output. A tunnel that is new since the last snapshot needs a new snapshot first")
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


def _gateways(end, remotes, files):
    """The FortiGate's sessions of this VPN that are up: [{remote, ppk, kem: {phase: (yes or no, (file, line))}}]."""
    out = []
    labels = {"PQC-KEM (IKE)": "first_exchange", "PQC-KEM (all IPsec)": "data_tunnel"}
    for name, lines in _lines(files, ""):
        cur = {}
        for n, ln in enumerate(lines, 1):
            key, _, value = ln.strip().partition(": ")
            if key == "name":
                cur = {"mine": _is_tunnel(value, end["tunnel"]), "remote": None, "ppk": None, "kem": {}}
                gateway = cur
            elif not cur:
                continue
            elif key == "addr":
                cur["remote"] = value.split(" -> ")[-1].rsplit(":", 1)[0]
            elif key == "status":                   # a session: what it does not print itself is as its gateway says
                cur = {**gateway, "kem": {}}
                if cur["mine"] and value.startswith("established") and (
                        remotes is None or not end["dynamic"] or cur["remote"] in remotes):
                    out.append(cur)
            elif key == "PPK":
                cur["ppk"] = value
            elif key in labels:
                cur["kem"][labels[key]] = (value, (name, n))
    return out


def _fortinet(end, remotes, files):
    """PQC-KEM says only yes or no. It means ML-KEM when the tunnel's config names no other method."""
    out = {p: [] for p in PHASES}
    for s in _gateways(end, remotes, files):
        for phase, (value, at) in s["kem"].items():
            sure = value == "yes" and end["phases"][phase]["only_standard"]
            if value == "no" or sure:
                out[phase].append({"local": None, "remote": s["remote"], "method": ML_KEM if sure else OLDER, "at": at})
    return out


def _log_entries(end, remotes, files):
    """The entries of this VPN that say something about today: [{at, remote, event, kem: None or its size, methods, where}]. Not
    one older than MAX_AGE_HOURS, and not one from before its settings were last changed."""
    out = []
    changed = dt.datetime.fromisoformat(end["changed_at"]) if end["changed_at"] else dt.datetime.min
    for name, lines in _lines(files, ""):
        now, week, day = dt.datetime.fromisoformat(files[name]["as_of"]), dt.timedelta(hours=MAX_AGE_HOURS), dt.timedelta(days=1)
        for n, ln in enumerate(lines, 1):
            m = _CP_ENTRY.fullmatch(ln.strip())
            if not m:
                continue
            when, gateway, remote, community, event, methods = m.groups()
            try:
                at = dt.datetime.strptime(when, "%d%b%Y %H:%M:%S")
            except ValueError:
                continue
            if gateway in end["locals"] and community.strip() == end["community"] and max(now - week, changed) <= at <= now + day \
                    and (remote in remotes if remotes is not None else remote not in end["others"]):
                kem = re.search(r"\(\+\)AKE[1-7]: ML-KEM[ -](512|768|1024)\b", methods)
                out.append({"at": at, "local": gateway, "remote": remote, "event": event, "methods": methods,
                            "kem": kem and kem.group(1), "where": (name, n)})
    return out


def _checkpoint(end, remotes, files):
    """The newest entry of each key exchange decides, for each address of the far end: an older one tells what an earlier
    setting did. The first key exchange counts once the peer is authenticated: the gateway says so in an entry that repeats the
    methods, or in one without them after the entry of the initial exchange. A VPN that never came up proves nothing. A data
    tunnel's entry counts when it has a key exchange of its own: with extra ones it is a follow up exchange, without them a
    plain creation. An entry never proves ML-KEM where the saved config of either end has none, or where IKEv1 is allowed too:
    the command prints no IKEv1 session."""
    entries, newest = _log_entries(end, remotes, files), {}
    done = {}                       # {far end: when a session with it was last authenticated}
    for e in entries:
        if AUTHENTICATED in e["event"]:
            done[e["remote"]] = max(e["at"], done.get(e["remote"], e["at"]))
    for e in entries:
        event = e["event"]
        if e["methods"] == "-":
            continue
        if "Child SA" in event and "complet" in event:
            phase = "data_tunnel"
        elif "Peer Authenticated (Phase 1)" in event or "Initial exchange" in event and e["at"] <= done.get(e["remote"], dt.datetime.min):
            phase = "first_exchange"
        else:
            continue
        if e["kem"] and (end["ikev1_too"] or phase in end["far_off"] or end["phases"][phase]["state"] == "off"):
            continue
        row = {"local": e["local"], "remote": e["remote"], "method": f"ML-KEM-{e['kem']}" if e["kem"] else OLDER, "at": e["where"]}
        rank = (e["at"], not e["kem"])      # two of the same second: the one without ML-KEM decides
        if (phase, e["remote"]) not in newest or rank > newest[phase, e["remote"]][0]:
            newest[phase, e["remote"]] = (rank, row)
    return {p: [row for (phase, _), (_, row) in newest.items() if phase == p] for p in PHASES}


def pre_shared_key(end, remotes, files):
    """Whether live output shows this VPN using a post-quantum pre-shared key (PPK): "yes", "no" when one session
    does not, or None when nothing says so. Read on the FortiGate only."""
    said = {s["ppk"] for s in _gateways(end, remotes, files)} - {None} if end["platform"] == "fortinet" else set()
    return "no" if "no" in said else "yes" if said else None


def first_is_old(live):
    """Live output shows the first key exchange without ML-KEM. live: {phase: {method}}."""
    return "first_exchange" in live and live["first_exchange"]["method"] == OLDER


def first_only(live):
    """Live output shows ML-KEM in the first key exchange and none in the data tunnel. The keys of the data tunnel are
    made from SK_d, which each extra key exchange updates (RFC 9370, section 2.2.2), so a recording stays protected."""
    return {p: v["method"] == OLDER for p, v in live.items()} == {"first_exchange": False, "data_tunnel": True}


READERS = {"cisco_ios": _cisco, "fortinet": _fortinet, "checkpoint_gaia": _checkpoint}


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
