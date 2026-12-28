# ============================================================
# Script:       pqcdevices.py
# Purpose:      The devices of one audit, from the inventory and the snapshot repo: each with its
#               model, release, whether it is a virtual image, and what must be answered for it.
#               Every inventory device comes out, covered or listed as not covered yet.
# Author:       G Talks Tech
# Notes:        Reads files only. Facts come from lib/devicefacts, times from lib/snapshotage.
# ============================================================
import ipaddress
import re
from pathlib import Path

import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import devicefacts
import pqccerts
import snapshotage
import tlsinspection
from devicefacts.mask import mask
from devicefacts.parsers import ios_acl_lines, ios_blocks
from snapshotfiles import is_current, slug


def in_scope(inventory, site=None, device=None):
    """The inventory's devices this run is about. Raises ValueError when the inventory lists none, or
    none match."""
    defaults = inventory.get("defaults") or {}
    devs = [{**defaults, **d} for d in inventory.get("devices") or [] if isinstance(d, dict) and d.get("name")]
    fmcs, _ = devicefacts.fmc.in_scope(inventory, site, device)
    devs = [d for d in devs if (not site or d.get("site") == site) and (not device or d["name"] == device)]
    # the FTDs an FMC manages can be asked for by name, but only the FMC is in the inventory
    fmcs = [f for f in fmcs if not device or f["name"] == device]
    if not devs and not fmcs:
        asked = " and ".join(x for x in (site and f"site {site!r}", device and f"device {device!r}") if x)
        raise ValueError(f"no inventory device matches {asked}" if asked else "the inventory lists no devices")
    return devs + [{"name": f["name"], "site": f["site"], "device_type": "fmc"} for f in fmcs]


def _virtual_image(folder, platform):
    """The name of the virtual image this device's saved output shows, or None."""
    for v in platform.get("virtual_images") or []:
        path = folder / v["file"]
        if is_current(path) and re.search(v["regex"], path.read_text(encoding="utf-8", errors="replace")):
            return v["name"]
    return None


def _not_saved(folder, platform):
    """What to say when a file the platform's answers rest on is not saved or no longer current, as a list."""
    need = platform.get("not_saved")
    return [need["note"]] if need and not is_current(folder / slug(need["command"])) else []


def _answer_for(folder, platform):
    """[{use, look_in: [{command, file, saved}]}] for each use the platform answers for."""
    return [{"use": use, "look_in": [{"command": c, "file": slug(c), "saved": is_current(folder / slug(c))}
                                     for c in cfg["commands"]]}
            for use, cfg in platform["uses"].items()]


def _controller_mode(folder, platform):
    """How the device's saved output shows that controllers hand it its config, or None: {sign, file, saved, hides, turns_on}.
    file: the output that holds the rest of the config, saved: whether it is there."""
    cfg = platform.get("controller_mode") or {}
    for s in cfg.get("signs") or []:
        path = folder / s["file"]
        m = re.search(s["regex"], path.read_text(encoding="utf-8", errors="replace"), re.M) if is_current(path) else None
        if m:
            file = slug(cfg["whole_config"])
            return {"sign": m.group(0).strip(), "command": cfg["whole_config"], "file": file, "saved": is_current(folder / file),
                    "hides": cfg["hides"], "turns_on": cfg["turns_on"]}
    return None


NO_READER = "the script does not read this platform's interfaces"
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _source(entry):
    """The network a permit line of an access list lets in, or None when it is any or can't be read."""
    words = entry.split()[1:]
    words = words[1:] if words and not re.match(r"any$|host$|\d+\.", words[0]) else words       # an extended list names a protocol
    pair = words[1:2] if words[:1] == ["host"] else words[:2] if len(words) > 1 and re.match(r"\d+\.", words[1]) else words[:1]
    try:
        return ipaddress.ip_network("/".join(w.rstrip(",") for w in pair))
    except ValueError:
        return None


def _vty_limit(text):
    """(the access-class lines, the config lines that show it) when every IOS login line takes SSH only from private addresses,
    else None. An access list that is not defined lets everyone in, and IPv6 has a list of its own."""
    blocks, said, shown = ios_blocks(text), [], []
    v6 = any(h.startswith("interface ") and any(c.startswith("ipv6 address") or c == "ipv6 enable" for c in ch) for h, ch in blocks)
    for h, ch in blocks:
        if not h.startswith("line vty") or "transport input none" in ch:
            continue
        line = next((c for c in ch if re.match(r"access-class \S+ in\b", c)), None)
        rules = [r for r in ios_acl_lines(blocks, line.split()[1]) or [] if not r.startswith("deny")] if line else []
        nets = [_source(r) for r in rules]
        if v6 or not nets or not all(n and any(n.subnet_of(p) for p in PRIVATE) for n in nets):
            return None
        said.append(line)
        shown += [h, line, *rules]
    return (list(dict.fromkeys(said)), list(dict.fromkeys(shown))) if said else None


def _tagged(rec):
    """Whether the inventory's exposure tag says if the device faces the internet."""
    return str(rec.get("exposure_reason") or "").startswith("set in inventory")


def _notes(rec):
    """The reader's notes. The one on a platform it reads no config of becomes what that means here, or goes when the
    inventory has answered it."""
    assumed, other = ("facing", "internal") if rec.get("internet_facing") else ("not facing", "public")
    said = [] if _tagged(rec) else [f"{NO_READER}, so it is taken as {assumed} the internet. If that is wrong, set exposure: "
                                    f"{other} for it in the inventory"]
    return [x for n in rec["notes"] for x in (said if n.startswith("no config parser") else [n])]


def _management(rec):
    """{use: {answer, why, evidence}}: whether SSH and web admin can be reached from the internet, as far as
    the saved interfaces and settings tell. A session an engineer opens from there can be recorded."""
    facts, facing = (rec["_parsed"] or {}).get("facts"), rec["internet_interfaces"]

    def says(answer, why, lines=()):
        return {"answer": answer, "why": why, "evidence": [{"device": rec["name"], "text": mask(t)} for t in lines]}
    if rec.get("internet_facing") is False:         # no such interface, or the inventory's exposure tag says so
        out = says("no", f"the device does not face the internet: {rec['exposure_reason']}")
        return {"ssh": out, "web_admin": out}
    if not facts or not facing:
        out = says("unknown", "the inventory says that this device faces the internet, but the script can't tell what is open there"
                   if _tagged(rec) else NO_READER if not facts else "the script can't tell which of its interfaces faces the internet")
        return {"ssh": out, "web_admin": out}
    names, shown = ", ".join(i["name"] for i in facing), [t for i in facing for t in i["evidence"]]
    ssh = web = says("unknown", f"{names} faces the internet, and the script can't tell whether this is closed there", shown)
    feature = next((rec["features"][f] for f in ("admin_web", "http_server") if f in rec["features"]), {"internet": None})
    if feature["internet"] is not None:
        web = says("yes", f"it is open on an interface that faces the internet ({names})", shown + feature["evidence"]) \
            if feature["internet"] else says("no", "the saved settings do not open it to the internet", feature["evidence"])
    if any("allowaccess" in i for i in facts["interfaces"]):        # FortiGate: each interface lists what it lets in
        on = [i for i in facts["interfaces"] if "ssh" in i["allowaccess"] and "internet_evidence" in i]
        ssh = says("yes", f"SSH is allowed on {', '.join(i['name'] for i in on)}, which faces the internet",
                   [t for i in on for t in i["internet_evidence"]]) if on else \
            says("no", "no interface that faces the internet allows SSH")
    elif limit := _vty_limit(rec["_parsed"]["text"]) if rec["os"] == "IOS XE" else None:
        ssh = says("no", f"every vty line lets in private addresses only ({', '.join(limit[0])})", limit[1])
    return {"ssh": ssh, "web_admin": web}


def read(repo, inventory, platforms, site=None, device=None):
    """(covered, not covered): covered devices as {name, site, platform, folder, model, release,
    virtual_image, check_release, answer_for, by_script, controller_mode, management,
    certificates, notes}. by_script: {use: what the script read by itself}; the others as {name, site, platform, why}."""
    readers = devicefacts.load_platforms()
    covered, others = [], []
    for d in in_scope(inventory, site, device):
        kind = str(d.get("device_type") or "")
        where = {"name": d["name"], "site": d.get("site", "unassigned"), "platform": kind}
        cfg = platforms.get(kind)
        if cfg is None:
            others.append({**where, "why": f"{kind or 'a device with no device_type'} is not covered yet"})
            continue
        rec = devicefacts.read_device(d, Path(repo), readers)
        if cfg.get("os") and rec["os"] and rec["os"] != cfg["os"]:
            others.append({**where, "why": f"it runs {rec['os']}; only {cfg['os']} is covered"})
            continue
        folder = Path(repo) / str(where["site"]) / str(d["name"])
        if folder.resolve().parent.parent != Path(repo).resolve():      # inventory text, never a way out of the repo
            others.append({**where, "why": "its inventory name or site is not a plain folder name"})
            continue
        virtual, mode, inspection = _virtual_image(folder, cfg), _controller_mode(folder, cfg), tlsinspection.read(kind, folder)
        covered.append({**where, "folder": str(folder), "model": rec["model"], "release": rec["version"],
                        "virtual_image": virtual,
                        # a virtual image is no hardware model, and an unread model or release can't be judged
                        "check_release": bool(rec["model"] and rec["version"] and not virtual),
                        "answer_for": _answer_for(folder, cfg), "management": _management(rec),
                        "by_script": {"tls_inspection": inspection} if inspection else {}, "controller_mode": mode,
                        "certificates": pqccerts.saved(folder, cfg.get("saved_keys")),
                        "notes": _notes(rec) + _not_saved(folder, cfg) + ([cfg["controller_mode"]["note"]] if mode and not mode["saved"] else [])})
    return covered, others


def snapshot_age(repo, devices, now):
    """How old the saved output is: the oldest device's time decides. Devices with no recorded time
    are named, never assumed fresh."""
    times = snapshotage.taken_times(repo, devices, snapshotage.last_report(repo))
    known = [t for t in times.values() if t]
    unknown = [n for n, t in times.items() if t is None]
    oldest = min(known, default=None)
    hours = max((now - oldest).total_seconds() / 3600, 0) if oldest else None
    text = f"{snapshotage.span(hours)} old (oldest device: {oldest:%Y-%m-%d %H:%M})" if oldest else \
        "age unknown: no snapshot time is recorded"
    if oldest and unknown:
        text += f"; no time is recorded for {', '.join(unknown)}"
    return {"text": text, "oldest": oldest.isoformat(timespec="minutes") if oldest else None,
            "age_hours": round(hours, 1) if oldest else None, "no_time_recorded": unknown,
            "devices": {n: t.isoformat(timespec="minutes") if t else None for n, t in times.items()}}
