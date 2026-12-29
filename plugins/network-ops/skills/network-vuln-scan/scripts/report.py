# ============================================================
# Script:       report.py
# Purpose:      Turns the vulnscan (or parked seccheck) JSON report into what a person reads: a self-contained HTML
#               report (inline CSS, no scripts, no external assets, light and dark) and a short
#               markdown report (sanitize.py's shareable copy; a run writes no markdown file). Also adds the summary, posture grid and control map to the JSON.
# Author:       G Talks Tech
# Notes:        The JSON stays the source of truth: everything here is derived from it. Evidence
#               lines are masked again before they are printed (common.mask), and every string
#               that goes into the HTML is escaped.
# ============================================================
import functools
import html
import re
from collections import OrderedDict
from pathlib import Path

import yaml

import accepted_risk
import advisories
import freshness
import scoring
import versions
from common import mask
from coverage import KIND_LABEL

PLANES = ("management", "control", "data", "l2", "visibility", "lifecycle")
PLANE_LABEL = {"management": "Management", "control": "Control", "data": "Data", "l2": "Layer 2",
               "visibility": "Visibility", "lifecycle": "Lifecycle"}
SHORT = {"3d+triage": "3 days + compromise check", "3d": "3 days", "14d": "14 days", "60d": "60 days",
         "upgrade": "next upgrade or window", "P1": "P1", "P2": "P2", "P3": "P3", "P4": "P4"}
# The vulnerability scan ranks by priority (scoring.priority); the parked seccheck.py by BOD 26-04
# deadline. Band keys never collide, so the lookups above and below hold both.
PRIORITY_TITLES = {
    "P1": "P1, fix now: actively exploited and reachable from the internet, or targeted",
    "P2": "P2, fix next: actively exploited inside, or internet-reachable with automatable total control",
    "P3": "P3, plan the fix: other internet-reachable, or total control inside",
    "P4": "P4, next planned upgrade",
}
LIFECYCLE_CHECKS = ("LIFECYCLE-EOS", "LIFECYCLE-SOON")
PLATFORMS_FILE = Path(__file__).resolve().parent.parent / "settings" / "platforms.yaml"
TOP_ACTIONS = 7
FULL_BLOCK_LIMIT = 6        # the lowest band gets full blocks only when it has this few groups
LOG_LINES = 5               # log entries shown per event finding (the JSON keeps up to 10)
# Checks that one change fixes together are one action in "Top actions". Checks not listed, and
# not layer 2, stand alone. Layer 2 checks group by plane (one access-port baseline).
THEMES = {
    "IOS-BGP-NO-POLICY": "Harden the eBGP sessions (route filters, maximum-prefix, GTSM)",
    "IOS-BGP-MAX-PREFIX": "Harden the eBGP sessions (route filters, maximum-prefix, GTSM)",
    "IOS-BGP-NO-GTSM": "Harden the eBGP sessions (route filters, maximum-prefix, GTSM)",
    "IOS-BGP-INBOUND-PERMISSIVE": "Harden the eBGP sessions (route filters, maximum-prefix, GTSM)",
    "IOS-EDGE-NO-ANTISPOOF": "Harden the internet-facing interfaces (anti-spoofing, IP services)",
    "IOS-EDGE-IP-SERVICES": "Harden the internet-facing interfaces (anti-spoofing, IP services)",
    "IOS-EDGE-CDP-LLDP": "Harden the internet-facing interfaces (anti-spoofing, IP services)",
    "IOS-ROUTING-NO-AUTH": "Authenticate routing protocol neighbors",
    "IOS-ROUTING-WEAK-AUTH": "Authenticate routing protocol neighbors",
    "FGT-INBOUND-ANY-SERVICE": "Tighten inbound firewall policy (named services, IPS on every inbound rule)",
    "FGT-INBOUND-NO-IPS": "Tighten inbound firewall policy (named services, IPS on every inbound rule)",
    "PAN-INBOUND-ANY-SERVICE": "Tighten inbound firewall policy (named services, IPS on every inbound rule)",
    "PAN-INBOUND-NO-PROFILE": "Tighten inbound firewall policy (named services, IPS on every inbound rule)",
    "IOS-AAA-CENTRAL": "Apply a management-access baseline (central AAA, lockout, timeouts)",
    "IOS-LOGIN-BLOCK": "Apply a management-access baseline (central AAA, lockout, timeouts)",
    "IOS-EXEC-TIMEOUT": "Apply a management-access baseline (central AAA, lockout, timeouts)",
    "IOS-LOGIN-NONE": "Apply a management-access baseline (central AAA, lockout, timeouts)",
}
# Advisory checks (tier: advisory in checks.yaml: banner, second NTP or syslog server...) are not
# in the findings, so they never reach an action: they are listed under "Hygiene notes".
THEMES.update({
    "IOS-NO-REMOTE-LOG": "Send syslog and command accounting to remote servers",
    "IOS-AAA-ACCOUNTING": "Send syslog and command accounting to remote servers",
    "FGT-ADMIN-LOCKOUT": "Apply the FortiGate admin-access baseline (lockout, password policy, timeout, 2FA)",
    "FGT-PASSWORD-POLICY": "Apply the FortiGate admin-access baseline (lockout, password policy, timeout, 2FA)",
    "FGT-ADMIN-TIMEOUT": "Apply the FortiGate admin-access baseline (lockout, password policy, timeout, 2FA)",
    "FGT-ADMIN-NO-2FA": "Apply the FortiGate admin-access baseline (lockout, password policy, timeout, 2FA)",
})
L2_THEME = "Apply an access-port and first-hop baseline (layer 2)"
# Short imperative wording for checks that stand alone in "Top actions". Others read "Fix: <title>".
ACTION_LABELS = {
    "IOS-NO-COPP": "Add control plane policing (CoPP)",
    "FGT-IPS-STALE": "Get the FortiGate IPS signatures updating again",
    "FGT-AV-STALE": "Get the FortiGate antivirus definitions updating again",
    "IOS-HTTP-SERVER": "Turn off the IOS web UI, or limit it to the management subnet",
    "IOS-SNMP-V2C": "Move SNMP to v3 with authentication and privacy",
    "IOS-SNMP-COMMUNITY": "Remove weak SNMP communities (default, read-write or without an ACL)",
    "IOS-TELNET": "Allow only SSH on the VTY lines",
    "IOS-VTY-ACL": "Put an access-class on every VTY line",
    "IOS-NTP-AUTH": "Authenticate NTP (key on every server)",
}
HYGIENE_INTRO = ("Low-value hygiene checks (tier: advisory in checks.yaml): worth fixing in a routine "
                 "change, not counted in the deadlines or top actions. Fixes: the HTML or JSON report.")
ROLLUP_NOTE = ("Counts are distinct problems: a check that fails in the same band on 3 or more devices "
               "counts once ({n} findings device by device, each listed in the JSON report).")
# The vulnerability scan has no config checks to roll up: a problem is a CVE at one priority (with
# every device it has that priority on) or an event finding.
SCAN_COUNT_NOTE = ("Counts are problems as listed under Findings by priority: a CVE counts once per priority, "
                   "with every device it has that priority on, so a CVE that is P1 on one device and P2 on "
                   "others is listed, and counted, under both; each event finding counts once, and several can "
                   "share one check heading.")
KIND_NAMES = {"router_switch": ("router or switch", "routers or switches"), "firewall": ("firewall", "firewalls"),
              "router": ("router", "routers"), "switch": ("switch", "switches")}


# ---------- small helpers ----------
def _first_sentence(text, limit=200):
    s = re.split(r"(?<=[a-z0-9)\]])\.\s", str(text or "").strip(), maxsplit=1)[0].rstrip(".")
    return s if len(s) <= limit else s[:limit - 3].rstrip() + "..."


def _clip(text, limit):
    """Whitespace collapsed, cut at a word boundary with a "(...)" marker when too long."""
    t = " ".join(str(text or "").split())
    if len(t) <= limit:
        return t
    cut = t[:limit - 6].rsplit(" ", 1)[0].rstrip(" ,;:.")
    return cut + " (...)"


def _band_order(b):
    return scoring.PRIORITIES.index(b) if b in scoring.PRIORITIES else scoring.ORDER.index(b)


def _field(rep):
    """The finding field that holds the band: 'priority' (vulnerability scan) or 'deadline'."""
    return "priority" if rep.get("ranking") == "priority" else "deadline"


def _bands(rep):
    return scoring.PRIORITIES if _field(rep) == "priority" else scoring.ORDER


def collapse(names, order=None, limit=8):
    """'hq-acc-sw-01, hq-acc-sw-02, hq-acc-sw-03' -> 'hq-acc-sw-01..03'. Runs of three or more
    consecutive numbers with the same prefix collapse; parts keep inventory order."""
    names = list(dict.fromkeys(names))
    pos = {n: i for i, n in enumerate(order or [])}
    parsed = []
    for n in names:
        m = re.match(r"^(.*?)(\d+)$", n)
        parsed.append((m.group(1), m.group(2)) if m else (n, None))
    keyed = sorted(range(len(names)), key=lambda i: (parsed[i][0], len(parsed[i][1] or ""),
                                                      int(parsed[i][1]) if parsed[i][1] else -1))
    runs, cur = [], []
    for i in keyed:
        p, num = parsed[i]
        if cur and num is not None and parsed[cur[-1]][1] is not None and parsed[cur[-1]][0] == p \
                and len(parsed[cur[-1]][1]) == len(num) and int(num) == int(parsed[cur[-1]][1]) + 1:
            cur.append(i)
        else:
            if cur:
                runs.append(cur)
            cur = [i]
    if cur:
        runs.append(cur)
    parts = []
    for r in runs:
        if len(r) >= 3:
            parts.append(([names[i] for i in r], f"{names[r[0]]}..{parsed[r[-1]][1]}"))
        else:
            parts += [([names[i]], names[i]) for i in r]
    parts.sort(key=lambda x: min(pos.get(n, 10 ** 6) for n in x[0]))
    text = [t for _, t in parts]
    if len(text) > limit:
        text = text[:limit] + [f"and {sum(len(x[0]) for x in parts[limit:])} more"]
    return ", ".join(text)


def short_devices(names, order=None, total=None):
    """For one-line actions: the names when there are few, else a count."""
    names = list(dict.fromkeys(names))
    if len(names) == 1:
        return names[0]
    if total and len(names) == total:
        return f"all {len(names)} devices"
    if len(names) <= 4:
        return f"{len(names)} devices ({collapse(names, order)})"
    return f"{len(names)} devices"


def _cap(xs):
    return [xs[0][:1].upper() + xs[0][1:]] + xs[1:] if xs else xs


def device_phrase(names, order=None):
    names = list(dict.fromkeys(names))
    if len(names) == 1:
        return names[0]
    return f"{len(names)} devices: {collapse(names, order)}"


def _plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


# ---------- analysis: summary, posture, controls (added to the JSON) ----------
def _check_meta(checks, cid):
    return checks.get(cid) or {}


def target_hint(rows):
    """The upgrade target for one Top action from the upgrade plan rows of its devices:
    'to 17.12.6: fixes all its CVEs'; '' when the rows name none."""
    if not rows:
        return ""
    targets = {r.get("upgrade_to") for r in rows}
    if None in targets:
        if any(r.get("fixed_per_cve") for r in rows):
            return "no single release proven to fix them all: see the upgrade plan"
        return ""
    if len(targets) > 1:
        return "target per device: see the upgrade plan"
    rest = sum(len(r.get("no_fixed_release") or []) for r in rows)
    return f"to {targets.pop()}: " + ("fixes all its CVEs" if not rest else
                                      "fixes the CVEs that have a fixed release; see the upgrade plan for the rest")


@functools.lru_cache(maxsize=1)
def _platform_settings():
    try:
        return yaml.safe_load(PLATFORMS_FILE.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):    # a missing file only loses the platform names
        return {}


def platform_name(d):
    """How the report names a device's software: its platform's label in settings/platforms.yaml
    (by_os: classic IOS is "Cisco IOS"), else its vendor."""
    pc = advisories.for_device(_platform_settings().get(d.get("platform")), d)
    return pc.get("label") or advisories.platform_label({**pc, "vendor": d.get("vendor")}, d)


def upgrade_actions(rep):
    """One action per (platform, running version): every CVE and end-of-support finding on those
    devices is cleared by one upgrade."""
    devs = {d["name"]: d for d in rep["devices"]}
    F, lowest = _field(rep), _bands(rep)[-1]
    groups = OrderedDict()

    def grp(dev_name, version):
        d = devs.get(dev_name, {})
        key = (d.get("platform"), version)
        if key not in groups:
            groups[key] = {"kind": "upgrade", "platform": d.get("platform"), "version": version,
                           "label_name": platform_name(d) if d else "software",
                           "devices": [], "cves": set(), "kev": set(), "eos": [], "soon": [],
                           "worst": lowest, "score": 0, "exposed": set()}
        return groups[key]

    for f in rep["findings"]:
        if f["type"] == "cve":
            for x in f["devices"]:
                g = grp(x["device"], x["version"])
                g["devices"].append(x["device"])
                g["cves"].add(f["id"])
                if f.get("kev"):
                    g["kev"].add(f["id"])
                if _band_order(x[F]) < _band_order(g["worst"]):
                    g["worst"] = x[F]
                g["score"] = max(g["score"], x["score"])
        elif f["type"] == "config" and f["id"] in LIFECYCLE_CHECKS:
            d = devs.get(f["device"], {})
            g = grp(f["device"], d.get("version"))
            g["devices"].append(f["device"])
            g["eos" if f["id"] == "LIFECYCLE-EOS" else "soon"].append(f["device"])
            if _band_order(f[F]) < _band_order(g["worst"]):
                g["worst"] = f[F]
            g["score"] = max(g["score"], f["score"])
    out = []
    plat_total = {}
    for d in rep["devices"]:
        plat_total[d.get("platform")] = plat_total.get(d.get("platform"), 0) + 1
    plan = {r["device"]: r for r in rep.get("upgrade_plan") or []}
    for g in groups.values():
        names = list(dict.fromkeys(g["devices"]))
        exposed = [n for n in names if devs.get(n, {}).get("internet_facing")]
        reasons = []
        # past end of security support: the parked LIFECYCLE-EOS check, or the scan's warning (one
        # date) or critical line (two dates: past the second); between the two dates, the end of
        # engineering support has passed and the security fixes end later
        sup = {n: (plan.get(n) or {}).get("end_of_security_support") for n in names}
        eos = set(g["eos"]) | {n for n, w in sup.items() if w and w.get("fixes_ended", True)}
        if eos:
            reasons.append("past end of security support" + ("" if len(eos) == len(names) else f" on {len(eos)}"))
        ending = {n: w for n, w in sup.items() if w and n not in eos}
        if ending:
            w = next(iter(ending.values()))
            reasons.append(f"past {w['label']}" + ("" if len(ending) == len(names) else f" on {len(ending)}")
                           + (f"; security fixes end {w['critical_end']}" if w.get("critical_end") else ""))
        if g["soon"]:
            reasons.append("end of security support within 12 months")
        if g["cves"]:
            reasons.append(_plural(len(g["cves"]), "CVE") + (f" ({len(g['kev'])} in CISA KEV)" if g["kev"] else ""))
        if exposed:
            reasons.append(f"{len(exposed)} internet-facing" if len(names) > 1 else "internet-facing")
        target = target_hint([plan[n] for n in names if n in plan]) if all(n in plan for n in names) else ""
        hint = f" ({target})" if target else " (fixed release: see the vendor advisory)"
        out.append({"kind": "upgrade", "key": f"upgrade:{g['platform']}:{g['version']}",
                    "action": f"Upgrade {g['label_name']} {g['version']} on "
                              f"{short_devices(names, list(devs), plat_total.get(g['platform']))}{hint}",
                    "reasons": _cap(reasons), F: g["worst"], "score": g["score"], "devices": names,
                    "internet_facing": len(exposed), "checks": [c for c in LIFECYCLE_CHECKS
                                                                if (c == "LIFECYCLE-EOS" and g["eos"])
                                                                or (c == "LIFECYCLE-SOON" and g["soon"])],
                    "cves": sorted(g["cves"]), "kev": sorted(g["kev"])})
    return out


def config_actions(rep, checks):
    devs = {d["name"]: d for d in rep["devices"]}
    F, lowest = _field(rep), _bands(rep)[-1]
    groups = OrderedDict()
    for f in rep["findings"]:
        if f["type"] == "cve" or f["id"] in LIFECYCLE_CHECKS:
            continue
        meta = _check_meta(checks, f["id"])
        theme = THEMES.get(f["id"]) or (L2_THEME if meta.get("plane") == "l2" else None)
        key = theme or f["id"]
        g = groups.setdefault(key, {"theme": theme, "checks": [], "devices": [], "exposed": set(),
                                    "worst": lowest, "score": 0, "type": f["type"]})
        for cid in [f["id"]] + [a["id"] for a in f.get("also") or []]:
            if cid not in g["checks"]:
                g["checks"].append(cid)
        if f.get("device"):
            g["devices"].append(f["device"])
            if f["inputs"]["publicly_exposed"]:
                g["exposed"].add(f["device"])
        if _band_order(f[F]) < _band_order(g["worst"]):
            g["worst"] = f[F]
        g["score"] = max(g["score"], f["score"])
    out = []
    for key, g in groups.items():
        names = list(dict.fromkeys(g["devices"]))
        where = f" on {short_devices(names, list(devs), len(devs))}" if names else ""
        if g["theme"]:
            action = f"{g['theme']}{where}"
            reasons = [f"checks {', '.join(g['checks'])}"]
        else:
            meta = _check_meta(checks, key)
            label = ACTION_LABELS.get(key) or f"Fix: {_first_sentence(meta.get('title', key), 120)}"
            action = f"{label}{where}"
            reasons = [f"check {key}"]
        if g["exposed"]:
            reasons.append(f"{len(g['exposed'])} internet-facing" if len(names) > 1 else "internet-facing")
        out.append({"kind": g["type"], "key": key, "action": action, "reasons": _cap(reasons),
                    F: g["worst"], "score": g["score"], "devices": names,
                    "internet_facing": len(g["exposed"]), "checks": g["checks"], "cves": [], "kev": []})
    return out


def actions(rep, checks):
    acts = upgrade_actions(rep) + config_actions(rep, checks)
    F = _field(rep)
    acts.sort(key=lambda a: (_band_order(a[F]), -a["score"], -a["internet_facing"], -len(a["devices"])))
    return acts


def posture(rep, checks):
    """Device x plane: fail and pass counts from devices[].results, plus the worst deadline of
    the open (not waived) findings in that cell. CVEs get their own column."""
    worst, F = {}, _field(rep)
    for f in rep["findings"]:
        if f["type"] == "config":
            plane = _check_meta(checks, f["id"]).get("plane") or f.get("plane")
            k = (f["device"], plane)
            if k not in worst or _band_order(f[F]) < _band_order(worst[k]):
                worst[k] = f[F]
        elif f["type"] == "cve":
            for x in f["devices"]:
                k = (x["device"], "cves")
                if k not in worst or _band_order(x[F]) < _band_order(worst[k]):
                    worst[k] = x[F]
    cve_count = {}
    for f in rep["findings"]:
        if f["type"] == "cve":
            for x in f["devices"]:
                cve_count[x["device"]] = cve_count.get(x["device"], 0) + 1
    rows, total = [], {p: {"fail": 0, "pass": 0, "worst": None} for p in PLANES + ("cves",)}
    for d in rep["devices"]:
        cells = {}
        for p in PLANES:
            rs = [r for r in d.get("results", []) if (_check_meta(checks, r["check"]).get("plane") or "") == p]
            c = {"fail": sum(r["status"] == "fail" for r in rs), "pass": sum(r["status"] == "pass" for r in rs),
                 "worst": worst.get((d["name"], p))}
            cells[p] = c
        cells["cves"] = {"fail": cve_count.get(d["name"], 0), "pass": 0, "worst": worst.get((d["name"], "cves"))}
        for p, c in cells.items():
            t = total[p]
            t["fail"] += c["fail"]
            t["pass"] += c["pass"]
            if c["worst"] and (t["worst"] is None or _band_order(c["worst"]) < _band_order(t["worst"])):
                t["worst"] = c["worst"]
        rows.append({"device": d["name"], "site": d.get("site"), "internet_facing": bool(d.get("internet_facing")),
                     "cells": cells})
    total["cves"]["fail"] = len({f["id"] for f in rep["findings"] if f["type"] == "cve"})
    return {"planes": list(PLANES) + ["cves"], "devices": rows, "total": total}


def check_status(rep):
    """Per check across all devices: fail devices, pass devices, n/a and not-visible devices."""
    st = OrderedDict()
    for d in rep["devices"]:
        for r in d.get("results", []):
            s = st.setdefault(r["check"], {"fail": [], "pass": [], "n/a": [], "not-visible": []})
            s[r["status"]].append(d["name"])
    return st


def _control_key(c):
    m = re.match(r"^([A-Z]{2})-(\d+)(?:\((\d+)\))?$", c)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (c, 0, 0)


def controls(rep, checks):
    """NIST SP 800-53r5 control and CISA ZTMM pillar -> checks failing and passing on this network.
    A check passes here when it passed on at least one device and failed on none."""
    st = check_status(rep)
    nist, zt = {}, {}
    for cid, s in st.items():
        meta = _check_meta(checks, cid)
        state = "fail" if s["fail"] else ("pass" if s["pass"] else None)
        if not state:
            continue
        for c in meta.get("controls", []):
            nist.setdefault(c, {"fail": [], "pass": []})[state].append(cid)
        if meta.get("zt_pillar"):
            zt.setdefault(meta["zt_pillar"], {"fail": [], "pass": []})[state].append(cid)
    nist = OrderedDict(sorted(nist.items(), key=lambda kv: _control_key(kv[0])))
    return {"nist_800_53r5": nist, "cisa_ztmm": dict(sorted(zt.items())),
            "note": "A mapping, not a compliance claim. CVE findings fall under SI-2 (flaw remediation) "
                    "and RA-5 (vulnerability monitoring and scanning)."}


def analysis(rep, checks):
    """The fields report.py adds to the JSON: summary, posture, controls."""
    acts = actions(rep, checks)
    F, lowest = _field(rep), _bands(rep)[-1]
    top = [a for a in acts if a[F] != lowest][:TOP_ACTIONS]
    if len(top) < 5:
        top += [a for a in acts if a[F] == lowest][:5 - len(top)]
    return {"summary": {"counts": rep["counts"], "counts_unique": _unique_counts(rep),
                        "hygiene": len(rep.get("hygiene") or []),
                        "accepted": len(rep.get("accepted_risk") or []),
                        "result_counts": rep.get("result_counts"), "devices": len(rep["devices"]),
                        "top_actions": top, "actions": acts},
            "posture": posture(rep, checks), "controls": controls(rep, checks)}


def _unique_counts(rep):
    """counts_unique (distinct problems), or the per device-check counts for a report made
    before the rollup existed."""
    return rep.get("counts_unique") or rep["counts"]


def _hygiene(rep, checks):
    """Advisory fails, one entry per check: (id, title, devices, example detail)."""
    order = [d["name"] for d in rep["devices"]]
    by = OrderedDict()
    for f in rep.get("hygiene") or []:
        g = by.setdefault(f["id"], {"id": f["id"], "title": f["title"], "devices": [],
                                    "detail": _clip(f.get("detail"), 140), "example_device": f.get("device")})
        if f.get("device"):
            g["devices"].append(f["device"])
    for g in by.values():
        g["device_text"] = device_phrase(g["devices"], order) if g["devices"] else ""
    return list(by.values())


def _hygiene_text(g):
    one = len(set(g["devices"])) == 1
    return (f"{g['id']}: {_first_sentence(g['title'], 100)} ({g['device_text'] or 'no device'})"
            + (f": {g['detail']}" if one and g["detail"] else ""))


def _summary_note(rep, hyg):
    """The one line under the deadline table: what the counts mean and what sits outside them."""
    txt = SCAN_COUNT_NOTE if _scan_only(rep) else ROLLUP_NOTE.format(n=sum(rep["counts"].values()))
    if hyg:
        txt += (f" {_plural(len(hyg), 'hygiene check')} also "
                f"{'fail' if len(hyg) > 1 else 'fails'}: listed under Hygiene notes, not counted here.")
    unc, off = len(rep.get("unconfirmed") or []), len(rep.get("not_affected") or [])
    by_ver = sum(r.get("count", 0) for r in rep.get("not_affected_by_version") or [])
    if unc or off or by_ver:
        txt += (f" Not counted here: {_plural(unc, 'unconfirmed CVE')} (their own section, with the commands "
                f"to check them) and {_plural(off, 'CVE')} ruled out as not affected (appendix)"
                + (f", plus {by_ver} device calls ruled out by version (appendix)." if by_ver else "."))
    acc = len(rep.get("accepted_risk") or [])
    if acc and _scan_only(rep):
        txt += f" {acc} accepted as risk: listed under Accepted risk with reason and expiry, not counted here."
    return txt


def _ensure(rep, checks):
    if not all(k in rep for k in ("summary", "posture", "controls")):
        rep = {**rep, **analysis(rep, checks)}
    return rep


# ---------- shared section data ----------
def _scope(rep):
    devs = rep["devices"]
    sites = list(dict.fromkeys(d.get("site") or "unassigned" for d in devs))
    kinds = {}
    for d in devs:
        kinds[d.get("kind") or "unknown"] = kinds.get(d.get("kind") or "unknown", 0) + 1
    snap = rep.get("snapshot") or {}
    cache = rep.get("advisory_cache") or {}
    ev = rep.get("events") or {}
    kind_txt = ", ".join(f"{v} {KIND_NAMES.get(k, (k, k))[v != 1]}" for k, v in kinds.items())
    items = [("Devices", f"{len(devs)} ({kind_txt}), "
                         f"{sum(bool(d.get('internet_facing')) for d in devs)} internet-facing"),
             ("Sites", ", ".join(sites))]
    if snap.get("commit"):
        items.append(("Snapshot", f"commit {snap['commit']}, {snap.get('date', '')[:16].replace('T', ' ')}"))
    else:
        items.append(("Snapshot", rep.get("repo", "")))
    fr = rep.get("snapshot_freshness")
    if fr:
        items.append(("Snapshot age", _snapshot_age(fr)))
    items.append(("Advisory cache", f"fetched {cache['fetched'][:10]}{_cache_age(cache)}, CISA KEV "
                  f"{cache.get('kev_version')}" if cache else "none (CVE matching skipped)"))
    items.append(("Event window", f"{ev.get('first', '')[:16]} to {ev.get('last', '')[:16]}, {ev.get('events')} events"
                  if ev else "no event files given"))
    for f in rep.get("fortigate_logs") or []:
        if f.get("configured"):
            items.append((f"IPS log {f['name']}", fortigate_log_text(f)))
    return items


def fortigate_log_text(f):
    """One FortiGate's IPS log for the scope table: the window network-snapshot kept and what in it
    matched, or why it has none."""
    entries = lambda n: f"{n} {'entry' if n == 1 else 'entries'}"  # noqa: E731
    if not f.get("tried"):
        return "never read: network-snapshot reads it over the REST API"
    span = f"{str(f.get('window_from'))[:16].replace('T', ' ')} to {str(f.get('window_to'))[:16].replace('T', ' ')} UTC"
    held = (f"{f.get('source')} log read by network-snapshot over the REST API, {span}: "
            f"{entries(f.get('rows') or 0)} read, {f.get('matched')} on a CVE a device here is affected by"
            if f.get("read_at") else "no entries")
    if f.get("error"):
        return f"network-snapshot's last read failed ({f['error'].get('text')}); {held}"
    return held


def _cache_age(cache):
    """' (N days old, ...)': how old the advisory data is and whether this run refreshed it."""
    if "age_days" not in cache:
        return ""
    if cache.get("refreshed"):
        return " (refreshed this run)"
    why = ("--offline" if cache.get("offline") else f"refresh failed: {cache['refresh_error']}"
           if cache.get("refresh_error") else None)
    return f" ({cache['age_days']} days old, not refreshed this run" + (f": {why}" if why else "") + ")"


_DECISION = {"fresh": "within", "kept": "older than", "refreshed": "refreshed this run, within",
             "refresh failed": "network-snapshot could not refresh it; older than"}


def _snapshot_age(fr):
    """Snapshot age line: the oldest saved output of the scanned devices against the network's limit."""
    limit = f"the limit of {freshness.limit_text(fr['max_age_hours'])}"
    age = freshness.age_text(fr)
    if fr.get("decision") == "refreshed" and fr.get("is_stale"):
        return f"{age}: refreshed this run, still older than {limit}"
    return f"{age}: {_DECISION.get(fr.get('decision'), 'checked against')} {limit}" + (
        " (kept by choice)" if fr.get("decision") == "kept" else "")


METHOD = ("Method: each finding is scored on four questions (publicly exposed, in CISA KEV, automatable, "
          "total control) and given the deadline from CISA BOD 26-04 Table 1. Read-only: built from snapshot "
          "files, no device was contacted.")


METHOD_PRIORITY = ("Method: each affected CVE gets a priority from fixed rules: P1 actively exploited (CISA KEV "
                   "or the vendor) and reachable from the internet, or targeted in your own logs; P2 actively "
                   "exploited inside, or internet-reachable with automatable total control; P3 any other "
                   "internet-reachable, or total control inside; P4 the rest. A 0-100 score orders findings "
                   "inside a priority, EPSS only breaks ties. Read-only: built from snapshot files, including "
                   "the FTD versions and FortiGate IPS logs network-snapshot read over their REST APIs; the "
                   "scan itself contacts no device.")


def _method(rep):
    return METHOD_PRIORITY if _field(rep) == "priority" else METHOD


def _band_title(b):
    if b in PRIORITY_TITLES:
        return PRIORITY_TITLES[b]
    if b == "upgrade":
        return "Next planned upgrade (CVEs) or next maintenance window (config)"
    return scoring.BANDS[b][2]


def _band_groups(rep, checks, band):
    """Config and event findings in one band grouped by check; CVEs listed one per CVE."""
    order = [d["name"] for d in rep["devices"]]
    groups = OrderedDict()
    cves = []
    F = _field(rep)
    for f in rep["findings"]:
        if f[F] != band:
            continue
        if f["type"] == "cve":
            cves.append(f)
            continue
        g = groups.setdefault(f["id"], {"id": f["id"], "type": f["type"], "title": f["title"],
                                        "why": f.get("why_it_matters", ""), "fix": f.get("fix", ""),
                                        "sources": f.get("sources", []), "findings": [],
                                        "validated": _check_meta(checks, f["id"]).get("validated"),
                                        "controls": _check_meta(checks, f["id"]).get("controls", [])})
        g["findings"].append(f)
    out = []
    for g in groups.values():
        fs = g["findings"]
        scores = [f["score"] for f in fs]
        names = [f["device"] for f in fs if f.get("device")]
        ex = fs[0]
        also = OrderedDict()
        for f in fs:
            for a in f.get("also") or []:
                also.setdefault(a["id"], {"title": a["title"], "devices": []})["devices"].append(a.get("device"))
        also_text = "; ".join(f"{cid} ({re.sub(r' [(].*[)]$', '', _first_sentence(v['title'], 90))}) on "
                              + (f"the same {_plural(len(set(names)), 'device')}" if set(v["devices"]) == set(names)
                                 and len(set(names)) > 1 else device_phrase([d for d in v["devices"] if d], order))
                              for cid, v in also.items())
        out.append({**g, "lo": min(scores), "hi": max(scores), "devices": names, "also_text": also_text,
                    "also_ids": list(also),
                    "device_text": device_phrase(names, order) if names else "",
                    "exposed": sorted({f["device"] for f in fs if f.get("device") and f["inputs"]["publicly_exposed"]}),
                    "example_device": ex.get("device"),
                    "example_detail": _clip(re.sub(r" Also: .*$", "", str(ex.get("detail") or "")), 200),
                    "example_evidence": mask(ex["evidence"][0]) if ex.get("evidence") and g["type"] != "event" else "",
                    # event findings: the log entries behind each (time, attack and ID, source, target, action)
                    "log_evidence": [{"cve": f.get("cve"), "lines": [mask(x) for x in f["evidence"][:LOG_LINES]],
                                      "more": max(len(f["evidence"]) - LOG_LINES, 0)}
                                     for f in fs if g["type"] == "event" and f.get("evidence")]})
    out.sort(key=lambda g: (-g["hi"], g["id"]))
    return out, cves


def _range(vals, fmt="{}"):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "n/a"
    lo, hi = min(vals), max(vals)
    return fmt.format(lo) if lo == hi else f"{fmt.format(lo)}-{fmt.format(hi)}"


def severity_fact(fs):
    """'severity High (Cisco PSIRT cisco-sa-x (SIR)), CVSS 7.7' for one or a bundle of CVE findings:
    the vendor's rating when it gives one, else the CVSS rating, with the CVSS score(s)."""
    sevs = [f.get("severity") or {} for f in fs]
    ratings = list(dict.fromkeys(s["rating"] for s in sevs if s.get("rating")))
    vendor = list(dict.fromkeys(s["source"] for s in sevs if s.get("basis") == "vendor"))
    cvss = f"CVSS {_range([(f.get('cvss') or {}).get('score') for f in fs])}"
    if not ratings:
        return cvss
    src = f" ({vendor[0]})" if len(vendor) == 1 and len(fs) == 1 else " (vendor rating)" if vendor else " (from CVSS)"
    return f"severity {'/'.join(ratings)}{src}, {cvss}"


def disagreement_texts(f, order=None):
    """Where the advisory sources disagree for one CVE finding, one line each."""
    out = []
    for d in f.get("disagreements") or []:
        on = f" (on {device_phrase(d['devices'], order)})" if d.get("devices") else ""
        out.append(mask(f"{d['about']}: {d['text']}{on}", prose=True))
    return out


def first_fixed_texts(devices):
    """'hq-core-sw-01 (17.9.4): 17.9.5, 17.12.4' per device whose first fixed releases Cisco gave."""
    return [f"{x['device']} ({x.get('version')}): {', '.join(x['first_fixed'])}" for x in devices
            if x.get("first_fixed")]


def cve_lines(cves, band, order, field="deadline"):
    """CVEs in one band, merged when they share title, devices and advisory (one vendor bundle).
    field: the band field on each device entry ('deadline' or 'priority')."""
    groups = OrderedDict()
    for f in cves:
        ref = next((r for r in f.get("refs") or [] if str(r).startswith("https://")), "")
        key = (f.get("title"), tuple(sorted(x["device"] for x in f["devices"])), ref)
        groups.setdefault(key, []).append(f)
    out = []
    for (title, _, ref), fs in groups.items():
        f0 = fs[0]
        names = [x["device"] for x in f0["devices"]]
        at = [x["device"] for x in f0["devices"] if x[field] == band]
        epss = [(f.get("epss") or {}).get("epss") for f in fs]
        epss = [e for e in epss if e is not None]
        facts = [f"score {_range([f['score'] for f in fs])}", severity_fact(fs),
                 f"EPSS {max(epss):.3f}" if len(epss) == 1 else (f"EPSS up to {max(epss):.3f}" if epss else "EPSS n/a"),
                 ("in CISA KEV" if all(f.get("kev") for f in fs) else
                  "some in CISA KEV" if any(f.get("kev") for f in fs) else "not in KEV")]
        if any(f.get("attacks_seen") for f in fs):
            facts.append("attempts seen in your events")
        devices = device_phrase(names, order)
        if at and len(at) < len(names):
            devices += (f"; {band} on {collapse(at, order)}, lower on the rest" if field == "priority" else
                        f"; at this deadline on {collapse(at, order)}, later on the rest")
        top = f0["devices"][0]
        lk = f0.get("links") or {}
        out.append({"ids": [f["id"] for f in fs], "title": _clip(title, 110).rstrip(". "), "facts": ", ".join(facts),
                    "devices": devices, "exposure": _clip((top.get("why") or {}).get("publicly_exposed", ""), 120),
                    "exposure_device": top["device"] if len(names) > 1 else "",
                    "rule": f"{top['priority']}: {_rule_text(top)}" if top.get("rule") else "",
                    "ref": lk.get("advisory") or ref,
                    "cve_links": [(f["id"], (f.get("links") or {}).get("cve")) for f in fs],
                    "proof": [(x["device"], x["proof"]) for x in f0["devices"] if x.get("proof")],
                    "disagree": list(dict.fromkeys(t for f in fs for t in disagreement_texts(f, order))),
                    "first_fixed": first_fixed_texts(f0["devices"])})
    return out


# ---------- calls: proof, unconfirmed, not affected ----------
CALL_INTRO = {
    "unconfirmed": "These CVEs match the software version, but no call is proven yet. Each says why and what "
                   "closes it. Ranked by the priority each would have if confirmed: run the check commands on "
                   "the device (or add them to the snapshot) to settle them. A lead is what the reasoning "
                   "suggests, never the call.",
    "not_affected": "Version matches ruled out: the vulnerable condition is off in the config. Each shows the "
                    "lines that decided it. A feature the saved output cannot show is never taken as off.",
}


CALL_HEADS = {"unconfirmed": "Unconfirmed", "not_affected": "Appendix: not affected"}
NO_CHECK = "no check command for this platform yet: compare the device with the vulnerable products section " \
           "of the vendor advisory"


def proof_text(p):
    """One line of proof: the version line that matched and the condition that decided the call
    (masked: both come from device output), with a warning when the condition is a keyword match."""
    kw = " (feature named in the CVE text, not yet mapped from the advisory)" \
        if str(p.get("basis", "")).startswith("feature named") else ""
    return mask(f"{p.get('version') or 'version not read'}; {p.get('condition', '')}{kw}")


def call_items(rep, section):
    """Per CVE in rep[section] ('unconfirmed' or 'not_affected'): what the report prints."""
    order = [d["name"] for d in rep["devices"]]
    out = []
    for f in rep.get(section) or []:
        top = f["devices"][0]
        lk = f.get("links") or {}
        out.append({"id": f["id"], "title": _clip(f.get("title"), 110).rstrip(". "),
                    "devices": device_phrase([x["device"] for x in f["devices"]], order),
                    "band": f[_field(rep)], "score": f["score"], "kev": bool(f.get("kev")),
                    "rule": _rule_text(f),
                    "per_device": [(x["device"], x["proof"]) for x in f["devices"]],
                    "why": [t for x in f["devices"] for t in why_unconfirmed(x)],
                    "conditions": _clip(top.get("conditions"), 300), "workaround": _clip(top.get("workaround"), 300),
                    "check": list(dict.fromkeys(c for x in f["devices"] for c in x.get("check_commands") or [])),
                    "cve_link": lk.get("cve"), "advisory": lk.get("advisory"), "severity": severity_fact([f]),
                    "disagree": disagreement_texts(f, order), "first_fixed": first_fixed_texts(f["devices"])})
    return out


def why_unconfirmed(x):
    """The lines under an unconfirmed call on one device: its reason with what closes it, and its
    lead with what the lead rests on (a lead is never the call). [] when the entry carries neither."""
    out, why = [], x.get("reason") or {}
    if why:
        out.append(mask(f"{x['device']}: why unconfirmed: {why['text']}. Closes it: {why['closes']}"))
    if x.get("lead") or x.get("lead_reasoning"):
        looks = f"looks {x['lead']}" if x.get("lead") else "no call suggested"
        basis = f" ({x['lead_basis']})" if x.get("lead_basis") else ""
        out.append(mask(f"{x['device']}: lead{basis}: {looks}"
                        + (f": {_clip(x['lead_reasoning'], 400)}" if x.get("lead_reasoning") else "")))
    return out


FIRST_FIXED = "First fixed (Cisco Software Checker)"


def _md_extra(x, indent="  "):
    """The source disagreements and first fixed releases under one CVE line."""
    return ([f"{indent}- Sources disagree on {t}" for t in x.get("disagree") or []]
            + ([f"{indent}- {FIRST_FIXED}: " + "; ".join(x["first_fixed"])] if x.get("first_fixed") else []))


def _html_extra(x):
    return "".join(f"<li>Sources disagree on {_e(t)}</li>" for t in x.get("disagree") or []) + \
        (f"<li>{FIRST_FIXED}: {_e('; '.join(x['first_fixed']))}</li>" if x.get("first_fixed") else "")


def _md_link(text, url):
    return f"[{text}]({url})" if str(url or "").startswith("https://") else text


def _md_links(cve, advisory):
    return f"{_md_link('CVE record', cve)}, {_md_link('vendor advisory', advisory)}"


def _md_proof(dev, p, indent="  "):
    lines = ", ".join(f"`{mask(x)}`" for x in p.get("lines") or [])
    return f"{indent}- {dev}: {proof_text(p)}" + (f". Config: {lines}" if lines else "")


APPENDIX_INTRO = ("Every CVE the scan considered and ruled out, each with its proof, so you can answer \"why "
                  "didn't it flag CVE-X?\": first the version matches whose condition is off in the config, then, "
                  "per device, the CVEs whose affected ranges leave the running version out.")
BY_CONDITION_HEAD = "Ruled out by the condition"
BY_VERSION_HEAD = "Ruled out by version"
BY_VERSION_INTRO = ("The advisory data lists these CVEs for the device's platform, but its running version is "
                    "outside every affected range. The proof is the device's version line and, per CVE, the "
                    "affected ranges and the data that decided (the JSON report, not_affected_by_version, has "
                    "every entry; the HTML report lists them per device).")


def by_version_items(rep):
    """Per device in rep['not_affected_by_version'], in inventory order: what the report prints."""
    order = {d["name"]: i for i, d in enumerate(rep.get("devices") or [])}
    rows = sorted(rep.get("not_affected_by_version") or [], key=lambda r: order.get(r["device"], len(order)))
    return [{"device": r["device"], "version": r.get("version"), "count": r.get("count", len(r["cves"])),
             "evidence": mask(r.get("version_evidence") or f"version {r.get('version')}"), "cves": r["cves"]}
            for r in rows if r.get("cves")]


def _appendix_head(items, by_version):
    """'Appendix: not affected (4 CVEs by condition, 26 device calls by version)': the two lists
    count different things, so each keeps its own unit, as in the summary note."""
    n = sum(x["count"] for x in by_version)
    count = f"{len(items)}" if not n else \
        f"{_plural(len(items), 'CVE')} by condition, {_plural(n, 'device call')} by version"
    return f"{CALL_HEADS['not_affected']} ({count})"


def _by_version_head(items):
    n = sum(x["count"] for x in items)
    return f"{BY_VERSION_HEAD} ({_plural(n, 'CVE')} on {_plural(len(items), 'device')})"


def _md_by_version(items):
    """Markdown: one line per device with its version proof, the count and the CVE IDs."""
    if not items:
        return []
    L = [f"### {_by_version_head(items)}\n", BY_VERSION_INTRO + "\n"]
    L += [f"- **{x['device']}** ({x['evidence']}): {x['count']} not affected: "
          + ", ".join(c["id"] for c in x["cves"]) for x in items]
    return L + [""]


def _html_by_version(items):
    """HTML: one collapsed block per device, a compact table of CVE, affected ranges and source."""
    if not items:
        return []
    H = [f"<h3>{_e(_by_version_head(items))}</h3><p class=\"muted\">{_e(BY_VERSION_INTRO)}</p>"]
    for x in items:
        rows = "".join(f"<tr><td>{_alink(c['id'], (c.get('links') or {}).get('cve'))}</td><td>{_e(c['affected'])}"
                       f"</td><td>{_e(c['ruled_out_by'])}</td></tr>" for c in x["cves"])
        H.append(f"<details><summary><strong>{_e(x['device'])}</strong>: {x['count']} not affected "
                 f"({_e(x['evidence'])})</summary><table><tr><th>CVE</th><th>Affected ranges</th>"
                 f"<th>Decided by</th></tr>{rows}</table></details>")
    return H


def _md_calls(rep, section):
    """The Unconfirmed section or the not-affected appendix, in markdown."""
    items = call_items(rep, section)
    by_version = by_version_items(rep) if section == "not_affected" else []
    if not items and not by_version:
        return []
    if section == "not_affected":
        L = [f"## {_appendix_head(items, by_version)}\n", APPENDIX_INTRO + "\n"]
        if items:
            L += [f"### {BY_CONDITION_HEAD} ({len(items)})\n", CALL_INTRO[section] + "\n"]
    else:
        L = [f"## {CALL_HEADS[section]} ({len(items)})\n", CALL_INTRO[section] + "\n"]
    for x in items:
        links = _md_links(x["cve_link"], x["advisory"])
        if section == "unconfirmed":
            L.append(f"- **{x['id']}**: {x['title']}. Devices: {x['devices']}. If confirmed: "
                     f"{SHORT[x['band']]} (score {x['score']}, {x['severity']}{', in CISA KEV' if x['kev'] else ''})"
                     + (f", because {x['rule']}" if x["rule"] else "") + f". {links}.")
            L += [_md_proof(d, p) for d, p in x["per_device"]]
            L += [f"  - {t}" for t in x["why"]]
            L += [f"  - Vendor condition: {x['conditions']}", f"  - Workaround: {x['workaround']}",
                  "  - Check: " + (", ".join(f"`{c}`" for c in x["check"]) or NO_CHECK)]
            L += _md_extra(x)
        else:
            L.append(f"- **{x['id']}**: {x['title']}. {links}.")
            L += [_md_proof(d, p) for d, p in x["per_device"]]
            L += _md_extra(x)
    return L + [""] + _md_by_version(by_version)


def _html_proof(dev, p):
    lines = " ".join(f"<code>{_e(mask(x))}</code>" for x in p.get("lines") or [])
    return f"<li>{_e(dev)}: {_e(proof_text(p))}" + (f". Config: {lines}" if lines else "") + "</li>"


def _html_calls(rep, section):
    """The Unconfirmed section or the not-affected appendix, in HTML."""
    items = call_items(rep, section)
    by_version = by_version_items(rep) if section == "not_affected" else []
    if not items and not by_version:
        return []
    unc = section == "unconfirmed"
    if unc:
        H = [f"<h2>{CALL_HEADS[section]} ({len(items)})</h2><p class=\"muted\">{_e(CALL_INTRO[section])}</p>"]
    else:
        H = [f"<h2>{_e(_appendix_head(items, by_version))}</h2><p class=\"muted\">{_e(APPENDIX_INTRO)}</p>"]
        if items:
            H.append(f"<h3>{BY_CONDITION_HEAD} ({len(items)})</h3><p class=\"muted\">{_e(CALL_INTRO[section])}</p>")
    for x in items:
        tag = (f" <span class=\"tag {_CLS[x['band']]}\">if confirmed: {_e(SHORT[x['band']])}</span>"
               if unc else "")
        H.append(f"<details{' open' if unc else ''}><summary><strong>{_e(x['id'])}</strong>: {_e(x['title'])}{tag}"
                 f"</summary><div><ul><li>Links: {_alink('CVE record', x['cve_link'])}, "
                 f"{_alink('vendor advisory', x['advisory'])}</li><li>Severity: {_e(x['severity'])}</li>")
        H += [_html_proof(d, p) for d, p in x["per_device"]]
        if unc:
            H += [f"<li>{_e(t)}</li>" for t in x["why"]]
            H.append(f"<li>Vendor condition: {_e(x['conditions'])}</li><li>Workaround: {_e(x['workaround'])}</li>"
                     "<li>Check: " + (" ".join(f"<code>{_e(c)}</code>" for c in x["check"]) or _e(NO_CHECK))
                     + "</li>")
        H.append(_html_extra(x))
        H.append("</ul></div></details>")
    return H + _html_by_version(by_version)


# ---------- upgrade plan: one target per device ----------
UPGRADE_INTRO = ("One release per device that fixes every affected CVE on it, chosen from the fixed releases the "
                 "advisory data names and never older than the running release. A release train that still receives "
                 "security fixes is chosen over one that does not. Under each: the fixed releases per CVE it rests "
                 "on (the earliest on each train), and the workaround of any CVE with no fixed release in the data. "
                 "Unconfirmed CVEs are not counted.")


def _explain_no_target(r):
    """Fallback explanation when a report row has no upgrade_to and no precomputed no_target_reason."""
    fixed = r.get("fixed_per_cve") or {}
    by_train = {}
    for rs in fixed.values():
        for rel in rs:
            tr = versions.train(rel)
            if tr not in by_train or versions.cmp(rel, by_train[tr]) > 0:
                by_train[tr] = rel
    parts = []
    for tr in sorted(by_train):
        cand = by_train[tr]
        unclear = sorted(c for c, rs in fixed.items() if not versions.clears(cand, rs))
        if unclear:
            parts.append(f"{cand} is not proven to clear {', '.join(unclear)}")
    if not parts:
        return "no single release in the advisory data fixes them all: see the fixed releases per CVE"
    trains = ", ".join(".".join(map(str, tr)) for tr in sorted(by_train))
    return (f"no single named release can be proven to clear every CVE "
            f"(fixes span trains {trains}: {'; '.join(parts)}); see the fixed releases per CVE")


def _upgrade_headline(r):
    n, rest = r["cves"], len(r.get("no_fixed_release") or [])
    t = r.get("upgrade_to")
    if t:
        head = (f"upgrade to {t}: fixes {'all' if n > 1 else 'its'} {_plural(n, 'affected CVE')}" if not rest else
                f"upgrade to {t}: fixes {r['clears']} of {n} affected CVEs; the advisory data names no fixed "
                f"release for the other {rest}")
        if r.get("upgrade_to_past_support"):
            head += " (its train no longer receives security fixes either: no supported release in the data fixes them all)"
        also = [o for o in r.get("upgrade_options") or [] if o != t]
        return head + (f". Also fixes them all: {', '.join(also)}" if also else "")
    if rest == n:
        return f"no fixed release in the advisory data: check {r.get('check_fixed_release') or 'the vendor advisory'}"
    if r.get("no_target_reason"):
        return f"{r['no_target_reason']}; see the fixed releases per CVE"
    return _explain_no_target(r)


def support_level(w):
    """How the end-of-support line is headed: 'Critical' after the end of security fixes of a
    two-date note (FortiOS: end of support), else 'Warning'."""
    return "Critical" if (w or {}).get("level") == "critical" else "Warning"


def upgrade_items(rep):
    """Per device in the upgrade plan, then per device past end of security support with no affected
    CVE: what the report prints."""
    rows = rep.get("upgrade_plan") or []
    out = []
    for r in rows:
        if "upgrade_to" not in r:          # a report from before upgrade targets
            continue
        eos = r.get("end_of_security_support")
        out.append({"device": r["device"], "version": r["version"], "headline": _upgrade_headline(r),
                    "warning": eos["line"] if eos else "", "level": support_level(eos),
                    "path": (r.get("upgrade_path") or {}).get("line") or "",
                    "fixed": [f"{c}: {', '.join(rs)}" for c, rs in (r.get("fixed_per_cve") or {}).items()],
                    "no_fix": [(x["cve"], _clip(x.get("workaround") or "see the workarounds section of the advisory", 300),
                                x.get("advisory")) for x in r.get("no_fixed_release") or []]})
    planned = {r["device"] for r in rows}
    for w in rep.get("end_of_security_support") or []:
        if w["device"] not in planned:
            out.append({"device": w["device"], "version": w["version"], "headline": "no affected CVE found",
                        "warning": w["line"], "level": support_level(w), "path": "", "fixed": [], "no_fix": []})
    return out


def _md_upgrade(rep):
    items = upgrade_items(rep)
    if not items:
        return []
    L = [f"## Upgrade plan ({len(items)})\n", UPGRADE_INTRO + "\n"]
    for x in items:
        L.append(f"- **{x['device']}** ({x['version']}): {x['headline']}.")
        if x["warning"]:
            L.append(f"  - {x['level']}: {x['warning']}.")
        if x["fixed"]:
            L.append("  - Fixed in, per CVE: " + "; ".join(x["fixed"]))
        if x["path"]:
            L.append(f"  - {x['path']}.")
        L += [f"  - No fixed release for {_md_link(c, u)}. Workaround: {w}" for c, w, u in x["no_fix"]]
    return L + [""]


def _html_upgrade(rep):
    items = upgrade_items(rep)
    if not items:
        return []
    H = [f"<h2>Upgrade plan ({len(items)})</h2><p class=\"muted\">{_e(UPGRADE_INTRO)}</p><ul class=\"tight\">"]
    for x in items:
        sub = ([f"<li><strong>{x['level']}:</strong> {_e(x['warning'])}.</li>"] if x["warning"] else []) + \
            ([f"<li>Fixed in, per CVE: {_e('; '.join(x['fixed']))}</li>"] if x["fixed"] else []) + \
            ([f"<li>{_e(x['path'])}.</li>"] if x["path"] else []) + \
            [f"<li>No fixed release for {_alink(c, u)}. Workaround: {_e(w)}</li>" for c, w, u in x["no_fix"]]
        H.append(f"<li><strong>{_e(x['device'])}</strong> ({_e(x['version'])}): {_e(x['headline'])}."
                 + (f"<ul>{''.join(sub)}</ul>" if sub else "") + "</li>")
    H.append("</ul>")
    return H


# ---------- untagged devices (asset criticality, exposure) ----------
UNTAGGED_INTRO = ("Devices without an asset criticality or exposure tag in the inventory. Criticality is how "
                  "much the business depends on a device: essential (it stops or is badly hurt without it), "
                  "support (it carries on without it for a while) or minimal (little depends on it). It moves "
                  "a priority by at most one level (essential up, minimal down; an actively exploited, "
                  "internet-reachable P1 is never dropped); untagged devices are not adjusted. Suggestions "
                  "show the evidence they rest on; where there is none, the question to answer. Nothing is "
                  "written to the inventory until you approve a tag, then:")
TAG_COMMAND = "vulnscan.py tag --device NAME [--criticality essential|support|minimal] [--exposure public|internal]"
EVIDENCE_LINES = 4


def untagged_items(rep):
    """Per untagged device: what the report prints (the missing tags, each suggestion with its
    evidence masked, or the question), and the tag command for the suggested values."""
    out = []
    for u in rep.get("untagged") or []:
        parts, cmd = [], []
        for tag in u["missing"]:
            s = u["suggest"][tag]
            if s.get("value"):
                ev = [mask(x) for x in (s.get("evidence") or [])[:EVIDENCE_LINES]]
                parts.append({"tag": tag, "value": s["value"], "why": s.get("why", ""), "evidence": ev})
                cmd.append(f"--{tag} {s['value']}")
            else:
                parts.append({"tag": tag, "value": None, "ask": s["ask"]})
        out.append({"device": u["device"], "site": u.get("site"), "missing": u["missing"], "parts": parts,
                    "command": f"vulnscan.py tag --device {u['device']} {' '.join(cmd)}" if cmd else ""})
    return out


LAB_HEAD = "Lab-tested platforms"


def lab_tested_lines(rep):
    """The lab-tested section as plain sentences (issue #60): where the model's calls are proven,
    which platforms of this run are not and what that means for their calls, and how to report a
    wrong call. [] for a report without it (the parked config check)."""
    lt = rep.get("lab_tested")
    if not lt:
        return []
    out = ["The model's calls are lab-tested on: " + (", ".join(lt["platforms"]) or "no platform yet") + "."]
    if lt["not_lab_tested"]:
        out.append("Not lab-tested yet, in this run: " + "; ".join(
            f"{x['platform']} ({', '.join(x['devices'])})" for x in lt["not_lab_tested"]) + ". The model judges "
            "these too: an affected call stands, a not-affected call is held under Unconfirmed with its proof and "
            f"the lead 'looks not affected' ({lt['held']} held this run).")
    out.append("If a call looks wrong on any platform, report it: " + lt["report_wrong_call"] + ".")
    return out


def _md_lab_tested(rep):
    lines = lab_tested_lines(rep)
    return [f"## {LAB_HEAD}\n"] + [f"- {mask(t)}" for t in lines] + [""] if lines else []


def _html_lab_tested(rep):
    lines = lab_tested_lines(rep)
    return [f"<h2>{LAB_HEAD}</h2><ul>" + "".join(f"<li>{_e(mask(t))}</li>" for t in lines) + "</ul>"] if lines else []


def _md_untagged(rep):
    if "untagged" not in rep:          # a report from before tags (or the parked seccheck.py)
        return []
    items = untagged_items(rep)
    L = [f"## Untagged devices ({len(items)})\n"]
    if not items:
        return L + ["Every device has a criticality and an exposure tag in the inventory.\n"]
    L.append(f"{UNTAGGED_INTRO} `{TAG_COMMAND} --write` (without `--write` it only shows the change).\n")
    for x in items:
        bits = []
        for p in x["parts"]:
            if p["value"]:
                ev = ", ".join(f"`{e}`" for e in p["evidence"])
                bits.append(f"suggested {p['tag']}: {p['value']} ({p['why']}" + (f"; evidence: {ev}" if ev else "") + ")")
            else:
                bits.append(f"{p['tag']}: ask: {p['ask'].rstrip('.')}")
        L.append(f"- **{x['device']}** ({x['site']}): no {' or '.join(x['missing'])} tag. " + "; ".join(bits)
                 + (f". If approved: `{x['command']} --write`" if x["command"] else ""))
    return L + [""]


def _html_untagged(rep):
    if "untagged" not in rep:
        return []
    items = untagged_items(rep)
    H = [f"<h2>Untagged devices ({len(items)})</h2>"]
    if not items:
        return H + ["<p class=\"muted\">Every device has a criticality and an exposure tag in the inventory.</p>"]
    H.append(f"<p class=\"muted\">{_e(UNTAGGED_INTRO)} <code>{_e(TAG_COMMAND)} --write</code> (without "
             "<code>--write</code> it only shows the change).</p><ul class=\"tight\">")
    for x in items:
        lis = []
        for p in x["parts"]:
            if p["value"]:
                ev = " ".join(f"<code>{_e(e)}</code>" for e in p["evidence"])
                lis.append(f"<li>Suggested {_e(p['tag'])}: <strong>{_e(p['value'])}</strong> ({_e(p['why'])})"
                           + (f". Evidence: {ev}" if ev else "") + "</li>")
            else:
                lis.append(f"<li>{_e(p['tag'].capitalize())}: ask. {_e(p['ask'])}</li>")
        if x["command"]:
            lis.append(f"<li>If approved: <code>{_e(x['command'])} --write</code></li>")
        H.append(f"<li><strong>{_e(x['device'])}</strong> ({_e(x['site'])}): no {_e(' or '.join(x['missing']))} "
                 f"tag<ul>{''.join(lis)}</ul></li>")
    return H + ["</ul>"]


# ---------- coverage gaps (top of the report) and ways to improve the scan (its end) ----------
COVERAGE_INTRO = "What this run could not get, each with the change that closes it next time."
TIPS_HEAD = "Ways to improve this scan"
TIPS_INTRO = "Optional keys that make the next run better. The scan works without them."
PROPOSAL_INTRO = ("Show commands that would settle an unconfirmed condition. Nothing is changed until you approve "
                  "one; then run its command with --write (without --write it only shows the change) and take a "
                  "new snapshot.")
_SINCE_CLS = {"new": "g-new", "still open": "g-open", "fixed": "g-fixed"}


def coverage_items(rep):
    """What the report prints for the coverage gaps: None for a report without them (made before
    issue #25, or by the parked seccheck.py)."""
    cov = rep.get("coverage")
    if cov is None:
        return None
    order = [d["name"] for d in rep["devices"]]

    def item(g):
        return {"since": g.get("since", "new"), "label": KIND_LABEL.get(g["kind"], g["kind"]),
                "where": device_phrase(g["devices"], order) if g.get("devices") else "all devices",
                "what": _cap([mask(str(g.get("what", ""))).rstrip(".")])[0], "fix": mask(str(g.get("fix", ""))).rstrip("."),
                "cves": g.get("cves") or [], "carried": g.get("carried"), "first_seen": g.get("first_seen")}
    c = cov.get("counts") or {}
    prev = cov.get("previous_run")
    compare = (f"Compared with the run of {prev[:16].replace('T', ' ')}: {c.get('new', 0)} new, "
               f"{c.get('still_open', 0)} still open, {c.get('fixed', 0)} fixed." if prev else
               "No earlier run in the history: every gap is new.")
    props = [{**p, "settles": f"{' / '.join(p['features'])} on {device_phrase(p['devices'], order)}"
              + (f" ({', '.join(p['cves'])})" if p["cves"] else "")} for p in cov.get("proposals") or []]
    return {"gaps": [item(g) for g in cov.get("gaps") or []], "fixed": [item(g) for g in cov.get("fixed") or []],
            "compare": compare, "history": cov.get("history"), "proposals": props}


def _changes_lines(rep):
    """The changed-since-the-last-run lines, or None for a report without them."""
    ch = rep.get("changes")
    return [mask(str(x), prose=True) for x in ch.get("lines") or []] if ch else None


def _md_changes(rep):
    lines = _changes_lines(rep)
    if lines is None:
        return []
    head, rest = (lines[0], lines[1:]) if len(lines) > 1 else (lines[0], [])
    return ["## Changed since the last run\n", head + "\n"] + [f"- {x}" for x in rest] + ([""] if rest else [])


def _html_changes(rep):
    lines = _changes_lines(rep)
    if lines is None:
        return []
    H = ["<h2>Changed since the last run</h2>", f"<p>{_e(lines[0])}</p>"]
    if len(lines) > 1:
        H.append("<ul class=\"tight\">" + "".join(f"<li>{_e(x)}</li>" for x in lines[1:]) + "</ul>")
    return H


def _md_tips(rep):
    tips = rep.get("setup_tips") or []
    if not tips:
        return []
    return [f"## {TIPS_HEAD} ({len(tips)})\n", TIPS_INTRO + "\n"] + [f"- {tip_text(t)}" for t in tips] + [""]


def tip_text(t):
    """One tip in words: what the key adds, then how to set it up."""
    return f"{t['text'].rstrip('.')}. {t.get('fix', '')}".rstrip()


def _html_tips(rep):
    tips = rep.get("setup_tips") or []
    if not tips:
        return []
    return [f"<h2>{TIPS_HEAD} ({len(tips)})</h2><p class=\"muted\">{_e(TIPS_INTRO)}</p><ul class=\"tight\">"
            + "".join(f"<li>{_e(t['text'])} {_e(t.get('fix', ''))}</li>" for t in tips) + "</ul>"]


def _md_gaps(rep):
    L = []
    cv = coverage_items(rep)
    if cv is None:
        return L
    L.append(f"## Coverage gaps ({len(cv['gaps'])})\n")
    L.append(f"{COVERAGE_INTRO} {cv['compare']}\n" if cv["gaps"] or cv["fixed"] else
             f"The run got everything it needed. {cv['compare']}\n")
    for x in cv["gaps"]:
        L.append(f"- **{x['since']}**, {x['where']}: {x['label']}. {x['what']}. Fix: {x['fix']}."
                 + (f" Left unconfirmed: {', '.join(x['cves'])}." if x["cves"] else "")
                 + (f" ({x['carried']}.)" if x["carried"] else ""))
    if cv["fixed"]:
        L.append("\nFixed since the last run:\n")
        L += [f"- {x['where']}: {x['label']}. {x['what']}." for x in cv["fixed"]]
    L.append("")
    if cv["proposals"]:
        L.append(f"### Proposed snapshot profile changes ({len(cv['proposals'])})\n")
        L.append(PROPOSAL_INTRO + "\n")
        L += [f"- `{p['platform']}`: add `{p['command']}`, settles {p['settles']}. Show the change: `{p['show']}`. "
              f"Once approved: `{p['apply']}`" for p in cv["proposals"]]
        L.append("")
    return L


def _html_gaps(rep):
    H = []
    cv = coverage_items(rep)
    if cv is None:
        return H
    H.append(f"<h2>Coverage gaps ({len(cv['gaps'])})</h2>")
    H.append(f"<p class=\"muted\">{_e(COVERAGE_INTRO if cv['gaps'] or cv['fixed'] else 'The run got everything it needed.')} "
             f"{_e(cv['compare'])}</p>")
    if cv["gaps"]:
        H.append("<ul class=\"tight\">")
        for x in cv["gaps"]:
            H.append(f"<li><span class=\"tag {_SINCE_CLS.get(x['since'], 'g-open')}\">{_e(x['since'])}</span>"
                     f"<strong>{_e(x['where'])}</strong>: {_e(x['label'])}. {_e(x['what'])}. "
                     f"<strong>Fix:</strong> {_e(x['fix'])}."
                     + (f" Left unconfirmed: {_e(', '.join(x['cves']))}." if x["cves"] else "")
                     + (f" <span class=\"muted\">({_e(x['carried'])}.)</span>" if x["carried"] else "") + "</li>")
        H.append("</ul>")
    if cv["fixed"]:
        H.append("<p>Fixed since the last run:</p><ul class=\"tight\">"
                 + "".join(f"<li><span class=\"tag g-fixed\">fixed</span>{_e(x['where'])}: {_e(x['label'])}. "
                           f"{_e(x['what'])}.</li>" for x in cv["fixed"]) + "</ul>")
    if cv["proposals"]:
        H.append(f"<h3>Proposed snapshot profile changes ({len(cv['proposals'])})</h3>"
                 f"<p class=\"muted\">{_e(PROPOSAL_INTRO)}</p><ul class=\"tight\">")
        H += [f"<li><code>{_e(p['platform'])}</code>: add <code>{_e(p['command'])}</code>, settles "
              f"{_e(p['settles'])}.<ul><li>Show the change: <code>{_e(p['show'])}</code></li>"
              f"<li>Once approved: <code>{_e(p['apply'])}</code></li></ul></li>" for p in cv["proposals"]]
        H.append("</ul>")
    return H


# ---------- missing output (issue #66) ----------
MISSING_DECISION = {
    "asked": "The scan asked whether to run these read-only commands now; nothing has run yet.",
    "ran": "The user said yes: network-snapshot's read-only runner ran them and saved the output with the snapshot.",
    "declined": "The user said no: nothing ran, and these calls stay unconfirmed.",
    "not run: unattended run": "A scheduled run never runs a command on a device: run the scan interactively to be "
                               "asked.",
    "not asked again": "Answered earlier in this run: not asked again.",
    "none": "Nothing to run."}


def missing_items(rep):
    """The missing_output section as plain parts: {intro, commands: [text], refused, ran: [text], offers}, or
    None when the run has none."""
    mo = rep.get("missing_output")
    if not mo:
        return None
    ran, lines = mo.get("ran") or {}, []
    for d, rows in sorted((ran.get("saved") or {}).items()):
        lines.append(f"{d}: saved {', '.join(repr(r['command']) for r in rows)}")
    for d, cs in sorted((ran.get("rejected") or {}).items()):
        lines.append(f"{d}: rejected {', '.join(repr(c) for c in cs)} (not supported, or not allowed for the account)")
    lines += [f"{f['device']}: not run ({f['error']})" for f in ran.get("failures") or []]
    if ran.get("error"):
        lines.append(f"network-snapshot could not run them: {ran['error']}")
    if ran.get("commit"):
        lines.append(f"snapshot commit {ran['commit']}")
    refused = (mo.get("refused") or []) + (ran.get("refused") or [])
    return {"intro": MISSING_DECISION.get(mo.get("decision"), ""),
            "commands": [f"{e['device']}: {', '.join(repr(c) for c in e['commands'])} (settles "
                         f"{', '.join(e.get('cves') or [])})" for e in mo.get("commands") or []],
            "refused": [f"{r['device']}: {r['command']!r}, never run: check it by hand" for r in refused],
            "not_runnable": [f"{e['device']}: {', '.join(repr(c) for c in e['commands'])} ({e['why']})"
                             for e in mo.get("not_runnable") or []],
            "ran": lines, "offers": mo.get("offers") or []}


def _md_missing(rep):
    m = missing_items(rep)
    if m is None:
        return []
    L = ["## Missing output", "", m["intro"], ""]
    for head, key in (("Commands that would settle unconfirmed calls", "commands"),
                      ("Refused (not a plain read)", "refused"), ("Not run by network-snapshot", "not_runnable"),
                      ("What ran", "ran")):
        if m[key]:
            L += [f"{head}:", ""] + [f"- {x}" for x in m[key]] + [""]
    for o in m["offers"]:
        L += [f"- Offer for `{o['command']}` ({o['platform']}): profile, once approved: `{o['profile']['apply']}`; "
              f"issue, if the user wants it: `{o['issue']['create']}`"]
    return L + ([""] if m["offers"] else [])


def _html_missing(rep):
    m = missing_items(rep)
    if m is None:
        return []
    H = ["<h2>Missing output</h2>", f"<p class=\"muted\">{_e(m['intro'])}</p>"]
    for head, key in (("Commands that would settle unconfirmed calls", "commands"),
                      ("Refused (not a plain read)", "refused"), ("Not run by network-snapshot", "not_runnable"),
                      ("What ran", "ran")):
        if m[key]:
            H.append(f"<h3>{_e(head)}</h3><ul class=\"tight\">" + "".join(f"<li>{_e(x)}</li>" for x in m[key])
                     + "</ul>")
    if m["offers"]:
        H.append("<h3>Keep them</h3><p class=\"muted\">Each command as a permanent snapshot profile addition and "
                 "as an issue for the project. Nothing is applied or filed until the user runs it.</p>"
                 "<ul class=\"tight\">")
        H += [f"<li><code>{_e(o['command'])}</code> ({_e(o['platform'])})<ul>"
              f"<li>Profile, once approved: <code>{_e(o['profile']['apply'])}</code></li>"
              f"<li>Issue, if wanted: <code>{_e(o['issue']['create'])}</code></li></ul></li>" for o in m["offers"]]
        H.append("</ul>")
    return H


def _rule_text(x):
    """The rule that set a priority and its drivers, in words ('' in the deadline model)."""
    if not x.get("rule"):
        return ""
    d = x.get("drivers") or {}
    drv = "; ".join(v for v in (d.get("exposure"), d.get("exploitation"),
                                f"automatable: {d['automatable']}" if d.get("automatable") else None,
                                d.get("technical_impact")) if v)
    return x["rule"] + (f" (drivers: {drv})" if drv else "")


def _cve_text(x):
    exp = f"Exposure ({x['exposure_device']}): " if x["exposure_device"] else "Exposure: "
    why = f" Why {x['rule']}." if x.get("rule") else ""
    return f"{x['title']}. Devices: {x['devices']}. {exp}{x['exposure']}.{why}"


def _lowest_cve_summary(rep, cves):
    devs = {d["name"]: d for d in rep["devices"]}
    by = OrderedDict()
    for f in cves:
        vers = {(platform_name(devs.get(x["device"]) or {}), x["version"]) for x in f["devices"]}
        for p, v in sorted(vers, key=str):
            by.setdefault(f"{p} {v}", []).append(f["id"])
    off = sum(1 for f in cves if all(x.get("feature_off") for x in f["devices"]))
    return by, off


def _good(rep, checks):
    st = check_status(rep)
    out = OrderedDict((p, []) for p in PLANES)
    for cid, s in st.items():
        if s["pass"] and not s["fail"]:
            meta = _check_meta(checks, cid)
            out.setdefault(meta.get("plane") or "other", []).append(
                (cid, meta.get("title", cid), len(s["pass"])))
    return OrderedDict((p, v) for p, v in out.items() if v)


def _not_seen(rep, checks):
    """(heading, lines) pairs for the coverage section, deduplicated."""
    order = [d["name"] for d in rep["devices"]]
    st = check_status(rep)
    hidden = []
    for cid, s in st.items():
        if s["not-visible"]:
            det = next((r["detail"] for d in rep["devices"] for r in d.get("results", [])
                        if r["check"] == cid and r["status"] == "not-visible"), "")
            hidden.append(f"{cid} ({_check_meta(checks, cid).get('title', '')}) on "
                          f"{device_phrase(s['not-visible'], order)}: {_clip(det, 160)}")
    life = OrderedDict()
    for d in rep["devices"]:
        for r in d.get("results", []):
            if r["check"] == "LIFECYCLE-EOS" and r["status"] in ("n/a", "not-visible"):
                life.setdefault(_clip(r["detail"], 200), []).append(d["name"])
    life_lines = [f"{device_phrase(v, order)}: {k}" for k, v in life.items()]
    no_ver = [d["name"] for d in rep["devices"] if not d.get("version")]
    notes = OrderedDict()
    for d in rep["devices"]:
        for n in d.get("notes", []):
            notes.setdefault(n, []).append(d["name"])
    note_lines = [f"{device_phrase(v, order)}: {_clip(k, 300)}" for k, v in notes.items()]
    shown = set(accepted_risk.problems(rep.get("exceptions")))      # listed under Accepted risk
    note_lines += [_clip(n, 300) for n in dict.fromkeys(rep.get("notes") or []) if n not in shown]
    fixture_hits = sorted({f["id"] for f in rep["findings"] if f["type"] != "cve"
                           and _check_meta(checks, f["id"]).get("validated") == "fixture"})
    rc = rep.get("result_counts") or {}
    out = []
    if hidden:
        out.append(("Config sections missing from the snapshot (not-visible)", hidden))
    if life_lines or no_ver:
        out.append(("End of support unknown", life_lines + ([f"no software version found: "
                                                            f"{device_phrase(no_ver, order)}"] if no_ver else [])))
    if note_lines:
        out.append(("Notes", note_lines))
    misc = [f"{rc.get('n/a', 0)} check results did not apply (n/a), for example routing checks on a "
            "switch with no routing."] if rc.get("n/a") else []
    if fixture_hits:
        misc.append("Findings from checks tested on sample configs only, not yet on real devices: "
                    + ", ".join(fixture_hits) + ". Read them with that in mind.")
    if misc:
        out.append(("Other limits", misc))
    return out


# ---------- the report's sections, in order (markdown, HTML and JSON) ----------
# The agreed order of a vulnerability scan report (spec #16 story 52, issue #37): coverage gaps,
# summary by priority, upgrade targets, P1 to P4 findings, unconfirmed, then not affected. Where the
# rest sits: what changed since the last run follows the coverage gaps, or opens an unattended
# report (story 56); accepted risk follows the findings it was taken from (story 54); untagged
# devices (story 28) and what the scan could not see come before the not-affected appendix. The
# ways to improve the scan (optional keys) close the report (issue #64).
SCAN_SECTIONS = ("coverage", "changes", "summary", "upgrade_plan", "findings", "accepted_risk",
                 "unconfirmed", "missing_output", "lab_tested", "untagged", "notes", "not_affected", "setup_tips")
# The parked config check (seccheck.py) keeps its own layout, with its config-only sections.
PARKED_SECTIONS = ("setup_tips", "coverage", "changes", "summary", "upgrade_plan", "posture", "findings",
                   "unconfirmed", "untagged", "hygiene", "accepted_risk", "good", "notes", "not_affected",
                   "controls")
# The JSON report: the run's own facts first, then each section's keys in the same order, then the
# per-device detail and anything else.
JSON_HEAD = ("kind", "ranking", "generated", "mode", "repo", "snapshot", "snapshot_freshness", "advisory_cache",
             "events")
JSON_KEYS = {"summary": ("summary", "counts", "counts_unique"),
             "upgrade_plan": ("upgrade_plan", "end_of_security_support"),
             "findings": ("findings", "findings_unique"), "accepted_risk": ("accepted_risk", "exceptions"),
             "not_affected": ("not_affected", "not_affected_by_version")}


def sections(rep):
    """The report's sections in print order."""
    order = SCAN_SECTIONS if _scan_only(rep) else PARKED_SECTIONS
    if rep.get("mode") == "unattended":
        return ("changes",) + tuple(s for s in order if s != "changes")
    return order


def ordered(rep):
    """The JSON report with its keys in the section order the markdown and HTML reports use."""
    keys = [k for k in JSON_HEAD if k in rep]
    keys += [k for s in sections(rep) for k in JSON_KEYS.get(s, (s,)) if k in rep and k not in keys]
    return {**{k: rep[k] for k in keys}, **{k: v for k, v in rep.items() if k not in keys}}


FOOTER = ("CVE data: CVE.org, CISA KEV, FIRST EPSS. This product uses data from the NVD API but is not "
          "endorsed or certified by the NVD.")


def _footer(rep):
    return FOOTER + (" Full detail per device: the JSON report (devices, and the proof on each call)."
                     if _scan_only(rep) else " Full detail per device: the JSON report (devices[].results).")


def _could_not_see(rep):
    return "What the scan could not see" if _scan_only(rep) else "What the check could not see"


# ---------- accepted risk ----------
ACCEPTED_INTRO = ("Affected CVEs accepted in vuln-exceptions.yaml (NIST SP 800-53 CA-5, RA-7), each with its "
                  "reason and expiry date. Still affected and listed here with the call's proof, but not counted "
                  "in the priorities, top actions or upgrade plan until its entry expires.")
WAIVER_INTRO = ("Waived in exceptions.yaml (NIST SP 800-53 CA-5, RA-7). Still open, not counted against a "
                "deadline until the waiver expires.")


def accepted_items(rep):
    """Per accepted finding: what the report prints; and the exceptions not applied, in words."""
    out = []
    for f in rep.get("accepted_risk") or []:
        a = f["accepted"]
        x = {"id": f["id"], "device": f["device"], "score": f["score"], "band": f.get(_field(rep)),
             "title": _clip(f.get("title"), 110).rstrip(". "), "reason": a["reason"], "owner": a.get("owner"),
             "expires": a["expires"], "proof": [], "links": f.get("links") or {}}
        if f.get("type") == "cve":
            x["proof"] = [(d["device"], d["proof"]) for d in f.get("devices") or [] if d.get("proof")]
        out.append(x)
    return out, [mask(p, prose=True) for p in accepted_risk.problems(rep.get("exceptions"))]


def _sentence(text):
    """Text ending in one full stop, so the next sentence does not run into it."""
    return str(text).rstrip(". ") + "."


def _has_accepted(rep):
    return bool(rep.get("accepted_risk")) or rep.get("exceptions") is not None


def _md_accepted(rep):
    if not _has_accepted(rep):
        return []
    items, problems = accepted_items(rep)
    L = [f"## Accepted risk ({len(items)})\n", (ACCEPTED_INTRO if _scan_only(rep) else WAIVER_INTRO) + "\n"]
    for x in items:
        if _scan_only(rep):
            L.append(f"- **{x['id']} on {x['device']}** ({x['band']}, score {x['score']}): {x['title']}. "
                     f"Reason: {_sentence(x['reason'])}" + (f" Owner: {x['owner']}." if x["owner"] else "")
                     + f" Expires {x['expires']}. {_md_links(x['links'].get('cve'), x['links'].get('advisory'))}.")
            L += [_md_proof(d, p) for d, p in x["proof"]]
        else:
            L.append(f"- {x['id']} on {x['device']} (score {x['score']}): {x['reason']}"
                     + (f" Owner: {x['owner']}." if x["owner"] else "") + f" Expires {x['expires']}.")
    if problems:
        L.append("\nNot applied:\n")
        L += [f"- {p}" for p in problems]
    return L + [""]


def _html_accepted(rep):
    if not _has_accepted(rep):
        return []
    items, problems = accepted_items(rep)
    H = [f"<h2>Accepted risk ({len(items)})</h2>"
         f"<p class=\"muted\">{_e(ACCEPTED_INTRO if _scan_only(rep) else WAIVER_INTRO)}</p>"]
    if items:
        H.append("<ul class=\"tight\">")
        for x in items:
            if _scan_only(rep):
                proof = "".join(_html_proof(d, p) for d, p in x["proof"])
                H.append(f"<li><span class=\"tag {_CLS.get(x['band'], 'b-none')}\">{_e(x['band'])}</span>"
                         f"<strong>{_e(x['id'])} on {_e(x['device'])}</strong> (score {_e(x['score'])}): "
                         f"{_e(x['title'])}. Reason: {_e(_sentence(x['reason']))}"
                         + (f" Owner: {_e(x['owner'])}." if x["owner"] else "")
                         + f" Expires {_e(x['expires'])}. {_alink('CVE record', x['links'].get('cve'))}, "
                         f"{_alink('vendor advisory', x['links'].get('advisory'))}."
                         + (f"<ul>{proof}</ul>" if proof else "") + "</li>")
            else:
                H.append(f"<li>{_e(x['id'])} on {_e(x['device'])} (score {x['score']}): {_e(x['reason'])}"
                         + (f" Owner: {_e(x['owner'])}." if x["owner"] else "") + f" Expires {_e(x['expires'])}.</li>")
        H.append("</ul>")
    if problems:
        H.append("<p>Not applied:</p><ul class=\"tight\">" + "".join(f"<li>{_e(p)}</li>" for p in problems) + "</ul>")
    return H


# ---------- markdown ----------
def _md_cell(c):
    if not c["fail"] and not c["pass"]:
        return "-"
    txt = f"{c['fail']} / {c['pass']}"
    return f"**{txt}**" if c["worst"] in ("3d+triage", "3d", "14d") else txt


def _md_posture(rep, checks=None):
    if _scan_only(rep):        # config check results per plane: none in a vulnerability scan
        return []
    p = rep["posture"]
    L = ["## Posture by plane\n",
         "Each cell: failing checks / passing checks. **Bold**: a finding there is due within 14 days. "
         "CVEs: open CVEs on the device. `-`: nothing checked.\n",
         "| Device | " + " | ".join(PLANE_LABEL.get(x, "CVEs") for x in p["planes"]) + " |",
         "|---|" + "---|" * len(p["planes"])]
    for row in p["devices"]:
        name = row["device"] + (" (internet)" if row["internet_facing"] else "")
        cells = [(_md_cell(row["cells"][x]) if x != "cves" else
                  (f"**{row['cells'][x]['fail']}**" if row["cells"][x]["worst"] in ("3d+triage", "3d", "14d")
                   else str(row["cells"][x]["fail"] or "-"))) for x in p["planes"]]
        L.append(f"| {name} | " + " | ".join(cells) + " |")
    tot = p["total"]
    L.append("| **Total** | " + " | ".join((f"{tot[x]['fail']} / {tot[x]['pass']}" if x != "cves"
                                           else str(tot[x]["fail"])) for x in p["planes"]) + " |")
    L.append("")
    return L


def _scan_only(rep):
    """A network-vuln-scan report (kind 'vuln-scan'): no config check results, so no config
    sections. The parked full security check (seccheck.py) sets no kind."""
    return rep.get("kind") == "vuln-scan"


def _title(rep):
    return "Network vulnerability scan" if _scan_only(rep) else "Network security check"


def _md_summary(rep, checks):
    s, c = rep["summary"], _unique_counts(rep)
    F, bands = _field(rep), _bands(rep)
    L = ["## Summary\n", f"| {F.capitalize()} | Problems |\n|---|---|"]
    L += [f"| {_band_title(b)} | {c.get(b, 0)} |" for b in bands]
    L += ["", _summary_note(rep, _hygiene(rep, checks)), ""]
    if not _scan_only(rep):
        rc = rep.get("result_counts") or {}
        L.append(f"Config check results: {rc.get('fail', 0)} fail, {rc.get('pass', 0)} pass, "
                 f"{rc.get('n/a', 0)} n/a, {rc.get('not-visible', 0)} not visible."
                 + (f" {s['accepted']} finding(s) accepted as risk, not counted above." if s["accepted"] else ""))
    L.append("\n### Top actions\n")
    L += [f"{i}. **{SHORT[a[F]]}**: {a['action']}. {'; '.join(a['reasons'])}." for i, a in enumerate(s["top_actions"], 1)]
    return L + [""]


def _md_findings(rep, checks):
    order = [d["name"] for d in rep["devices"]]
    c, F, bands = _unique_counts(rep), _field(rep), _bands(rep)
    L = [f"## Findings by {F}\n"]
    for b in bands:
        if not c.get(b):
            continue
        groups, cves = _band_groups(rep, checks, b)
        L.append(f"### {_band_title(b)} ({c[b]})\n")
        compact = b == bands[-1] and len(groups) + len(cves) > FULL_BLOCK_LIMIT
        if compact:
            for g in groups:
                L.append(f"- {g['id']}: {g['title']} ({_plural(len(set(g['devices'])) or len(g['findings']), 'device')}"
                         f"{'' if g['devices'] else ' finding'}, score {g['lo']}"
                         + (f"-{g['hi']}" if g["hi"] != g["lo"] else "") + ")"
                         + (f". Also failing, depends on this fix: {g['also_text']}" if g["also_text"] else ""))
            if cves:
                by, off = _lowest_cve_summary(rep, cves)
                lk = {f["id"]: f.get("links") or {} for f in cves}
                ids = lambda v: ", ".join(f"{_md_link(i, lk[i].get('cve'))} "  # noqa: E731
                                          f"({_md_link('advisory', lk[i].get('advisory'))})" for i in v)
                L.append(f"- {_plural(len(cves), 'CVE')} cleared by the upgrades in Top actions"
                         + (f" ({off} need a feature that is off in the config)" if off else "") + ": "
                         + "; ".join(f"{k}: {ids(v)}" for k, v in by.items())
                         + ". Proof per CVE: the HTML or JSON report.")
            L.append("")
            continue
        for g in groups:
            rng = f"{g['lo']}" + (f"-{g['hi']}" if g["hi"] != g["lo"] else "")
            L.append(f"**{g['id']}**: {g['title']} (score {rng})")
            if g["devices"]:
                ex = f"; internet-facing: {collapse(g['exposed'], order)}" if g["exposed"] else ""
                L.append(f"- Devices: {g['device_text']}{ex}")
            ev = f" `{g['example_evidence']}`" if g["example_evidence"] else ""
            who = f"{g['example_device']}: " if g["example_device"] else ""
            L.append(f"- Evidence: {who}{g['example_detail']}{ev}")
            for x in g["log_evidence"]:
                L.append(f"- Log entries{' for ' + x['cve'] if x['cve'] else ''} (newest first):")
                L += [f"  - `{line}`" for line in x["lines"]]
                if x["more"]:
                    L.append(f"  - and {x['more']} more in the JSON report")
            if g["also_text"]:
                L.append(f"- Also failing, depends on this fix: {g['also_text']}")
            L.append(f"- Why: {_first_sentence(g['why'], 220)}.")
            L.append(f"- Fix: {_clip(g['fix'], 300)}")
            L.append(f"- Sources: {', '.join(g['sources'])}. NIST 800-53: {', '.join(g['controls']) or 'n/a'}."
                     + (" Tested on sample configs only." if g["validated"] == "fixture" else ""))
            L.append("")
        if cves:
            L.append(f"CVEs ({len(cves)}):\n")
            for x in cve_lines(cves, b, order, F):
                ids = ", ".join(_md_link(i, u) for i, u in x["cve_links"])
                L.append(f"- **{ids}** ({x['facts']}): {_cve_text(x)}"
                         + (f" {_md_link('Vendor advisory', x['ref'])}." if x["ref"] else ""))
                L += [_md_proof(d, p) for d, p in x["proof"]]
                L += _md_extra(x)
            L.append("")
    return L


def _md_hygiene(rep, checks):
    hyg = _hygiene(rep, checks)
    if not hyg:
        return []
    return [f"## Hygiene notes ({len(hyg)})\n", HYGIENE_INTRO + "\n"] + [f"- {_hygiene_text(g)}" for g in hyg] + [""]


def _md_good(rep, checks):
    good = _good(rep, checks)
    if not good:
        return []
    L = ["## What is good\n",
         "Checks that passed on every device they apply to: the problem each one looks for was not found.\n"]
    for plane, items in good.items():
        L.append(f"- **{PLANE_LABEL.get(plane, plane)}**")
        L += [f"  - Not found on {_plural(n, 'device')}: {_first_sentence(t, 90)} ({cid})" for cid, t, n in items]
    return L + [""]


def _md_not_seen(rep, checks):
    ns = _not_seen(rep, checks)
    if not ns:
        return []
    L = [f"## {_could_not_see(rep)}\n"]
    for head, lines in ns:
        L += [f"**{head}**"] + [f"- {x}" for x in lines] + [""]
    return L


def _md_controls(rep, checks=None):
    ctl = rep["controls"]
    if not ctl["nist_800_53r5"]:
        return []
    L = ["## Appendix: control map\n", ctl["note"] + "\n",
         "NIST SP 800-53r5, per control: failing checks / passing checks.\n", "| Family | Controls |\n|---|---|"]
    fam = OrderedDict()
    for k, v in ctl["nist_800_53r5"].items():
        fam.setdefault(k.split("-")[0], []).append(f"{k} {len(v['fail'])} / {len(v['pass'])}")
    L += [f"| {k} | {', '.join(v)} |" for k, v in fam.items()]
    L += ["", "| CISA ZTMM pillar | Failing checks | Passing checks |\n|---|---|---|"]
    L += [f"| {k} | {len(v['fail'])} | {len(v['pass'])} |" for k, v in ctl["cisa_ztmm"].items()]
    return L + [""]


MD_SECTIONS = {
    "changes": lambda r, c: _md_changes(r), "setup_tips": lambda r, c: _md_tips(r),
    "coverage": lambda r, c: _md_gaps(r), "summary": _md_summary, "upgrade_plan": lambda r, c: _md_upgrade(r),
    "posture": _md_posture, "findings": _md_findings, "accepted_risk": lambda r, c: _md_accepted(r),
    "unconfirmed": lambda r, c: _md_calls(r, "unconfirmed"), "untagged": lambda r, c: _md_untagged(r),
    "lab_tested": lambda r, c: _md_lab_tested(r), "missing_output": lambda r, c: _md_missing(r),
    "hygiene": _md_hygiene, "good": _md_good, "notes": _md_not_seen,
    "not_affected": lambda r, c: _md_calls(r, "not_affected"), "controls": _md_controls,
}


def markdown(rep, checks):
    rep = _ensure(rep, checks)
    L = [f"# {_title(rep)}, {rep['generated'][:16].replace('T', ' ')}", ""]
    L += [f"- **{k}:** {v}" for k, v in _scope(rep)]
    L += ["", _method(rep), ""]
    for s in sections(rep):
        L += MD_SECTIONS[s](rep, checks)
    L.append(_footer(rep))
    return "\n".join(L) + "\n"


# ---------- HTML ----------
CSS = """
:root{--bg:#ffffff;--fg:#1d2330;--muted:#5b6475;--line:#d9dde5;--card:#f5f7fa;--link:#1f5fbf;
--d0:#7a0f1d;--d1:#c62828;--d2:#e8711a;--d3:#e9c13a;--d4:#9db4cf;--ok:#3f9b5a;--none:#eef0f3;--ink:#ffffff;--ink3:#1d2330}
@media (prefers-color-scheme: dark){:root{--bg:#14171c;--fg:#e4e7ec;--muted:#9aa3b2;--line:#2c323c;--card:#1b1f26;
--link:#7fb0ff;--d0:#b3263a;--d1:#d84343;--d2:#d9822b;--d3:#c9a634;--d4:#46607e;--ok:#2f7d48;--none:#23272f;--ink3:#14171c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}h1{font-size:24px;margin:0 0 8px}
h2{font-size:19px;margin:32px 0 10px;padding-bottom:4px;border-bottom:1px solid var(--line)}h3{font-size:16px;margin:20px 0 8px}
a{color:var(--link)}.muted{color:var(--muted)}code{font:13px Consolas,Menlo,monospace;background:var(--card);
padding:1px 4px;border-radius:3px;word-break:break-all}
dl.scope{display:grid;grid-template-columns:max-content 1fr;gap:2px 14px;margin:8px 0}dl.scope dt{color:var(--muted)}dl.scope dd{margin:0}
.bars{display:grid;grid-template-columns:minmax(150px,max-content) 1fr 40px;gap:6px 10px;align-items:center;max-width:720px}
.bar{height:14px;border-radius:3px;min-width:3px}.bar.zero{min-width:0}.num{text-align:right;font-variant-numeric:tabular-nums}
ol.actions li{margin:6px 0}.tag{display:inline-block;font-size:12px;padding:0 6px;border-radius:3px;margin-right:6px;
color:var(--ink);white-space:nowrap}
.wrap{overflow-x:auto}table{border-collapse:collapse;font-size:13px;margin:8px 0}
th,td{border:1px solid var(--line);padding:4px 8px;text-align:center}th{background:var(--card)}td.dev{text-align:left;white-space:nowrap}
.b-3dt{background:var(--d0);color:var(--ink)}.b-3d{background:var(--d1);color:var(--ink)}
.b-14d{background:var(--d2);color:var(--ink)}.b-60d{background:var(--d3);color:var(--ink3)}
.b-upgrade{background:var(--d4);color:var(--fg)}
.b-p1{background:var(--d0);color:var(--ink)}.b-p2{background:var(--d1);color:var(--ink)}
.b-p3{background:var(--d2);color:var(--ink)}.b-p4{background:var(--d4);color:var(--fg)}.b-ok{background:var(--ok);color:var(--ink)}.b-none{background:var(--none);color:var(--muted)}
details{border:1px solid var(--line);border-radius:6px;margin:6px 0;background:var(--card)}
summary{cursor:pointer;padding:6px 10px}details>div{padding:0 12px 8px}details ul{margin:4px 0;padding-left:20px}
.legend span{display:inline-block;padding:0 8px;margin:2px 4px 2px 0;border-radius:3px;font-size:12px}
ul.tight li{margin:3px 0}.g-new{background:var(--d2);color:var(--ink)}.g-open{background:var(--d4);color:var(--fg)}
.g-fixed{background:var(--ok);color:var(--ink)}footer{margin-top:40px;font-size:13px;color:var(--muted)}
"""

_CLS = {"3d+triage": "b-3dt", "3d": "b-3d", "14d": "b-14d", "60d": "b-60d", "upgrade": "b-upgrade",
        "P1": "b-p1", "P2": "b-p2", "P3": "b-p3", "P4": "b-p4"}


def _e(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def _link(url):
    u = str(url or "")
    if not u.startswith("https://"):
        return _e(u)
    return f'<a href="{_e(u)}" rel="noreferrer noopener">{_e(u)}</a>'


def _alink(text, url):
    """A link with its own text (https only; anything else prints the text alone)."""
    u = str(url or "")
    if not u.startswith("https://"):
        return _e(text)
    return f'<a href="{_e(u)}" rel="noreferrer noopener">{_e(text)}</a>'


def _cell_class(c):
    if c["worst"]:
        return _CLS[c["worst"]]
    if c["fail"]:
        return "b-upgrade"
    return "b-ok" if c["pass"] else "b-none"


def _html_posture(p):
    H = ["<h2>Posture by plane</h2>",
         '<p class="legend muted">Each cell: failing checks / passing checks, colored by the shortest deadline '
         'of an open finding in it. <span class="b-3dt">3 days + check</span><span class="b-3d">3 days</span>'
         '<span class="b-14d">14 days</span><span class="b-60d">60 days</span><span class="b-upgrade">next '
         'upgrade or window</span><span class="b-ok">all pass</span><span class="b-none">not checked</span></p>',
         '<div class="wrap"><table><tr><th>Device</th>'
         + "".join(f"<th>{_e(PLANE_LABEL.get(x, 'CVEs'))}</th>" for x in p["planes"]) + "</tr>"]
    for row in p["devices"]:
        tds = []
        for x in p["planes"]:
            cell = row["cells"][x]
            if x == "cves":
                cls = _CLS[cell["worst"]] if cell["worst"] else "b-none"
                tds.append(f'<td class="{cls}">{cell["fail"] or "-"}</td>')
            else:
                txt = f"{cell['fail']} / {cell['pass']}" if cell["fail"] or cell["pass"] else "-"
                tds.append(f'<td class="{_cell_class(cell)}">{txt}</td>')
        tag = ' <span class="muted">(internet)</span>' if row["internet_facing"] else ""
        H.append(f'<tr><td class="dev">{_e(row["device"])}{tag}</td>' + "".join(tds) + "</tr>")
    tot = p["total"]
    tot_txt = [str(tot[x]["fail"]) if x == "cves" else "%d / %d" % (tot[x]["fail"], tot[x]["pass"]) for x in p["planes"]]
    H.append("<tr><th>Total</th>" + "".join(f"<th>{t}</th>" for t in tot_txt) + "</tr></table></div>")
    return H


def _html_summary(rep, checks):
    s, c = rep["summary"], _unique_counts(rep)
    F, bands = _field(rep), _bands(rep)
    mx = max([c.get(b, 0) for b in bands] + [1])
    H = ["<h2>Summary</h2>", '<div class="bars">']
    for b in bands:
        n = c.get(b, 0)
        H.append(f"<div>{_e(_band_title(b))}</div><div><div class=\"bar {_CLS[b] if n else 'zero'}\" "
                 f"style=\"width:{(n / mx * 100) if n else 0:.1f}%\"></div></div><div class=\"num\">{n}</div>")
    H.append("</div>")
    H.append(f'<p class="muted">{_e(_summary_note(rep, _hygiene(rep, checks)))}</p>')
    if not _scan_only(rep):
        rc = rep.get("result_counts") or {}
        H.append(f"<p>Config check results: {rc.get('fail', 0)} fail, {rc.get('pass', 0)} pass, "
                 f"{rc.get('n/a', 0)} n/a, {rc.get('not-visible', 0)} not visible."
                 + (f" {s['accepted']} finding(s) accepted as risk, not counted above." if s["accepted"] else "")
                 + "</p>")
    H.append("<h3>Top actions</h3><ol class=\"actions\">")
    H += [f"<li><span class=\"tag {_CLS[a[F]]}\">{_e(SHORT[a[F]])}</span>"
          f"<strong>{_e(a['action'])}</strong>. {_e('; '.join(a['reasons']))}.</li>" for a in s["top_actions"]]
    H.append("</ol>")
    return H


def _html_findings(rep, checks):
    order = [d["name"] for d in rep["devices"]]
    c, F, bands = _unique_counts(rep), _field(rep), _bands(rep)
    H = [f"<h2>Findings by {F}</h2>"]
    for b in bands:
        if not c.get(b):
            continue
        groups, cves = _band_groups(rep, checks, b)
        H.append(f"<h3><span class=\"tag {_CLS[b]}\">{c[b]}</span>{_e(_band_title(b))}</h3>")
        compact = b == bands[-1] and len(groups) + len(cves) > FULL_BLOCK_LIMIT
        for g in groups:
            rng = f"{g['lo']}" + (f"-{g['hi']}" if g["hi"] != g["lo"] else "")
            n = len(set(g["devices"]))
            H.append(f"<details><summary><strong>{_e(g['id'])}</strong>: {_e(g['title'])} "
                     f"<span class=\"muted\">(score {rng}{', ' + _plural(n, 'device') if n else ''})</span></summary><div><ul>")
            if g["devices"]:
                ex = f"; internet-facing: {collapse(g['exposed'], order)}" if g["exposed"] else ""
                H.append(f"<li>Devices: {_e(g['device_text'] + ex)}</li>")
            who = f"{g['example_device']}: " if g["example_device"] else ""
            ev = f" <code>{_e(g['example_evidence'])}</code>" if g["example_evidence"] else ""
            H.append(f"<li>Evidence: {_e(who + g['example_detail'])}{ev}</li>")
            for x in g["log_evidence"]:
                H.append(f"<li>Log entries{' for ' + _e(x['cve']) if x['cve'] else ''} (newest first):<ul>"
                         + "".join(f"<li><code>{_e(line)}</code></li>" for line in x["lines"])
                         + (f"<li>and {x['more']} more in the JSON report</li>" if x["more"] else "") + "</ul></li>")
            if g["also_text"]:
                H.append(f"<li>Also failing, depends on this fix: {_e(g['also_text'])}</li>")
            H.append(f"<li>Why: {_e(_first_sentence(g['why'], 220))}.</li><li>Fix: {_e(g['fix'])}</li>")
            H.append(f"<li>Sources: {_e(', '.join(g['sources']))}. NIST 800-53: {_e(', '.join(g['controls']) or 'n/a')}."
                     + (" Tested on sample configs only." if g["validated"] == "fixture" else "") + "</li></ul></div></details>")
        if cves:
            H.append(f"<details{' open' if not compact else ''}><summary><strong>CVEs ({len(cves)})</strong></summary>"
                     "<div><ul class=\"tight\">")
            for x in cve_lines(cves, b, order, F):
                ids = ", ".join(_alink(i, u) for i, u in x["cve_links"])
                proof = "".join(_html_proof(d, p) for d, p in x["proof"]) + _html_extra(x)
                H.append(f"<li><strong>{ids}</strong> <span class=\"muted\">({_e(x['facts'])})</span>: "
                         f"{_e(_cve_text(x))}" + (f" Advisory: {_link(x['ref'])}" if x["ref"] else "")
                         + (f"<ul>{proof}</ul>" if proof else "") + "</li>")
            H.append("</ul></div></details>")
    return H


def _html_hygiene(rep, checks):
    hyg = _hygiene(rep, checks)
    if not hyg:
        return []
    H = [f"<h2>Hygiene notes ({len(hyg)})</h2><p class=\"muted\">{_e(HYGIENE_INTRO.split(' Fixes:')[0])}</p>"]
    for g in hyg:
        meta = _check_meta(checks, g["id"])
        H.append(f"<details><summary>{_e(_hygiene_text(g))}</summary><div><ul>"
                 f"<li>Why: {_e(_first_sentence(meta.get('why', ''), 220))}.</li>"
                 f"<li>Fix: {_e(meta.get('fix', ''))}</li></ul></div></details>")
    return H


def _html_good(rep, checks):
    good = _good(rep, checks)
    if not good:
        return []
    H = ["<h2>What is good</h2><p class=\"muted\">Checks that passed on every device they apply to "
         "the problem each one looks for was not found.</p>"]
    for plane, items in good.items():
        H.append(f"<details><summary><strong>{_e(PLANE_LABEL.get(plane, plane))}</strong> "
                 f"<span class=\"muted\">({len(items)} checks)</span></summary><div><ul class=\"tight\">")
        H += [f"<li>Not found on {_plural(n, 'device')}: {_e(_first_sentence(t, 90))} "
              f"<span class=\"muted\">({_e(cid)})</span></li>" for cid, t, n in items]
        H.append("</ul></div></details>")
    return H


def _html_not_seen(rep, checks):
    ns = _not_seen(rep, checks)
    if not ns:
        return []
    return [f"<h2>{_could_not_see(rep)}</h2>"] + [
        f"<h3>{_e(head)}</h3><ul class=\"tight\">" + "".join(f"<li>{_e(x)}</li>" for x in lines) + "</ul>"
        for head, lines in ns]


def _html_controls(rep, checks=None):
    ctl = rep["controls"]
    if not ctl["nist_800_53r5"]:
        return []
    H = [f"<h2>Appendix: control map</h2><p class=\"muted\">{_e(ctl['note'])}</p>",
         "<details><summary><strong>NIST SP 800-53r5</strong> "
         f"<span class=\"muted\">({len(ctl['nist_800_53r5'])} controls)</span></summary><div class=\"wrap\">"
         "<table><tr><th>Control</th><th>Failing</th><th>Passing</th><th>Failing checks</th></tr>"]
    H += [f"<tr><td>{_e(k)}</td><td>{len(v['fail'])}</td><td>{len(v['pass'])}</td>"
          f"<td class=\"dev\">{_e(', '.join(v['fail']))}</td></tr>" for k, v in ctl["nist_800_53r5"].items()]
    H.append("</table></div></details>")
    H.append("<table><tr><th>CISA ZTMM pillar</th><th>Failing checks</th><th>Passing checks</th></tr>")
    H += [f"<tr><td>{_e(k)}</td><td>{len(v['fail'])}</td><td>{len(v['pass'])}</td></tr>"
          for k, v in ctl["cisa_ztmm"].items()]
    H.append("</table>")
    return H


HTML_SECTIONS = {
    "changes": lambda r, c: _html_changes(r), "setup_tips": lambda r, c: _html_tips(r),
    "coverage": lambda r, c: _html_gaps(r), "summary": _html_summary, "upgrade_plan": lambda r, c: _html_upgrade(r),
    "posture": lambda r, c: [] if _scan_only(r) else _html_posture(r["posture"]), "findings": _html_findings,
    "accepted_risk": lambda r, c: _html_accepted(r), "unconfirmed": lambda r, c: _html_calls(r, "unconfirmed"),
    "untagged": lambda r, c: _html_untagged(r), "hygiene": _html_hygiene, "good": _html_good,
    "lab_tested": lambda r, c: _html_lab_tested(r), "missing_output": lambda r, c: _html_missing(r),
    "notes": _html_not_seen, "not_affected": lambda r, c: _html_calls(r, "not_affected"), "controls": _html_controls,
}


def html_report(rep, checks):
    rep = _ensure(rep, checks)
    H = ["<!doctype html>", '<html lang="en"><head><meta charset="utf-8">',
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         f"<title>{_title(rep)} {_e(rep['generated'][:10])}</title>",
         f"<style>{CSS}</style></head><body><main>",
         f"<h1>{_title(rep)}, {_e(rep['generated'][:16].replace('T', ' '))}</h1>", '<dl class="scope">']
    H += [f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in _scope(rep)]
    H += ["</dl>", f'<p class="muted">{_e(_method(rep))}</p>']
    for s in sections(rep):
        H += HTML_SECTIONS[s](rep, checks)
    H.append(f"<footer>{_e(_footer(rep))} This report names real weaknesses: keep it local.</footer>"
             "</main></body></html>")
    return "\n".join(H) + "\n"
