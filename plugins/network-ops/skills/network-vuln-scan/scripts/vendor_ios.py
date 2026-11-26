# ============================================================
# Script:       vendor_ios.py
# Purpose:      Cisco IOS / IOS-XE config checks (PARKED with seccheck.py, ADR 0001). Device
#               facts (interfaces, internet exposure, features) come from the shared library
#               (lib/devicefacts/ios.py); this module only checks the config. Every check returns
#               a result (pass, fail, n/a, not-visible); routing authentication is in ios_routing.py,
#               AAA, timeouts, banner, NTP, syslog depth and SNMP version in ios_mgmt.py,
#               CoPP and edge interface services in ios_cp.py, anti-spoofing and eBGP in ios_edge.py,
#               layer 2 and HSRP/VRRP/GLBP in ios_l2.py.
# Author:       G Talks Tech
# Notes:        Read-only. Check IDs and sources live in settings/checks.yaml.
# ============================================================
import re
from pathlib import Path

import ios_cp
import ios_crypto
import ios_edge
import ios_l2
import ios_mgmt
import ios_routing
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
from common import fails, is_segmented, result
from devicefacts import ios
from devicefacts.parsers import ios_acl_lines, ios_blocks
from ios_routing import _routing_auth  # noqa: F401  (kept importable here for the tests)

CHECKS = ("IOS-HTTP-SERVER", "IOS-TELNET", "IOS-SSH-V1", "IOS-VTY-ACL", "IOS-SNMP-COMMUNITY",
          "IOS-PASSWORD-STORAGE", "IOS-SMART-INSTALL", "IOS-NO-REMOTE-LOG", "IOS-ROUTING-NO-AUTH",
          "IOS-ROUTING-WEAK-AUTH", "IOS-SEGMENT-ROUTED") + ios_mgmt.CHECKS + ios_cp.CHECKS + ios_edge.CHECKS \
    + ios_l2.CHECKS
CHECKS = CHECKS + ios_crypto.CHECKS
WEAK_COMMUNITIES = {"public", "private", "cisco", "community", "snmp", "admin", "secret"}


PRIVATE_DENY = re.compile(r"^deny\s+ip\s+\S+(\s+\S+)?\s+(any|10\.0\.0\.0 0\.255\.255\.255|"
                          r"172\.16\.0\.0 0\.15\.255\.255|192\.168\.0\.0 0\.0\.255\.255)(\s|$)")


def _acl_is_open(blocks, name):
    """True when an ACL reaches a permit ip any any without first denying the internal ranges
    (deny ip ... any, or a deny to 10/8, 172.16/12 or 192.168/16)."""
    lines = ios_acl_lines(blocks, name) or []
    for l in lines:
        if PRIVATE_DENY.match(l):
            return False
        if re.match(r"permit\s+ip\s+any\s+any\b", l) or l == "permit any":
            return True
    return not lines  # ACL referenced but not defined: IOS permits all


def _vty_acl_state(blocks, name):
    """Why a vty access-class does not filter (None when it does): undefined (IOS then lets every
    source in) or a permit from any source."""
    lines = ios_acl_lines(blocks, name)
    if lines is None:
        return f"access-class {name} is not defined, so every source is allowed"
    for l in lines:
        t = l.split()
        if not t or t[0] != "permit":
            continue
        src = t[1:] if len(t) > 1 and re.match(r"(any|host|\d+\.\d+\.\d+\.\d+)$", t[1]) else t[2:]
        if src[:1] == ["any"] or src[:2] == ["0.0.0.0", "255.255.255.255"] or src[:1] == ["0.0.0.0/0"]:
            return f"access-class {name} permits any source ({l})"
    return None


def _ssh_version(dev):
    """'2.0', '1.99' or '1.5' from the snapshot's show ip ssh output, else None."""
    folder = dev.get("_folder")
    f = Path(folder) / "show-ip-ssh.txt" if folder else None
    if not f or not f.exists():
        return None
    m = re.search(r"SSH Enabled - version (\d+\.\d+)", f.read_text(encoding="utf-8", errors="replace"))
    return m.group(1) if m else None


def analyze(text, dev):
    """(facts, failed results) for one config: the shared device facts plus every check result
    under facts['results']."""
    facts = ios.read(text, dev)
    facts["results"] = check(text, facts, dev)
    return facts, fails(facts["results"])


def check(text, facts, dev):
    """Every IOS config check on one config, given the device facts already read from it.
    Notes a check needs to make go into facts['notes']."""
    blocks = ios_blocks(text)
    top = [h for h, _ in blocks]
    internet = facts["internet_facing"]
    if len(top) < ios.SPARSE:
        facts["notes"].append("config is nearly empty: config checks skipped")
        return [result(c, "not-visible", "config is nearly empty") for c in CHECKS]
    res = []

    # --- management plane ---
    http_lines, acl_lines = ios.http_lines(top)
    http_acl = bool(acl_lines)
    plain = "ip http server" in http_lines
    if http_lines and not plain and http_acl:
        res.append(result("IOS-HTTP-SERVER", "pass", "Web UI is HTTPS only and limited by ip http access-class. "
                          "Note: the HTTPS server was also affected by CVE-2023-20198; keep the ACL to the "
                          "management subnet and the software patched", http_lines + acl_lines))
    elif http_lines:
        why = []
        if plain:
            why.append("plain HTTP server on (ip http server)")
        if not http_acl:
            why.append("no ip http access-class")
        res.append(result("IOS-HTTP-SERVER",
                          "fail", "Web UI is on: " + ", ".join(why) + (
                              "; the device has an internet-facing interface" if internet and not http_acl else ""),
                          http_lines + acl_lines, exposed=internet and not http_acl))
    else:
        res.append(result("IOS-HTTP-SERVER", "pass", "web UI is off",
                          [h for h in top if re.match(r"no ip http (secure-)?server$", h)]))
    vty = [(h, ch) for h, ch in blocks if h.startswith("line vty")
           and "transport input none" not in ch]
    v6_on = any(c.startswith("ipv6 address ") for h, ch in blocks if h.startswith("interface ") for c in ch)
    acl_bad = []    # (line, why) for vty lines whose inbound access-class is missing or does not filter
    for h, ch in vty:
        name = ios_mgmt.vty_acl_in(ch)
        out_only = [c for c in ch if re.match(r"access-class \S+ out\b", c)]
        if not name:
            acl_bad.append((h, "no access-class ... in" + (" ('access-class ... out' filters outgoing sessions "
                                                            "only)" if out_only else "")))
            continue
        state = _vty_acl_state(blocks, name)
        if state:
            acl_bad.append((h, state))
        if v6_on:
            n6 = ios_mgmt.vty_acl_in(ch, v6=True)
            if not n6:
                acl_bad.append((h, "no ipv6 access-class ... in, and the device has IPv6 addresses"))
            elif not any(b == f"ipv6 access-list {n6}" for b in top):
                acl_bad.append((h, f"ipv6 access-class {n6} is not defined"))
    # lines with no working IPv4 filter (used for the telnet exposure below)
    no_acl = [h for h, ch in vty if not ios_mgmt.vty_acl_in(ch) or _vty_acl_state(blocks, ios_mgmt.vty_acl_in(ch))]
    no_tin = [h for h, ch in vty if not any(c.startswith("transport input") for c in ch)]
    if no_tin:
        facts["notes"].append(f"{', '.join(no_tin)}: no 'transport input' line. The default (and whether "
                              "telnet is allowed) depends on the release: set 'transport input ssh'.")
    telnet = []
    for h, ch in vty:
        tin = [c for c in ch if c.startswith("transport input")]
        if any(re.search(r"\b(telnet|all)\b", c) for c in tin):
            telnet.append(h)
            res.append(result("IOS-TELNET", "fail", f"{h}: {tin[0]}", [h] + tin,
                              exposed=internet and h in no_acl, where=h))
    if not vty:
        for c in ("IOS-TELNET", "IOS-VTY-ACL", "IOS-SSH-V1"):
            res.append(result(c, "n/a", "no vty line accepts remote logins"))
    else:
        if not telnet:
            res.append(result("IOS-TELNET", "pass", "no vty line allows telnet",
                              [f"{h}: {c}" for h, ch in vty for c in ch if c.startswith("transport input")]))
        if acl_bad:
            res.append(result("IOS-VTY-ACL", "fail", "VTY lines not limited to known sources: "
                              + "; ".join(f"{h} ({w})" for h, w in acl_bad),
                              sorted({h for h, _ in acl_bad}) + [f"{h}: {c}" for h, ch in vty for c in ch
                                                                 if "access-class" in c],
                              exposed=internet))
        else:
            res.append(result("IOS-VTY-ACL", "pass", "every vty line has an inbound access-class that "
                              "permits listed sources only",
                              [f"{h}: {c}" for h, ch in vty for c in ch if "access-class" in c]))
    # IOS-XE 17.x runs SSH v2 only and writes no "ip ssh version 2" line, so the saved
    # "show ip ssh" output decides when it is there ("version 2.0" = v2 only, "1.99" = both).
    ssh_shown = _ssh_version(dev)
    if vty:
        ssh_used = not all(any(re.search(r"transport input (none|telnet)$", c) for c in ch) for _, ch in vty)
        if not ssh_used:
            res.append(result("IOS-SSH-V1", "n/a", "no vty line accepts SSH"))
        elif "ip ssh version 2" in top or ssh_shown == "2.0":
            res.append(result("IOS-SSH-V1", "pass", "SSH version 2 only",
                              ["ip ssh version 2"] if "ip ssh version 2" in top else
                              ["show ip ssh: SSH Enabled - version 2.0"]))
        else:
            res.append(result("IOS-SSH-V1", "fail", "No 'ip ssh version 2' line" + (
                f" and 'show ip ssh' reports version {ssh_shown}" if ssh_shown else
                " (no 'show ip ssh' output saved to confirm)"), [], exposed=False))

    snmp_bad = []
    for c in ios.snmp_communities(top):
        why = []
        if c["name"].lower() in WEAK_COMMUNITIES:
            why.append("default/guessable name")
        if c["rw"]:
            why.append("read-write")
        if not c["acl"]:
            why.append("no ACL")
        if why:
            snmp_bad.append((re.sub(r"community \S+", "community <hidden>", c["line"]), why, not c["acl"]))
    communities = [h for h in top if h.startswith("snmp-server community ")]
    if snmp_bad:
        res.append(result("IOS-SNMP-COMMUNITY", "fail",
                          "; ".join(f"community {n + 1}: {', '.join(w)}" for n, (_, w, _) in enumerate(snmp_bad)),
                          [l for l, _, _ in snmp_bad], exposed=internet and any(x[2] for x in snmp_bad)))
    elif communities:
        res.append(result("IOS-SNMP-COMMUNITY", "pass",
                          f"{len(communities)} community line(s), read-only, bound to an ACL, not a default name",
                          communities))
    else:
        res.append(result("IOS-SNMP-COMMUNITY", "n/a", "no SNMP v1/v2c community configured"))

    weak = []
    for h in top:
        if re.match(r"enable password ", h):
            weak.append("enable password (type 0/7)")
        elif re.match(r"enable secret 5 ", h):
            weak.append("enable secret type 5 (MD5)")
        elif re.match(r"enable secret 4 ", h):
            weak.append("enable secret type 4 (weak SHA-256, withdrawn by Cisco)")
        m = re.match(r"username (\S+) .*?(password|secret) (\d) ", h)
        if m and (m.group(2) == "password" or m.group(3) in ("4", "5")):
            weak.append(f"username {m.group(1)}: {m.group(2)} type {m.group(3)}")
        elif re.match(r"username \S+ .*password (?!\d )\S", h):
            weak.append(f"username {h.split()[1]}: clear-text password")
    line_pw = []
    for h, ch in blocks:
        if re.match(r"line (con|vty|aux)\b", h):
            for c in ch:
                m = re.match(r"password (?:(\d) )?\S", c)
                if m:
                    line_pw.append(h)
                    weak.append(f"{h}: password " + (f"type {m.group(1)}" if m.group(1) else "in clear text"))
    creds = [h for h in top if re.match(r"(enable (password|secret)|username \S+ .*(password|secret)) ", h)] \
        + [f"{h}: password" for h in line_pw]
    if weak:
        res.append(result("IOS-PASSWORD-STORAGE", "fail", "; ".join(weak), [], exposed=False))
    elif creds:
        res.append(result("IOS-PASSWORD-STORAGE", "pass",
                          f"{len(creds)} enable/user secret(s), none type 0, 5 or 7", creds))
    else:
        res.append(result("IOS-PASSWORD-STORAGE", "n/a", "no enable secret or local user password in the config"))

    if "vstack" in top:
        res.append(result("IOS-SMART-INSTALL", "fail", "vstack is configured", ["vstack"], exposed=internet))
    elif "no vstack" in top:
        res.append(result("IOS-SMART-INSTALL", "pass", "Smart Install is off", ["no vstack"]))
    elif dev.get("_is_switch"):
        res.append(result("IOS-SMART-INSTALL", "not-visible", "Smart Install state is not in the config: "
                          "needs 'show vstack config'"))
    else:
        res.append(result("IOS-SMART-INSTALL", "n/a", "model is not a known Catalyst switch (Smart Install is a switch feature)"))

    # --- routing protocol authentication (ios_routing.py) ---
    res += ios_routing.check(blocks, facts["interfaces"])

    log_hosts = [h for h in top if re.match(r"logging (host \S|\d)", h)]
    if log_hosts:
        res.append(result("IOS-NO-REMOTE-LOG", "pass", "remote syslog configured", log_hosts))
    else:
        res.append(result("IOS-NO-REMOTE-LOG", "fail", "No 'logging host' line", [], exposed=False))

    # --- AAA, timeouts, banner, NTP, syslog depth, SNMP version (ios_mgmt.py) ---
    res += ios_mgmt.check(blocks, top, internet)

    # --- SSH crypto strength and clear-text file transfer (ios_crypto.py) ---
    res += ios_crypto.check(blocks, top, internet, dev)

    # --- control plane: CoPP, edge interface services, CDP/LLDP, legacy services (ios_cp.py) ---
    external = ios_cp.external_interfaces(blocks, facts["interfaces"])
    res += ios_cp.check(blocks, top, facts["interfaces"], external, dev)

    # --- edge anti-spoofing and eBGP session hygiene (ios_edge.py) ---
    res += ios_edge.check(blocks, external)

    # --- layer 2 and first-hop redundancy (ios_l2.py) ---
    res += ios_l2.check(blocks, top, dev)

    # --- segmentation: a segmented SVI routing to other SVIs in the same VRF with no ACL ---
    svis = [i for i in facts["interfaces"] if re.match(r"[Vv]lan\d+$", i["name"]) and i["ips"]
            and not i["shutdown"]]
    seg = [s for s in svis if is_segmented(s["vlan_name"], s["description"])]
    for s in seg:
        if s["acl_in"] and not _acl_is_open(blocks, s["acl_in"]):
            continue
        peers = [p for p in svis if p is not s and p["vrf"] == s["vrf"]
                 and not is_segmented(p["vlan_name"], p["description"])]
        if not peers:
            continue
        label = s["vlan_name"] or s["description"]
        acl_txt = f"ACL {s['acl_in']} permits ip any any" if s["acl_in"] else "no inbound ACL"
        res.append(result(
            "IOS-SEGMENT-ROUTED", "fail",
            f"{s['name']} ({label}, {s['ips'][0]}) has {acl_txt} and shares VRF '{s['vrf']}' with "
            + ", ".join(f"{p['name']} ({p['vlan_name'] or p['description'] or 'no name'})" for p in peers[:6]),
            [f"interface {s['name']}"], exposed=False, where=s["name"]))
    if not seg:
        res.append(result("IOS-SEGMENT-ROUTED", "n/a", "no routed SVI with an IoT, guest or OT name"))
    elif not any(r["check"] == "IOS-SEGMENT-ROUTED" for r in res):
        res.append(result("IOS-SEGMENT-ROUTED", "pass", "segmented SVIs are filtered or in their own VRF",
                          [f"interface {s['name']}" for s in seg]))
    return res
