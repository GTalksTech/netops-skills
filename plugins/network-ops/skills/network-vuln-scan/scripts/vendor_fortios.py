# ============================================================
# Script:       vendor_fortios.py
# Purpose:      FortiGate (FortiOS): facts and config checks from the saved "show" output.
# Author:       G Talks Tech
# Notes:        Read-only. Multi-VDOM configs ("config global" + "config vdom / edit X")
#               are flattened: policies of every VDOM are checked together. Management-plane
#               hardening checks (lockout, timeout, TLS, 2FA, logging...) are in fgt_hardening.py.
# ============================================================
import re

from common import (RISKY_PORTS, fails, feature, finding, is_public, is_segmented, looks_internet,
                    mask_to_prefix, new_facts, result)
import fgt_hardening
from parsers import fortios_tree

MGMT = {"http", "https", "ssh", "telnet", "snmp"}
ANY_ADDR = {"all", "any", "all6", "any6"}
POLICY_CHECKS = ("FGT-ANY-ANY", "FGT-INBOUND-ANY-SERVICE", "FGT-NO-LOG", "FGT-INBOUND-NO-IPS",
                 "FGT-VIP-RISKY", "FGT-SEGMENT")
CHECKS = ("FGT-MGMT-ON-WAN", "FGT-ADMIN-NO-TRUSTHOST") + POLICY_CHECKS + fgt_hardening.CHECKS


def _section(tree, name):
    """A config section, wherever it sits: top level, 'config global' (multi-VDOM: interfaces,
    admins) or inside 'config vdom / edit X' (policies, VIPs)."""
    out = dict(tree.get(name, {}))
    out.update(tree.get("global", {}).get(name, {}))
    for vd in tree.get("vdom", {}).values():
        out.update(vd.get(name, {}))
    return out


def _ports(spec):
    """'3389' or '3389-3390' or '' -> set of ints (empty = unknown)."""
    out = set()
    for part in spec:
        m = re.match(r"(\d+)(?:-(\d+))?", part)
        if m:
            a, b = int(m.group(1)), int(m.group(2) or m.group(1))
            out |= set(range(a, min(b, a + 2000) + 1))
    return out


def _limited_sources(names, addrs, groups, depth=0):
    """True when every source address is a named subnet that is private or no wider than a /24.
    Such a policy admits a few known networks (a branch, a tunnel), not the internet.
    'all', FQDN, geography, wildcard, ranges and unknown names count as not limited."""
    if not names or depth > 5:
        return False
    for n in names:
        if n in ANY_ADDR:
            return False
        if n in groups:
            if not _limited_sources(groups[n], addrs, groups, depth + 1):
                return False
            continue
        a = addrs.get(n)
        if a is None or a.get("type", ["ipmask"]) != ["ipmask"] or len(a.get("subnet", [])) < 2:
            return False
        prefix = mask_to_prefix(a["subnet"][1])
        if prefix is None or (is_public(a["subnet"][0]) and prefix < 24):
            return False
    return True


def analyze(text, dev):
    tree = fortios_tree(text)
    facts = new_facts()
    found = []
    facts["hostname"] = (_section(tree, "system global").get("hostname") or [None])[0]

    ifaces = _section(tree, "system interface")
    zones = _section(tree, "system zone")
    internet_if = set()
    for name, cfg in ifaces.items():
        ip = cfg.get("ip", [])
        addr = f"{ip[0]}/{mask_to_prefix(ip[1])}" if len(ip) >= 2 else None
        public = bool(addr and is_public(addr))
        wan = cfg.get("role") == ["wan"] or public or looks_internet(name) or looks_internet(
            (cfg.get("alias") or [""])[0])
        facts["interfaces"].append({"name": name, "ips": [addr] if addr else [], "public": public,
                                    "role": (cfg.get("role") or [None])[0],
                                    "alias": (cfg.get("alias") or [None])[0],
                                    "allowaccess": cfg.get("allowaccess", [])})
        if wan and cfg.get("status") != ["down"]:
            internet_if.add(name)
    for zname, z in zones.items():
        members = set(z.get("interface", []))
        if members & internet_if or looks_internet(zname):
            internet_if.add(zname)
    facts["internet_interfaces"] = sorted(internet_if)

    def is_inet(intfs):
        return any(i in internet_if for i in intfs)

    def segmented(intfs):
        for i in intfs:
            alias = (ifaces.get(i, {}).get("alias") or [""])[0]
            if is_segmented(i, alias):
                return True
        return False

    # --- management on internet-facing interfaces ---
    admin_web_inet = False
    for itf in facts["interfaces"]:
        bad = MGMT & set(itf["allowaccess"])
        if itf["name"] in internet_if and bad:
            admin_web_inet |= bool({"http", "https"} & bad)
            found.append(finding("FGT-MGMT-ON-WAN",
                                 f"{itf['name']} ({itf['ips'][0] if itf['ips'] else 'no IP'}) allows "
                                 + " ".join(sorted(bad)),
                                 [f"set allowaccess {' '.join(itf['allowaccess'])}"], exposed=True,
                                 where=itf["name"]))
    if not facts["interfaces"]:
        found.append(result("FGT-MGMT-ON-WAN", "not-visible", "no interfaces in the saved config"))
    elif not internet_if:
        found.append(result("FGT-MGMT-ON-WAN", "n/a", "no internet-facing interface"))
    elif not any(r["check"] == "FGT-MGMT-ON-WAN" for r in found):
        found.append(result("FGT-MGMT-ON-WAN", "pass", "no HTTP, HTTPS, SSH, Telnet or SNMP admin access on "
                            + ", ".join(sorted(internet_if)),
                            [f"{i['name']}: set allowaccess {' '.join(i['allowaccess']) or '(none)'}"
                             for i in facts["interfaces"] if i["name"] in internet_if]))
    feature(facts, "fgfm", any("fgfm" in i["allowaccess"] for i in facts["interfaces"]),
            any("fgfm" in i["allowaccess"] for i in facts["interfaces"] if i["name"] in internet_if))
    any_admin_web = any({"http", "https"} & set(i["allowaccess"]) for i in facts["interfaces"])
    feature(facts, "admin_web", any_admin_web, admin_web_inet)

    ssl = _section(tree, "vpn ssl settings")
    ssl_on = bool(ssl.get("source-interface")) and ssl.get("status") != ["disable"]
    feature(facts, "sslvpn", ssl_on, ssl_on and is_inet(ssl.get("source-interface", [])),
            ",".join(ssl.get("source-interface", [])))

    # --- admins ---
    wan_admin = any({"https", "http", "ssh", "telnet"} & set(i["allowaccess"])
                    for i in facts["interfaces"] if i["name"] in internet_if)
    admins = _section(tree, "system admin")
    for name, cfg in admins.items():
        if not any(k.startswith("trusthost") or k.startswith("ip6-trusthost") for k in cfg):
            found.append(finding("FGT-ADMIN-NO-TRUSTHOST", f"admin '{name}' has no trusted hosts",
                                 [f'edit "{name}"'], exposed=wan_admin, where=name))
    partial = list(admins) == [dev.get("username")]
    if not admins:
        found.append(result("FGT-ADMIN-NO-TRUSTHOST", "not-visible", "'config system admin' is not in the "
                            "saved config"))
    elif not any(r["check"] == "FGT-ADMIN-NO-TRUSTHOST" for r in found):
        found.append(result("FGT-ADMIN-NO-TRUSTHOST", "not-visible" if partial else "pass",
                            f"only the snapshot account is visible (it has trusted hosts): the other admins "
                            "were not checked" if partial else f"all {len(admins)} admin accounts have trusted hosts",
                            [f'edit "{n}"' for n in admins]))
    if partial:
        # A non-super-admin profile is shown only its own admin entry, so the other admins
        # (including the built-in 'admin') were not checked.
        facts["notes"].append(f"only the snapshot account '{dev.get('username')}' is visible under "
                              "'config system admin': trusted hosts of the other admin accounts were not "
                              "checked. Check them by hand with 'show system admin' as a super admin.")

    # --- policies ---
    addrs = _section(tree, "firewall address")
    addrgrp = {g: v.get("member", []) for g, v in _section(tree, "firewall addrgrp").items()}
    vips = _section(tree, "firewall vip")
    vipgrp = {g: v.get("member", []) for g, v in _section(tree, "firewall vipgrp").items()}
    policies = _section(tree, "firewall policy")
    # network-vuln-scan reads device facts only (dev _config_checks False): the policy checks and the
    # hardening module (fgt_hardening.py) are parked (ADR 0001) and not run.
    run_checks = dev.get("_config_checks", True)
    for pid, p in (policies.items() if run_checks else ()):
        if p.get("action") != ["accept"] or p.get("status") == ["disable"]:
            continue
        src, dst = p.get("srcintf", []), p.get("dstintf", [])
        sa, da, svc = set(p.get("srcaddr", [])), set(p.get("dstaddr", [])), set(p.get("service", []))
        label = f"policy {pid}" + (f" '{p['name'][0]}'" if p.get("name") else "")
        ev = [f"srcintf {' '.join(src)} -> dstintf {' '.join(dst)}", f"srcaddr {' '.join(sa)}",
              f"dstaddr {' '.join(da)}", f"service {' '.join(svc)}"]
        inbound = (is_inet(src) or "any" in src) and not is_inet(dst)
        any_svc = "ALL" in svc
        outbound = is_inet(dst) and not is_inet(src) and "any" not in src
        seg = segmented(src) and not is_inet(dst) and not segmented(dst) and any_svc and bool(da & ANY_ADDR)
        # Inbound from the WAN side but only from named private or small subnets (a branch, a
        # tunnel): still flagged, but not reachable from the internet at large.
        limited = inbound and p.get("srcaddr-negate") != ["enable"] and _limited_sources(
            p.get("srcaddr", []), addrs, addrgrp)
        origin = f"from the WAN side, limited to {' '.join(sorted(sa))}" if limited else "from internet"
        if seg:
            found.append(finding("FGT-SEGMENT", f"{label}: {' '.join(src)} -> {' '.join(dst)}, "
                                 "all destinations, service ALL", ev, exposed=False, where=label))
        elif sa <= ANY_ADDR and da <= ANY_ADDR and any_svc and not outbound:
            # Outbound LAN -> internet all/all/ALL is the usual default and is not flagged here.
            found.append(finding("FGT-ANY-ANY", f"{label}: all -> all, service ALL", ev,
                                 exposed=inbound or "any" in src, where=label))
        elif inbound and any_svc:
            found.append(finding("FGT-INBOUND-ANY-SERVICE", f"{label}: {origin}, service ALL", ev,
                                 exposed=not limited, where=label))
        if p.get("logtraffic") == ["disable"]:
            found.append(finding("FGT-NO-LOG", f"{label}: logtraffic disable", ev, exposed=inbound,
                                 where=label))
        if inbound and not p.get("ips-sensor") and not p.get("profile-group"):
            found.append(finding("FGT-INBOUND-NO-IPS", f"{label}: inbound {origin}, no IPS sensor",
                                 ev, exposed=not limited, where=label))
        if inbound:
            members = set(da) | {m for g in da & set(vipgrp) for m in vipgrp[g]}
            for vname in members & set(vips):
                v = vips[vname]
                ext = v.get("extintf", ["any"])
                if not (is_inet(ext) or ext == ["any"]):
                    continue
                mapped = " ".join(v.get("mappedip", []))
                if v.get("portforward") != ["enable"]:
                    found.append(finding("FGT-VIP-RISKY",
                                         f"VIP '{vname}' maps {v.get('extip', ['?'])[0]} to {mapped} on ALL "
                                         f"ports, used by {label}", ev, exposed=True, where=vname))
                    continue
                ports = _ports(v.get("extport", [])) | _ports(v.get("mappedport", []))
                risky = sorted({RISKY_PORTS[x] for x in ports if x in RISKY_PORTS})
                if risky:
                    found.append(finding("FGT-VIP-RISKY",
                                         f"VIP '{vname}' publishes {', '.join(risky)} ({mapped}) to the "
                                         f"internet, used by {label}", ev, exposed=True, where=vname))

    # Every policy check that found nothing: pass, or n/a when there is nothing for it to look at.
    for c in (POLICY_CHECKS if run_checks else ()):
        if any(r["check"] == c for r in found):
            continue
        if not policies:
            found.append(result(c, "not-visible", "'config firewall policy' is not in the saved config"))
        elif c == "FGT-VIP-RISKY" and not vips:
            found.append(result(c, "n/a", "no VIP (destination NAT) objects"))
        elif c == "FGT-SEGMENT" and not segmented(list(ifaces)):
            found.append(result(c, "n/a", "no interface with an IoT, guest or OT name"))
        else:
            n = sum(1 for p in policies.values() if p.get("action") == ["accept"] and p.get("status") != ["disable"])
            found.append(result(c, "pass", f"{n} active accept policies checked, none match"))

    # --- management-plane hardening (R7): fgt_hardening.py ---
    if run_checks:
        found += fgt_hardening.analyze(tree, text, dev, _section, ifaces, zones, internet_if, policies, vips,
                                       vipgrp)

    facts["internet_facing"] = bool(internet_if)
    facts["exposure_reason"] = ("internet-facing: " + ", ".join(sorted(internet_if))) if internet_if \
        else "no WAN-role or public interface found"
    facts["results"] = found
    return facts, fails(found)
