# ============================================================
# Script:       fortios.py
# Purpose:      FortiGate (FortiOS) device facts from the saved "show" output: interfaces and
#               zones (which face the internet and the lines that show it) and the features
#               CVE conditions name (FortiManager access, the admin web UI, SSL VPN).
# Author:       G Talks Tech
# Notes:        Read-only text parsing. Multi-VDOM configs ("config global" + "config vdom /
#               edit X") are flattened: see section().
# ============================================================
from .facts import feature, internet_evidence, new_facts
from .net import is_public, looks_internet, mask_to_prefix
from .parsers import fortios_tree

FEATURES = ("fgfm", "admin_web", "sslvpn")


def section(tree, name):
    """A config section, wherever it sits: top level, 'config global' (multi-VDOM: interfaces,
    admins) or inside 'config vdom / edit X' (policies, VIPs)."""
    out = dict(tree.get(name, {}))
    out.update(tree.get("global", {}).get(name, {}))
    for vd in tree.get("vdom", {}).values():
        out.update(vd.get(name, {}))
    return out


def _access(itf):
    return f"{itf['name']}: set allowaccess {' '.join(itf['allowaccess']) or '(none)'}"


def read(text, dev=None):
    tree = fortios_tree(text)
    facts = new_facts()
    facts["hostname"] = (section(tree, "system global").get("hostname") or [None])[0]

    ifaces = section(tree, "system interface")
    zones = section(tree, "system zone")
    internet_if = set()
    for name, cfg in ifaces.items():
        ip = cfg.get("ip", [])
        addr = f"{ip[0]}/{mask_to_prefix(ip[1])}" if len(ip) >= 2 else None
        public = bool(addr and is_public(addr))
        alias = (cfg.get("alias") or [""])[0]
        why = ("set role wan" if cfg.get("role") == ["wan"] else "public IP" if public else
               "name" if looks_internet(name) or looks_internet(alias) else None)
        itf = {"name": name, "ips": [addr] if addr else [], "public": public,
               "role": (cfg.get("role") or [None])[0], "alias": (cfg.get("alias") or [None])[0],
               "allowaccess": cfg.get("allowaccess", [])}
        facts["interfaces"].append(itf)
        if why and cfg.get("status") != ["down"]:
            internet_if.add(name)
            internet_evidence(itf, [f'edit "{name}"'] + [f"set {k} {' '.join(cfg[k])}" for k in ("role", "ip", "alias")
                                                         if k in cfg], why)
    zone_proof = []
    for zname, z in zones.items():
        members = set(z.get("interface", []))
        if members & internet_if or looks_internet(zname):
            internet_if.add(zname)
            zone_proof.append({"name": zname, "internet_why": "zone with an internet-facing member"
                               if members & internet_if else "name",
                               "internet_evidence": [f'edit "{zname}"', f"set interface {' '.join(z.get('interface', []))}"]})
    facts["internet_interfaces"] = sorted(internet_if)
    facts["zones"] = zone_proof

    inet_itfs = [i for i in facts["interfaces"] if i["name"] in internet_if]
    fgfm = [i for i in facts["interfaces"] if "fgfm" in i["allowaccess"]]
    feature(facts, "fgfm", bool(fgfm), any(i["name"] in internet_if for i in fgfm), None,
            [_access(i) for i in fgfm], "fgfm in an interface's allowaccess" if fgfm else
            "no interface allows fgfm")
    web = [i for i in facts["interfaces"] if {"http", "https"} & set(i["allowaccess"])]
    feature(facts, "admin_web", bool(web), any(i in inet_itfs for i in web), None, [_access(i) for i in web],
            "http or https in an interface's allowaccess" if web else "no interface allows http or https")

    ssl = section(tree, "vpn ssl settings")
    src = ssl.get("source-interface", [])
    ssl_on = bool(src) and ssl.get("status") != ["disable"]
    feature(facts, "sslvpn", ssl_on, ssl_on and any(i in internet_if for i in src), ",".join(src),
            ["config vpn ssl settings"] + [f"set {k} {' '.join(ssl[k])}" for k in ("status", "source-interface")
                                           if k in ssl],
            "SSL VPN listens on " + ", ".join(src) if ssl_on else
            "SSL VPN status disable" if ssl.get("status") == ["disable"] else
            "no source-interface under 'config vpn ssl settings'")

    facts["internet_facing"] = bool(internet_if)
    facts["exposure_reason"] = ("internet-facing: " + ", ".join(sorted(internet_if))) if internet_if \
        else "no WAN-role or public interface found"
    return facts
