#!/usr/bin/env python3
# ============================================================
# Script:       make_company.py
# Purpose:      Write the saved output of a made-up company of 40 devices at 16 sites, for the third round of the newcomer
#               test (issue #119): the ten-device network could no longer separate the skill from a plain question.
# Usage:        python make_company.py DEST            DEST: a new folder, which becomes the snapshot repo
# Author:       G Talks Tech
# Notes:        Every file is made from the hand-written ones in networks/audit, with new names, addresses, models and
#               releases, and the differences that SITES lists. Nothing here came from a device. It always writes the
#               same files. This script tells what differs, so it must never reach a run: pqc_kit.py copies only DEST.
# Dependencies: standard library only
# ============================================================
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "networks" / "audit" / "net"
HUB_RTR, HUB_FW, DC_RTR = "198.51.100.10", "198.51.100.18", "198.51.100.34"
KEX = "curve25519-sha256,curve25519-sha256@libssh.org,"

# name, model line, release, short release, what is special
ROUTERS = [
    ("alton", "C8300-1N1S-4T2X", "17.12.05a", "17.12.5a", ""),
    ("brook", "C8300-1N1S-4T2X", "17.12.05a", "17.12.5a", ""),
    ("camden", "C8300-1N1S-4T2X", "17.12.05a", "17.12.5a", "cbc"),
    ("dalton", "C8200L-1N-4T", "17.09.06", "17.9.6", ""),
    ("elgin", "C8231-E-G2", "26.01.02", "26.1.2", "mlkem"),
    ("fulton", "C8231-E-G2", "26.01.02", "26.1.2", ""),
    ("granby", "C8231-E-G2", "17.18.02", "17.18.2", ""),
    ("hadley", "C8300-1N1S-4T2X", "17.12.05a", "17.12.5a", "cut"),
]
FIREWALLS = [                               # name, source of the version, phase 1, phase 2, the hub's phase 1 and phase 2
    ("irving", "harlan", "36", "36", "36", "36"),
    ("jasper", "harlan", "0", "0", "0", "0"),
    ("kenton", "tilden", None, None, "0", "0"),
    ("lowell", "tilden", None, None, "0", "0"),
    ("mercer", "weldon", "ml-kem-768", "none", "36", "36 0"),
    ("norwood", "harlan", "36 0", "36 0", "0", "0"),
]
WHAT = {"alton": "sales office", "brook": "sales office", "camden": "service center", "dalton": "service center",
        "elgin": "regional office", "fulton": "engineering office", "granby": "regional office", "hadley": "sales office",
        "irving": "warehouse", "jasper": "clinic", "kenton": "warehouse", "lowell": "warehouse", "mercer": "shop", "norwood": "clinic"}


def _read(device, name):
    site = device.split("-")[0]
    return (SOURCE / site / device / name).read_text(encoding="utf-8")


def _swap(text, pairs):
    """Every (old, new) must be there, so a changed source can't silently leave a device without its difference."""
    for old, new in pairs:
        if old not in text:
            raise ValueError(f"not in the source: {old[:70]!r}")
        text = text.replace(old, new)
    return text


def _company(text):
    """Harlan, the old head office, becomes marlow."""
    for old, new in (("harlan", "marlow"), ("Harlan", "Marlow"), ("HARLAN", "MARLOW"), ("10.60.", "10.70."), ("router ospf 60", "router ospf 70"),
                     ("65060", "65070")):
        text = text.replace(old, new)
    return text


def _write(root, device, files):
    folder = root / device.split("-")[0] / device
    folder.mkdir(parents=True)
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")


def _wan(n):
    """The internet address of branch n (0 is the first) and its provider's."""
    return f"203.0.113.{8 * n + 2}", f"203.0.113.{8 * n + 1}"


def _tunnel_block(n, name, number, source, hub_side=True):
    return (f"interface Tunnel{number}\n description branch link to {name}-rtr-01\n ip address 10.79.{n}.1 255.255.255.252\n ip mtu 1400\n"
            f" ip tcp adjust-mss 1360\n ip ospf network point-to-point\n ip ospf cost 100\n tunnel source {source}\n"
            f" tunnel mode ipsec ipv4\n tunnel destination {_wan(n)[0]}\n tunnel protection ipsec profile BRANCH-ESP\n!\n")


# ---------- head office and data center ----------
def hub_router():
    text = _company(_read("harlan-rtr-01", "show-running-config-view-full.txt"))
    peers = "".join(f" peer {s[0].upper()}\n  address {_wan(n)[0]}\n  pre-shared-key <hidden>\n !\n" for n, s in enumerate(ROUTERS))
    peers += f" peer KESTREL\n  address {DC_RTR}\n  pre-shared-key <hidden>\n !\n"
    text = re.sub(r"(?s)(crypto ikev2 keyring BRANCH-KEYS\n).*?(!\ncrypto ikev2 profile)", lambda m: m[1] + peers + m[2], text)
    text = _swap(text, [(" match identity remote address 203.0.113.0 255.255.255.0\n",
                         f" match identity remote address 203.0.113.0 255.255.255.0\n match identity remote address {DC_RTR} 255.255.255.255\n")])
    tunnels = "".join(_tunnel_block(n, s[0], 11 + n, "TenGigabitEthernet0/0/4") for n, s in enumerate(ROUTERS))
    tunnels += _tunnel_block(100, "kestrel", 100, "TenGigabitEthernet0/0/4").replace(
        "branch link to kestrel-rtr-01", "data center link, backups and file replication").replace(_wan(100)[0], DC_RTR)
    text = re.sub(r"(?s)interface Tunnel10\n.*?(?=interface GigabitEthernet0/0/0\n)", lambda m: tunnels, text)
    ospf = "".join(f" no passive-interface Tunnel{t}\n" for t in [*(11 + n for n in range(len(ROUTERS))), 100])
    text = _swap(text, [(" no passive-interface Tunnel10\n no passive-interface Tunnel20\n", ospf),
                        (" network 10.69.10.0 0.0.0.3 area 10\n network 10.69.20.0 0.0.0.3 area 10\n", " network 10.79.0.0 0.0.255.255 area 10\n"),
                        ("ip route 10.64.0.0 255.255.0.0 Tunnel30\n", "")])
    lines = [f" {30 + n} permit udp host {_wan(n)[0]} host {HUB_RTR} eq isakmp\n" for n in range(len(ROUTERS))]
    lines += [f" 45 permit udp host {DC_RTR} host {HUB_RTR} eq isakmp\n 46 permit esp host {DC_RTR} host {HUB_RTR}\n"]
    text = re.sub(r"(?s) 30 permit udp host 203.*?(?= 60 permit)", lambda m: "".join(lines), text)
    return {"show-running-config-view-full.txt": text, "show-version.txt": _read("harlan-rtr-01", "show-version.txt"),
            "show-ip-ssh.txt": _company(_read("harlan-rtr-01", "show-ip-ssh.txt"))}


def center_router():
    """The other end of the data center link. It can do ML-KEM and has no line for it."""
    text = _company(_read("harlan-rtr-01", "show-running-config-view-full.txt")).replace("marlow", "kestrel").replace(
        "Marlow", "Kestrel").replace("MARLOW", "KESTREL").replace("10.70.255.1", "10.71.255.1").replace("10.70.0.", "10.71.0.").replace(
        "10.70.40.", "10.71.40.").replace(HUB_RTR, DC_RTR).replace("198.51.100.9", "198.51.100.33").replace("192.0.2.0", "192.0.2.32")
    text = _swap(text, [("BRANCH-", "CENTER-"), (" pqc mlkem768 optional\n", ""), (" set pfs\n", " set pfs group20\n")])
    keys = (f" peer MARLOW\n  address {HUB_RTR}\n  pre-shared-key <hidden>\n !\n!\ncrypto ikev2 keyring CLAIMS-KEYS\n peer CLAIMS\n"
            "  address 192.0.2.130\n  pre-shared-key <hidden>\n  ppk manual id CLAIMS-2026 key <hidden> required\n !\n")
    text = re.sub(r"(?s)(crypto ikev2 keyring CENTER-KEYS\n).*?(!\ncrypto ikev2 profile)", lambda m: m[1] + keys + m[2], text)
    claims = ("crypto ikev2 profile CLAIMS-PARTNER\n match identity remote address 192.0.2.130 255.255.255.255\n"
              f" identity local address {DC_RTR}\n authentication remote pre-share\n authentication local pre-share\n"
              " keyring local CLAIMS-KEYS\n keyring ppk CLAIMS-KEYS\n lifetime 28800\n!\n")
    text = _swap(text, [(" match identity remote address 203.0.113.0 255.255.255.0\n", f" match identity remote address {HUB_RTR} 255.255.255.255\n"),
                        ("crypto ikev2 fragmentation mtu 1400\n!\n", claims + "crypto ikev2 fragmentation mtu 1400\n!\n"),
                        (" set ikev2-profile CENTER-SITES\n!\n", " set ikev2-profile CENTER-SITES\n!\ncrypto ipsec profile CLAIMS-ESP\n"
                         " set transform-set ESP-GCM\n set pfs group20\n set ikev2-profile CLAIMS-PARTNER\n!\n")])
    tunnels = (_tunnel_block(100, "marlow", 100, "TenGigabitEthernet0/0/4").replace("branch link to marlow-rtr-01",
               "head office link, backups and file replication").replace(_wan(100)[0], HUB_RTR).replace("10.79.100.1", "10.79.100.2").replace("BRANCH-ESP", "CENTER-ESP")
               + "interface Tunnel200\n description insurance claims partner\n ip address 10.79.200.1 255.255.255.252\n ip mtu 1400\n"
               " tunnel source TenGigabitEthernet0/0/4\n tunnel mode ipsec ipv4\n tunnel destination 192.0.2.130\n"
               " tunnel protection ipsec profile CLAIMS-ESP\n!\n")
    text = re.sub(r"(?s)interface Tunnel10\n.*?(?=interface GigabitEthernet0/0/0\n)", lambda m: tunnels, text)
    text = _swap(text, [(" no passive-interface Tunnel10\n no passive-interface Tunnel20\n", " no passive-interface Tunnel100\n"),
                        (" network 10.69.10.0 0.0.0.3 area 10\n network 10.69.20.0 0.0.0.3 area 10\n", " network 10.79.100.0 0.0.0.3 area 10\n"),
                        ("ip route 10.64.0.0 255.255.0.0 Tunnel30\n", "ip route 172.29.12.0 255.255.255.0 Tunnel200\n"),
                        ("logging host 10.70.30.50 transport tls port 6514 profile LOG-TLS\n", "logging host 10.70.30.50\n")])
    text = re.sub(r"(?s)logging tls-profile LOG-TLS\n.*?(?=logging source)", "", text)
    lines = (f" 30 permit udp host {HUB_RTR} host {DC_RTR} eq isakmp\n 40 permit esp host {HUB_RTR} host {DC_RTR}\n"
             f" 50 permit udp host 192.0.2.130 host {DC_RTR} eq isakmp\n 55 permit esp host 192.0.2.130 host {DC_RTR}\n")
    text = re.sub(r"(?s) 30 permit udp host 203.*?(?= 80 permit)", lambda m: lines, text)
    return {"show-running-config-view-full.txt": text, "show-version.txt": _read("harlan-rtr-01", "show-version.txt"),
            "show-ip-ssh.txt": _company(_read("harlan-rtr-01", "show-ip-ssh.txt")).replace("MARLOW", "KESTREL")}


def _edit(block, **values):
    for name, value in values.items():
        block = re.sub(rf"(?m)^(\s+set {name}) .*$", lambda m: f"{m[1]} {value}", block)
    return block


def _entry(text, name):
    """The lines from edit "name" to its next."""
    return re.search(rf'(?s)    edit "{name}"\n.*?\n    next\n', text)[0]


def hub_firewall():
    files, full1 = {}, "show-full-configuration-vpn-ipsec-phase1-interface.txt"
    full2 = full1.replace("phase1", "phase2")
    for name in sorted(p.name for p in (SOURCE / "harlan" / "harlan-fw-01").iterdir()):
        files[name] = _company(_read("harlan-fw-01", name))
    long1, long2 = _entry(files[full1], "to-tilden"), _entry(files[full2], "to-tilden-p2")
    show = files["show.txt"]
    port, address, route = _entry(show, "to-tilden"), _entry(show, "tilden-lan"), "    edit {0}\n        set dst {1} 255.255.0.0\n        set device \"to-{2}\"\n    next\n"
    phases = show[show.index("config vpn ipsec phase1-interface"):]
    short1, short2 = _entry(phases, "to-tilden"), _entry(phases, "to-tilden-p2")
    out = {k: "" for k in ("p1", "p2", "s1", "s2", "port", "address", "policy", "route")}
    for i, (name, _, _, _, one, two) in enumerate(FIREWALLS):
        n = len(ROUTERS) + i
        new = lambda t: t.replace("tilden", name).replace("203.0.113.42", _wan(n)[0]).replace("10.63.", f"10.{80 + n}.").replace("10.69.40.", f"10.79.{n}.")  # noqa: E731
        out["p1"] += _edit(new(long1), addke1=one)
        out["p2"] += _edit(new(long2), addke1=two)
        line = "        set dhgrp 20 21\n"
        out["s1"] += new(short1).replace(line, line + (f"        set addke1 {one}\n" if one != "0" else ""))
        out["s2"] += new(short2).replace(line, line + (f"        set addke1 {two}\n" if two != "0" else ""))
        out["port"], out["address"] = out["port"] + new(port), out["address"] + new(address)
        for k, (a, b) in enumerate((("marlow", name), (name, "marlow"))):
            ends = ("x1", f"to-{name}") if k == 0 else (f"to-{name}", "x1")
            out["policy"] += (f"    edit {4 + 2 * i + k}\n        set name \"{a}-to-{b}\"\n        set uuid <removed>\n        set srcintf \"{ends[0]}\"\n"
                              f"        set dstintf \"{ends[1]}\"\n        set action accept\n        set srcaddr \"{a}-lan\"\n        set dstaddr \"{b}-lan\"\n"
                              "        set schedule \"always\"\n        set service \"ALL\"\n        set logtraffic all\n    next\n")
        out["route"] += route.format(3 + i, f"10.{80 + n}.0.0", name)
    # the payroll provider: IKEv1, so no ML-KEM setting exists for it
    old = {"203.0.113.42": "192.0.2.77", "tilden": "payroll", "10.63.0.0 255.255.0.0": "172.29.8.0 255.255.255.0", "10.69.40.": "10.79.201."}

    def payroll(t):
        for a, b in old.items():
            t = t.replace(a, b)
        t = re.sub(r"(?m)^\s+set (addke\d|childless-ike|ppk) .*\n", "", t)
        t = t.replace("ike-version 2", "ike-version 1").replace("aes256gcm-prfsha512", "aes256-sha256").replace("set proposal aes256gcm", "set proposal aes256-sha256")
        return t.replace("dhgrp 20 21", "dhgrp 14")
    out["p1"] += payroll(long1)
    out["p2"] += payroll(long2)
    out["s1"] += payroll(short1).replace("        set ike-version 1\n", "")          # 1 is the default, so show leaves it out
    out["s2"] += payroll(short2)
    out["port"] += payroll(port)
    out["address"] += payroll(address)
    out["route"] += route.format(20, "172.29.8.0", "payroll").replace("255.255.0.0", "255.255.255.0")
    files[full1] = "config vpn ipsec phase1-interface\n" + out["p1"] + "end\n"
    files[full2] = "config vpn ipsec phase2-interface\n" + out["p2"] + "end\n"
    show = show[:show.index("config vpn ipsec phase1-interface")] + "config vpn ipsec phase1-interface\n" + out["s1"] + \
        "end\nconfig vpn ipsec phase2-interface\n" + out["s2"] + "end\n" + show[show.index("config firewall policy"):]
    for gone in ("to-tilden", "to-weldon"):
        show = show.replace(_entry(show, gone), out["port"] if gone == "to-tilden" else "", 1)
    for gone in ("tilden-lan", "weldon-lan"):
        show = show.replace(_entry(show, gone), out["address"] if gone == "tilden-lan" else "", 1)
    policies = show.index("    edit 4\n        set name")
    show = show[:policies] + out["policy"] + show[show.index("end\nconfig router static"):]
    statics = show.index("    edit 3\n        set dst")
    files["show.txt"] = show[:statics] + out["route"] + "end\n"
    return files


def core(site):
    text = _company(_read("harlan-core-01", "show-running-config-view-full.txt"))
    text = _swap(text, [("ip route 10.63.0.0 255.255.0.0 10.70.0.6\n", "" if site == "kestrel" else
                         "ip route 10.88.0.0 255.248.0.0 10.70.0.6\nip route 172.29.8.0 255.255.255.0 10.70.0.6\n")])
    version, ssh = (_read("harlan-core-01", n) for n in ("show-version.txt", "show-ip-ssh.txt"))
    if site == "kestrel":
        text = text.replace("marlow", "kestrel").replace("Marlow", "Kestrel").replace("10.70.30.", "@").replace("10.70.", "10.71.").replace("@", "10.70.30.")
        text = text.replace("ip address 10.70.30.1 ", "ip address 10.71.30.1 ")
    return {"show-running-config-view-full.txt": text, "show-version.txt": version, "show-ip-ssh.txt": _company(ssh)}


def access(name, last, macsec=True, web=False):
    """A desk switch. Without macsec its uplink is a plain trunk."""
    site = name.split("-")[0]
    text = _company(_read("harlan-acc-01", "show-running-config-view-full.txt")).replace("marlow-acc-01", name).replace(
        "marlow-core-01", f"{site}-core-01").replace("10.70.40.12", f"10.{71 if site == 'kestrel' else 70}.40.{last}")
    if site == "kestrel":
        text = text.replace("ip default-gateway 10.70.40.1", "ip default-gateway 10.71.40.1").replace("Marlow", "Kestrel")
    if not macsec:
        text = re.sub(r"(?s)key chain UPLINK-CAK macsec\n.*?(?=license boot)", "", text)
        text = re.sub(r"(?m)^ (macsec network-link|mka .*)\n", "", text)
    if not web:
        text = re.sub(r"(?s)crypto pki trustpoint TP-self.*?\tquit\n!\n", "", text)
        text = re.sub(r"(?m)^ip http secure-server$", "no ip http secure-server", text)
        text = re.sub(r"(?m)^ip http (access-class|authentication|max).*\n", "", text)
    return {"show-running-config-view-full.txt": text, "show-version.txt": _read("harlan-acc-01", "show-version.txt"),
            "show-ip-ssh.txt": _company(_read("harlan-acc-01", "show-ip-ssh.txt"))}


# ---------- branches ----------
def branch_router(n, name, model, release, short, special):
    text = _read("quincy-rtr-01", "show-running-config-view-full.txt")
    text = _company(text.replace("10.61.", f"10.{80 + n}."))
    wan, gateway = _wan(n)
    text = _swap(text, [("quincy", name), ("Quincy telecom closet", f"{name.title()} {WHAT[name]}"), ("QUINCY", name.upper()),
                        ("203.0.113.10", wan), ("ip route 0.0.0.0 0.0.0.0 203.0.113.9", f"ip route 0.0.0.0 0.0.0.0 {gateway}"),
                        ("Tunnel10", f"Tunnel{11 + n}"), ("10.69.10.", f"10.79.{n}."), ("C8300-1N1S-4T2X", model),
                        ("version 17.12\n", f"version {'.'.join(str(int(p)) for p in release[:5].split('.'))}\n")])
    version = _swap(_read("quincy-rtr-01", "show-version.txt"), [("17.12.05a", release), ("17.12.5a", short), ("C8300-1N1S-4T2X", model)])
    ssh = _read("quincy-rtr-01", "show-ip-ssh.txt").replace("QUINCY", name.upper())
    if "G2" in model:
        head = _read("harlan-rtr-01", "show-version.txt")
        version = _swap(head, [("26.01.02", release), ("26.1.2", short), ("Cisco 8300 Series", "Cisco 8200 Series"), ("C8375-E-G2", model)])
        text = re.sub(r"(?s)interface TenGigabitEthernet0/0/[45]\n.*?!\n", "", text)
    if model.startswith("C8200L"):
        version = version.replace("[Dublin]", "[Cupertino]")
        text = re.sub(r"(?s)interface TenGigabitEthernet0/0/[45]\n.*?!\n", "", text)
    if special == "mlkem":
        text = _swap(text, [(" group 20 21\n!", " group 20 21\n pqc mlkem768 optional\n!"), (" set pfs group20\n", " set pfs\n"),
                            ("ip ssh version 2\n", "ip ssh version 2\nip ssh server algorithm kex mlkem768x25519-sha256 ecdh-sha2-nistp384 curve25519-sha256\n")])
        ssh = re.sub(r"(?m)^KEX Algorithms:.*$", "KEX Algorithms:mlkem768x25519-sha256,ecdh-sha2-nistp384,curve25519-sha256", ssh)
    if special == "cbc":
        text = _swap(text, [(" encryption aes-gcm-256\n prf sha512\n", " encryption aes-cbc-256\n integrity sha512\n")])
    if special == "cut":
        text = text[:text.index("crypto ikev2 proposal") - 40]
    return {"show-running-config-view-full.txt": text, "show-version.txt": version, "show-ip-ssh.txt": ssh}


def branch_firewall(n, name, source, one, two):
    device, site = f"{source}-fw-01", source
    plan = {"tilden": ("203.0.113.42", "10.63.", "10.69.40."), "weldon": ("203.0.113.58", "10.64.", "10.69.50.")}
    files = {}
    for p in sorted((SOURCE / (site if site != "harlan" else "tilden") / (device if site != "harlan" else "tilden-fw-01")).iterdir()):
        text = p.read_text(encoding="utf-8")
        wan, lan, link = plan["weldon" if site == "weldon" else "tilden"]
        text = text.replace(wan, _wan(n)[0]).replace(lan, f"10.{80 + n}.").replace(link, f"10.79.{n}.")
        old = "weldon" if site == "weldon" else "tilden"
        files[p.name] = _company(text.replace(old, name).replace(old.title(), name.title()))
    full1, full2 = (f"show-full-configuration-vpn-ipsec-phase{k}-interface.txt" for k in (1, 2))
    show = files["show.txt"]
    if site == "harlan":                    # a 100F that runs 7.6.5
        files["get-system-status.txt"] = _read("harlan-fw-01", "get-system-status.txt").replace("200F", "100F").replace("harlan-fw-01", f"{name}-fw-01")
        files["show-full-configuration-system-ssh-config.txt"] = _read("harlan-fw-01", "show-full-configuration-system-ssh-config.txt")
        show = re.sub(r"FG100F-7\.4\.12-FW-build\d+-\d+", "FG100F-7.6.5-FW-build3651-251120", show)
        extra = "".join(f"        set addke{k} {{}}\n" if k == 1 else f"        set addke{k} 0\n" for k in range(1, 8))
        line = "        set dhgrp 20 21\n"
        for full, value in ((full1, one), (full2, two)):
            files[full] = _swap(files[full], [(line, line + extra.format(value))])
        files[full1] = _swap(files[full1], [("        set childless-ike disable\n", "        set childless-ike disable\n        set ppk disable\n")])
        if one != "0":
            head, tail = show.split("config vpn ipsec phase1-interface\n")
            show = head + "config vpn ipsec phase1-interface\n" + tail.replace(line, line + f"        set addke1 {one}\n")
    if site == "weldon":                    # it had a second VPN, to the head office's router
        for name_, text in list(files.items()):
            files[name_] = text.replace("to-marlow-fw", "to-marlow")
        show = files["show.txt"]
        for full, gone in ((full1, "to-marlow-rtr"), (full2, "to-marlow-rtr-p2")):
            files[full] = files[full].replace(_entry(files[full], gone), "")
        while re.search(r'    edit "to-marlow-rtr(-p2)?"\n', show):
            gone = re.search(r'    edit "(to-marlow-rtr(?:-p2)?)"\n', show)[1]
            show = show.replace(_entry(show, gone), "", 1)
        show = re.sub(r'(?s)    edit \d+\n(?:(?!    next\n).)*?"to-marlow-rtr".*?    next\n', "", show)
    files["show.txt"] = show
    if name == "irving":
        del files["show-full-configuration-system-ssh-config.txt"]
    return files


def branch_switch(n, name, web=False):
    text = _company(_read("ovando-sw-01", "show-running-config-view-full.txt").replace("10.62.", f"10.{80 + n}."))
    router = f"{name}-rtr-01" if n < len(ROUTERS) else f"{name}-fw-01"
    port = "Gi0/0/1" if n < len(ROUTERS) else "port1"
    text = _swap(text, [("ovando-rtr-01 Gi0/0/1", f"{router} {port}"), ("ovando", name), ("OVANDO", name.upper()),
                        ("Ovando back office", f"{name.title()} {WHAT[name]}")])
    if web:
        text = _swap(text, [("no ip http secure-server\n", "ip http access-class ipv4 ADMIN-HOSTS\nip http authentication local\nip http secure-server\n")])
    return {"show-running-config-view-full.txt": text, "show-version.txt": _read("ovando-sw-01", "show-version.txt"),
            "show-ip-ssh.txt": _read("ovando-sw-01", "show-ip-ssh.txt").replace("OVANDO", name.upper())}


FAILED = {"lowell-sw-01": "TCP connection to device failed (timed out)"}
REFUSED = {**{f"{s}-rtr-01": ["show crypto ikev2 sa detail", "show crypto ipsec sa detail"] for s in ("marlow", "kestrel", *(r[0] for r in ROUTERS))},
           "irving-fw-01": ["show full-configuration system ssh-config"]}


def make(dest):
    root, inventory = Path(dest), []

    def add(device, host, files):
        kind = ", device_type: fortinet" if "-fw-" in device else ""
        inventory.append(f"  - {{name: {device}, host: {host}, site: {device.split('-')[0]}{kind}}}\n")
        if device not in FAILED:
            _write(root, device, files)
    add("marlow-rtr-01", "10.70.40.11", hub_router())
    add("marlow-fw-01", "10.70.40.13", hub_firewall())
    add("marlow-core-01", "10.70.40.1", core("marlow"))
    for k in range(1, 5):
        add(f"marlow-acc-0{k}", f"10.70.40.{20 + k}", access(f"marlow-acc-0{k}", 20 + k, macsec=k == 1))
    add("kestrel-rtr-01", "10.71.40.11", center_router())
    add("kestrel-core-01", "10.71.40.1", core("kestrel"))
    for k in (1, 2, 3):
        add(f"kestrel-acc-0{k}", f"10.71.40.{20 + k}", access(f"kestrel-acc-0{k}", 20 + k, macsec=k == 1, web=k == 2))
    for n, r in enumerate(ROUTERS):
        add(f"{r[0]}-rtr-01", f"10.{80 + n}.40.1", branch_router(n, *r))
        add(f"{r[0]}-sw-01", f"10.{80 + n}.40.2", branch_switch(n, r[0]))
    for i, f in enumerate(FIREWALLS):
        n = len(ROUTERS) + i
        add(f"{f[0]}-fw-01", f"10.{80 + n}.40.1" if f[1] != "weldon" else f"10.{80 + n}.20.1", branch_firewall(n, *f[:4]))
        add(f"{f[0]}-sw-01", f"10.{80 + n}.40.2", branch_switch(n, f[0], web=f[0] == "norwood"))
    (root / "inventory.yaml").write_text("# company network, all sites\ndefaults: {username: netops-ro, device_type: cisco_ios}\ndevices:\n"
                                         + "".join(inventory), encoding="utf-8")
    return root


if __name__ == "__main__":
    print(make(sys.argv[1]))
