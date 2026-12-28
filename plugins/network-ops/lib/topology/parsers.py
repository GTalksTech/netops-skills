# ============================================================
# Module:       topology.parsers
# Purpose:      Text parsers for the saved show output a topology is built from: CDP and LLDP
#               neighbors, interface addresses (Cisco config, FortiOS config, Gaia config), interface
#               descriptions, trunks, VLANs and port-channels. Each takes raw text and returns
#               plain data; interface names come back in their long form (Ethernet0/1).
# Author:       G Talks Tech
# ============================================================
import ipaddress
import re
from collections import defaultdict

ABBREV = [
    (r"^(Et|Eth)(?=\d)", "Ethernet"),
    (r"^Gi(?=\d)", "GigabitEthernet"),
    (r"^Fa(?=\d)", "FastEthernet"),
    (r"^Te(?=\d)", "TenGigabitEthernet"),
    (r"^Twe(?=\d)", "TwentyFiveGigE"),
    (r"^Fo(?=\d)", "FortyGigabitEthernet"),
    (r"^Hu(?=\d)", "HundredGigE"),
    (r"^Po(?=\d)", "Port-channel"),
    (r"^Lo(?=\d)", "Loopback"),
    (r"^Tu(?=\d)", "Tunnel"),
    (r"^Vl(?=\d)", "Vlan"),
]
SHORT = [("TwentyFiveGigE", "Twe"), ("TenGigabitEthernet", "Te"), ("GigabitEthernet", "Gi"),
         ("FastEthernet", "Fa"), ("FortyGigabitEthernet", "Fo"), ("HundredGigE", "Hu"),
         ("Port-channel", "Po"), ("Ethernet", "Et"), ("Tunnel", "Tu"), ("Loopback", "Lo"), ("Vlan", "Vl")]


def norm_intf(name):
    """Long interface name: Gi1/0/1 -> GigabitEthernet1/0/1. Unknown names are left as they are."""
    name = str(name).strip().strip('"')
    for pat, full in ABBREV:
        if re.match(pat, name):
            return re.sub(pat, full, name)
    return name


def short_intf(name):
    """Short interface name for labels: GigabitEthernet1/0/1 -> Gi1/0/1."""
    for full, short in SHORT:
        if name.startswith(full):
            return short + name[len(full):]
    return name


def short_host(name):
    """Drop the domain: hq-core-sw-01.gtt.lab -> hq-core-sw-01. IP addresses are left alone."""
    name = str(name).strip().strip('"')
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        return name.split(".")[0]


# ---------- neighbors ----------
LLDP_CAPS = {"other": "O", "repeater": "P", "bridge": "B", "wlan access point": "W", "router": "R",
             "telephone": "T", "docsis cable device": "C", "station": "S", "station only": "S"}


def _addresses(text, label):
    """The addresses listed under a "<label>:" line, on that line or indented below it. A neighbor
    wrote them: only real addresses come back."""
    out = []
    for m in re.finditer(rf"^[ \t-]*(?:{label})[ \t]*:([^\r\n]*)((?:\r?\n[ \t]+IP[^:\r\n]*:[^\r\n]*)*)", text, re.M | re.I):
        for part in [m.group(1)] + [line.split(":", 1)[1] for line in m.group(2).splitlines() if line.strip()]:
            try:
                addr = ipaddress.ip_address((part.split() or [""])[0])
            except ValueError:
                continue
            if not addr.is_unspecified:
                out.append(addr)
    return out


def _pick(addresses):
    """The one address to show for a neighbor: its first IPv4 address, else its first; "" if none."""
    return str(next((a for a in addresses if a.version == 4), addresses[0] if addresses else ""))


def _paragraph(text, label):
    """The text after a label as one line, up to the first blank line."""
    m = re.search(rf"^[ \t-]*{label}[ \t]*:[ \t]*\r?\n?((?:[^\r\n]*\S[^\r\n]*(?:\r?\n|\Z)){{0,12}})", text, re.M)
    return " ".join(m.group(1).split()).strip('"') if m else ""


def _lldp_capabilities(text):
    """Enabled capabilities as their letters, whether printed "B,R" or "Bridge, Router"."""
    m = re.search(r"^[ \t-]*Enabled Capabilities[ \t]*:([^\r\n]*)", text, re.M | re.I)
    words = [w.strip() for w in m.group(1).split(",")] if m else []
    return [LLDP_CAPS.get(w.lower(), w) for w in words if w]


def cdp(text):
    """show cdp neighbors detail (IOS, IOS-XE, NX-OS): [{remote, local_intf, remote_intf, platform,
    address, capabilities, description}]. address is the management address, else the entry address,
    else ""; description is the version text the neighbor sent.
    Splits on "Device ID:", not on dashed lines: network-snapshot sorts the entries, which can
    leave one without its dashes."""
    out = []
    for entry in re.split(r"(?=^Device ID:)", text, flags=re.M):
        dev = re.search(r"Device ID:\s*(\S+)", entry)
        intf = re.search(r"Interface:\s*([^,]+),\s*Port ID \(outgoing port\):\s*(\S+)", entry)
        plat = re.search(r"Platform:\s*([^,\r\n]+)", entry)
        caps = re.search(r"^Platform:.*?Capabilities:([^\r\n]*)", entry, re.M)
        if dev and intf:
            out.append({"remote": short_host(re.sub(r"\(.*\)$", "", dev.group(1))),
                        "local_intf": norm_intf(intf.group(1)), "remote_intf": norm_intf(intf.group(2)),
                        "platform": plat.group(1).strip() if plat else "",
                        "address": _pick(_addresses(entry, r"(?:Management|Mgmt) address\(es\)")
                                         or _addresses(entry, r"(?:Entry|Interface) address\(es\)")),
                        "capabilities": caps.group(1).split() if caps else [],
                        "description": _paragraph(entry, "Version")})
    return out


def lldp_enabled(text):
    """False when the output says LLDP is off, else True."""
    return not re.search(r"LLDP is not enabled|LLDP is disabled", text, re.I)


def lldp(text):
    """show lldp neighbors detail: IOS/IOS-XE style ("Local Intf:") and Arista style
    ("Interface X detected"): [{remote, local_intf, remote_intf, platform, address, capabilities,
    description}]. platform is always "" (LLDP has no such field); capabilities are the enabled ones
    as letters (B bridge, R router, W access point, T phone, S station); description is the
    system description. Other platforms, NX-OS among them: not read yet."""
    out = []
    if not lldp_enabled(text):
        return out
    for b in re.split(r"(?=^Local Intf:|^Interface \S+ detected)", text, flags=re.M):
        local = (re.search(r"^Local Intf:\s*(\S+)", b, re.M)
                 or re.search(r"^Interface (\S+) detected", b, re.M))
        name = re.search(r"System Name:\s*\"?([^\"\r\n]+)\"?", b)
        port = (re.search(r"^Port id:\s*(\S+)", b, re.M | re.I)
                or re.search(r"Port ID\s*:\s*\"?([^\"\r\n]+)\"?", b))
        if local and name and port:
            out.append({"remote": short_host(name.group(1)), "local_intf": norm_intf(local.group(1)),
                        "remote_intf": norm_intf(port.group(1)), "platform": "",
                        "address": _pick(_addresses(b, "Management Address(?:es)?(?: IPV6)?")),
                        "capabilities": _lldp_capabilities(b),
                        "description": _paragraph(b, "System Description")})
    return out


# ---------- addresses ----------
def brief_ips(text):
    """`show ip interface brief` (IOS, IOS-XE, EOS): {interface: its IPv4 address}. No masks."""
    out = {}
    for m in re.finditer(r"^([A-Za-z][A-Za-z-]*\d\S*)\s+(\d+\.\d+\.\d+\.\d+)(?:/\d+)?\s", text, re.M):
        try:
            out[norm_intf(m.group(1))] = ipaddress.ip_address(m.group(2))
        except ValueError:
            continue
    return out


def cisco_ips(config):
    """interface + ip address lines from a Cisco running config (IOS, IOS-XE, NX-OS):
    {intf: [(ipv4_interface, vrf)]}, secondary addresses included."""
    ips, intf, vrf = defaultdict(list), None, ""
    for line in config.splitlines():
        m = re.match(r"^interface (\S+)", line)
        if m:
            intf, vrf = norm_intf(m.group(1)), ""
            continue
        if not line.startswith(" "):
            intf = None
            continue
        if intf is None:
            continue
        m = re.match(r"^\s+(?:ip )?vrf forwarding (\S+)|^\s+vrf member (\S+)", line)
        if m:
            vrf = m.group(1) or m.group(2)
        m = re.match(r"^\s+ip address (\d+\.\d+\.\d+\.\d+)[ /](\S+)", line)
        if m:
            try:
                ips[intf].append((ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}"), vrf))
            except ValueError:
                pass
    return dict(ips)


def fortios_ips(show):
    """config system interface -> edit "portN" -> set ip <ip> <mask> (FortiOS `show`):
    {intf: [(ipv4_interface, vdom-less vrf "")]}."""
    ips, intf, depth = defaultdict(list), None, 0
    for line in show.splitlines():
        s = line.strip()
        if s == "config system interface" and depth == 0:
            depth = 1
            continue
        if not depth:
            continue
        if s.startswith("config "):
            depth += 1
        elif s == "end":
            depth -= 1
        elif depth == 1:
            m = re.match(r'edit "(.+)"', s)
            if m:
                intf = m.group(1)
            m = re.match(r"set ip (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", s)
            if m and intf:
                ips[intf].append((ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}"), ""))
    return dict(ips)


def fortios_descriptions(show):
    """FortiOS interface descriptions and aliases: {intf: text}."""
    out, intf, depth = {}, None, 0
    for line in show.splitlines():
        s = line.strip()
        if s == "config system interface" and depth == 0:
            depth = 1
            continue
        if not depth:
            continue
        if s.startswith("config "):
            depth += 1
        elif s == "end":
            depth -= 1
        elif depth == 1:
            m = re.match(r'edit "(.+)"', s)
            if m:
                intf = m.group(1)
            m = re.match(r'set (?:description|alias) "(.*)"', s)
            if m and intf and m.group(1):
                out.setdefault(intf, m.group(1))
    return out


def gaia_ips(config):
    """Check Point Gaia 'show configuration': {intf: [(ipv4_interface, "")]}, aliases and numbered VPN tunnel
    interfaces included (vpntN, with its own address alone: Gaia gives such a tunnel no mask). The loopback is left out."""
    ips = defaultdict(list)
    for line in config.splitlines():
        m = (re.match(r"set interface (\S+) ipv4-address (\S+) (?:mask-length|subnet-mask) (\S+)", line)
             or re.match(r"add interface (\S+) alias ([^\s/]+)/(\d+)", line))
        t = re.match(r"add vpn tunnel (\d+) type numbered local (\S+) remote \S+", line)
        name, address, mask = m.groups() if m else (f"vpnt{t.group(1)}", t.group(2), "32") if t else (None, None, None)
        if not name or name == "lo":
            continue
        try:
            pair = (ipaddress.ip_interface(f"{address}/{mask}"), "")
        except ValueError:
            continue
        if pair not in ips[name]:           # Gaia prints its interface lines more than once
            ips[name].append(pair)
    return {k: v for k, v in ips.items() if v}


def gaia_comments(config):
    """Gaia interface comments: {intf: text}."""
    return {m.group(1): m.group(2) for m in re.finditer(r'^set interface (\S+) comments "?([^"\n]*[^"\s])"?[ \t]*$', config, re.M)}


# ---------- interfaces and layer 2 (Cisco IOS / IOS-XE) ----------
def descriptions(text):
    """show interfaces description: {intf: {status, protocol, description}}."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(admin down|up|down|deleted)\s+(up|down)\s*(.*)$", line)
        if m and m.group(1) != "Interface":
            out[norm_intf(m.group(1))] = {"status": m.group(2), "protocol": m.group(3),
                                          "description": m.group(4).strip()}
    return out


def trunks(text):
    """show interfaces trunk: {intf: {native, allowed}} from the "Vlans allowed on trunk" table."""
    out, section = {}, None
    for line in text.splitlines():
        if line.startswith("Port"):
            section = "mode" if "Native vlan" in line else ("allowed" if "allowed on trunk" in line else "other")
            continue
        m = re.match(r"^(\S+)\s+(.*\S)\s*$", line)
        if not m or section in (None, "other"):
            continue
        intf = norm_intf(m.group(1))
        if section == "mode":
            native = re.search(r"(\d+)\s*$", m.group(2))
            out.setdefault(intf, {"native": None, "allowed": ""})["native"] = native.group(1) if native else None
        else:
            out.setdefault(intf, {"native": None, "allowed": ""})["allowed"] = m.group(2).strip()
    return out


def vlans(text):
    """show vlan brief: {vlan_id: {name, status, ports: [intf]}}, the reserved 1002-1005 left out.
    Port lists wrap onto continuation lines that start with spaces."""
    out, last = {}, None
    for line in text.splitlines():
        m = re.match(r"^(\d+)\s+(\S+)\s+(active|act/unsup|suspended|act/lshut|sus/lshut)\s*(.*)$", line)
        if m:
            vid = int(m.group(1))
            last = None if 1002 <= vid <= 1005 else vid
            if last is not None:
                out[last] = {"name": m.group(2), "status": m.group(3),
                             "ports": [norm_intf(p) for p in re.split(r",\s*", m.group(4).strip()) if p]}
        elif last is not None and line.startswith(" ") and line.strip():
            out[last]["ports"] += [norm_intf(p) for p in re.split(r",\s*", line.strip()) if p]
    return out


def etherchannels(text):
    """show etherchannel summary: {Port-channelN: {protocol, flags, members: [intf]}}."""
    out, last = {}, None
    for line in text.splitlines():
        m = re.match(r"^(\d+)\s+(Po\d+)\((\w+)\)\s+(\S+)\s*(.*)$", line)
        if m:
            last = norm_intf(m.group(2))
            out[last] = {"protocol": m.group(4), "flags": m.group(3), "members": []}
            rest = m.group(5)
        elif last and line.startswith(" ") and re.search(r"\(\w+\)", line):
            rest = line
        else:
            continue
        out[last]["members"] += [norm_intf(p) for p in re.findall(r"(\S+?)\(\w+\)", rest)]
    return out


# ---------- spanning tree (Cisco IOS / IOS-XE: PVST+, rapid-PVST, MST) ----------
STP_ROLES = {"Root": "root", "Desg": "designated", "Altn": "alternate", "Back": "backup",
             "Mstr": "master", "Bound": "boundary", "Shr": "shared", "Disb": "disabled", "None": "none"}


def _bridge_id(block, label):
    """('Root ID' | 'Bridge ID') -> (priority, mac) from one instance's header block."""
    m = re.search(label + r"\s+Priority\s+(\d+).*?\n\s+Address\s+([0-9a-f.]+)", block, re.S)
    return (int(m.group(1)), m.group(2)) if m else (None, None)


def spanning_tree(text):
    """show spanning-tree: {"mode", "instances": {"VLAN0010" | "MST0": {root_self, root, bridge,
    root_port, ports: {intf: {role, state, cost}}}}}. role is the long name (alternate, root...),
    state FWD / BLK / LRN / LIS / BKN. An instance with no ports listed is kept (no ports up).
    "none" is True when the switch says no instance exists (every port routed or down)."""
    out = {"mode": "", "instances": {}, "none": bool(re.search(r"No spanning tree instance", text, re.I))}
    m = re.search(r"Spanning tree enabled protocol (\S+)", text)
    out["mode"] = m.group(1) if m else ""
    for block in re.split(r"(?=^(?:VLAN\d+|MST\d+)\s*$)", text, flags=re.M):
        head = re.match(r"^(VLAN\d+|MST\d+)\s*$", block, re.M)
        if not head:
            continue
        rp = re.search(r"^\s+Port\s+\d+\s+\((\S+)\)", block, re.M)
        inst = {"root_self": bool(re.search(r"This bridge is the root", block)),
                "root": _bridge_id(block, "Root ID"), "bridge": _bridge_id(block, "Bridge ID"),
                "root_port": norm_intf(rp.group(1)) if rp else None, "ports": {}}
        for line in block.splitlines():
            pm = re.match(r"^(\S+)\s+(" + "|".join(STP_ROLES) + r")\s+(\w+)\*?\s+(\d+)\s+[\d.]+\s", line)
            if pm:
                inst["ports"][norm_intf(pm.group(1))] = {"role": STP_ROLES[pm.group(2)], "state": pm.group(3),
                                                         "cost": int(pm.group(4))}
        out["instances"][head.group(1)] = inst
    return out


def stp_vlan(instance):
    """'VLAN0010' -> '10', 'MST0' -> 'MST0': how an instance is named on the page."""
    m = re.match(r"VLAN0*(\d+)$", instance)
    return m.group(1) if m else instance


# ---------- routing protocol neighbors ----------
def _area(text):
    """OSPF area as written in IOS brief output: '0', '0.0.0.0' -> '0', '0.0.0.10' -> '10'."""
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", text):
        return str(int(ipaddress.IPv4Address(text)))
    return text


def ospf_neighbors(text):
    """show ip ospf neighbor (IOS, IOS-XE) and FortiOS get router info ospf neighbor:
    [{rid, state, address, intf}]; state is the adjacency (FULL, 2WAY, INIT...), upper case."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([\w-]+)(?:/\s*\S+)?\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s*$", line)
        if m:
            out.append({"rid": m.group(1), "state": m.group(2).upper(), "address": m.group(3),
                        "intf": norm_intf(m.group(4))})
    return out


def ospf_areas(text):
    """Each interface's OSPF area: IOS `show ip ospf interface brief` (Interface PID Area ...) and
    FortiOS `get router info ospf interface` ("portN is up" ... "Area 0.0.0.0"). {intf: area}."""
    out, intf = {}, None
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+\d+\s+(\d+(?:\.\d+\.\d+\.\d+)?)\s+\d+\.\d+\.\d+\.\d+/\d+\s", line)
        if m:
            out[norm_intf(m.group(1))] = _area(m.group(2))
            continue
        m = re.match(r"^(\S+) is (?:up|down|administratively down)", line)
        if m:
            intf = norm_intf(m.group(1))
        m = re.search(r"Area (\d+(?:\.\d+\.\d+\.\d+)?)", line)
        if m and intf:
            out.setdefault(intf, _area(m.group(1)))
    return out


def bgp_summary(text):
    """show bgp all summary (IOS, IOS-XE) and FortiOS get router info bgp summary:
    {"asn", "rid", "peers": [{address, asn, state, prefixes, af}]}. A peer is Established when the
    last column is a prefix count; otherwise that column is its state (Idle, Active, Idle (Admin)).
    An IPv6 neighbor whose address wraps onto its own line is joined with the next line."""
    out = {"asn": None, "rid": None, "peers": []}
    af, carry = "", ""
    for line in text.splitlines():
        m = re.match(r"^For address family:\s*(.+?)\s*$", line)
        if m:
            af = m.group(1)
            continue
        m = re.search(r"BGP router identifier (\S+), local AS number (\S+)", line)
        if m:
            out["rid"], out["asn"] = m.group(1).rstrip(","), m.group(2)
            continue
        if carry:
            line, carry = carry + " " + line.strip(), ""
        if re.fullmatch(r"[0-9a-fA-F:.]+", line.strip()) and ":" in line:
            carry = line.strip()
            continue
        m = re.match(r"^([0-9a-fA-F:.]+)\s+4\s+(\d+(?:\.\d+)?)\s+(.*?)\s*$", line)
        if not m or not re.search(r"\d", m.group(1)):
            continue
        last = re.search(r"(\d+|Idle \([^)]*\)|\w+)\s*$", m.group(3)).group(1)
        established = last.isdigit()
        out["peers"].append({"address": m.group(1), "asn": m.group(2), "af": af,
                             "state": "Established" if established else last,
                             "prefixes": int(last) if established else None})
    return out


def eigrp_neighbors(text):
    """show ip eigrp neighbors (IOS, IOS-XE): [{asn, address, intf}]; the AS from each
    "... Neighbors for AS(N)" header, VRF and named-mode headers included."""
    out, asn = [], None
    for line in text.splitlines():
        m = re.search(r"Neighbors for AS\s*\((\d+)\)", line)
        if m:
            asn = m.group(1)
            continue
        m = re.match(r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+\d+", line)
        if m:
            out.append({"asn": asn, "address": m.group(1), "intf": norm_intf(m.group(2))})
    return out


def static_routes(config, skip_vrfs=()):
    """Count of `ip route` lines in a Cisco config, management VRFs left out."""
    n = 0
    for line in config.splitlines():
        m = re.match(r"^ip route (?:vrf (\S+) )?\d", line)
        if m and (m.group(1) or "") not in skip_vrfs:
            n += 1
    return n
