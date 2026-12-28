# ============================================================
# Package:      topology
# Purpose:      The network's topology from saved show output: devices (with site, device role,
#               interfaces, VLANs, port-channels) and links between them. Neighbor links come
#               from CDP and LLDP; subnet links from two interfaces sharing a /30 or /31 (finds
#               firewalls and tunnels that discovery can't see); spreadsheet links from a CSV.
#               Read-only: works from files, never connects to a device.
# Usage:        import topology
#               topo = topology.read_snapshot(repo, inventory)      # inventory may be None
#               topology.read_csv(topo, Path("links.csv"))
#               topology.build_links(topo)
#               topo["devices"], topo["links"], topo["gaps"]
# Author:       G Talks Tech
# Notes:        Terms (CONTEXT.md): neighbor link, subnet link, unlinked device, unknown
#               neighbor, device role. A device's role comes from devicetags (ADR 0002).
# ============================================================
import csv
import re
from collections import defaultdict
from pathlib import Path

import devicetags
import snapshotfiles

from . import control  # noqa: F401  (topology.control: STP and routing for the pages)
from . import parsers as p
from .parsers import norm_intf, short_host, short_intf  # noqa: F401  (public names)

NEIGHBOR, SUBNET, TUNNEL, SPREADSHEET = "neighbor", "subnet", "tunnel", "spreadsheet"
SKIP_VRFS = ("MGMT", "Mgmt-vrf", "management", "mgmt")

# Commands read per device (network-snapshot file = snapshotfiles.slug(command)).
CMD = {
    "cdp": "show cdp neighbors detail",
    "lldp": ("show lldp neighbors detail", "show lldp neighbor-info detail"),
    "config": ("show running-config view full", "show running-config"),
    "fortios": "show",
    "gaia": "show configuration",
    "descriptions": "show interfaces description",
    "trunks": "show interfaces trunk",
    "vlans": "show vlan brief",
    "etherchannel": "show etherchannel summary",
    "stp": "show spanning-tree",
    "ospf": ("show ip ospf neighbor", "get router info ospf neighbor"),
    "ospf_areas": ("show ip ospf interface brief", "get router info ospf interface"),
    "bgp": ("show bgp all summary", "get router info bgp summary"),
    "eigrp": "show ip eigrp neighbors",
}


def _read(folder, cmds):
    for c in (cmds if isinstance(cmds, tuple) else (cmds,)):
        f = folder / snapshotfiles.slug(c)
        if f.exists():
            return f.read_text(encoding="utf-8", errors="replace")
    return None


def new():
    """An empty topology."""
    return {"devices": {}, "links": [], "gaps": [], "unknown_neighbors": []}


def _device(name, site="", platform="", entry=None):
    entry = dict(entry or {}, name=name)
    role, role_source = devicetags.role_of(entry)
    return {"name": name, "site": site, "platform": platform, "role": role, "role_source": role_source,
            "in_inventory": entry is not None and bool(entry.get("_inventory")),
            "neighbors": [], "lldp": None, "ips": {}, "descriptions": {}, "trunks": {}, "vlans": {},
            "portchannels": {}, "seen_files": [], "notes": [],
            "stp": None, "ospf": None, "ospf_areas": {}, "bgp": None, "eigrp": None,
            "static_routes": 0, "routing_config": set()}


def read_snapshot(repo, inventory=None, site=None):
    """Topology from a network-snapshot repo (<repo>/<site>/<name>/<command>.txt).
    inventory: the parsed inventory.yaml ({defaults, devices}) or None; with it, each listed
    device's site, device_type and tags come from the inventory and devices not listed are
    still read from their folders. site: read only that site."""
    repo = Path(repo)
    topo = new()
    entries = {}
    if inventory:
        defaults = inventory.get("defaults") or {}
        for e in inventory.get("devices") or []:
            if isinstance(e, dict) and e.get("name"):
                entries[e["name"]] = {**defaults, **e, "_inventory": True}
    folders = {}
    for d in sorted(x for x in repo.glob("*/*") if x.is_dir() and not x.parts[-2].startswith(".")):
        folders[d.name] = d
    names = sorted(set(entries) | set(folders))
    for name in names:
        e = entries.get(name)
        dsite = (e or {}).get("site") or (folders[name].parent.name if name in folders else "unassigned")
        if site and dsite != site:
            continue
        dev = _device(name, dsite, (e or {}).get("device_type", ""), e)
        folder = repo / dsite / name if e else folders.get(name)
        if not folder or not folder.exists():
            folder = folders.get(name)
        if not folder:
            dev["notes"].append("no snapshot folder: run network-snapshot first")
            topo["gaps"].append({"device": name, "gap": "no snapshot", "fix": "run network-snapshot"})
        else:
            _read_device(dev, folder, topo)
        topo["devices"][name] = dev
    return topo


def _read_device(dev, folder, topo):
    text = _read(folder, CMD["cdp"])
    if text is not None:
        dev["neighbors"] += [dict(n, source="cdp") for n in p.cdp(text)]
        dev["seen_files"].append("cdp")
    text = _read(folder, CMD["lldp"])
    if text is not None:
        dev["lldp"] = p.lldp_enabled(text)
        dev["neighbors"] += [dict(n, source="lldp") for n in p.lldp(text)]
        dev["seen_files"].append("lldp")
    forti, gaia = _read(folder, CMD["fortios"]), _read(folder, CMD["gaia"])
    if forti and "config system interface" in forti:
        dev["ips"] = p.fortios_ips(forti)
        dev["descriptions"] = {k: {"status": "", "protocol": "", "description": v}
                               for k, v in p.fortios_descriptions(forti).items()}
        if not dev["role"]:
            dev["role"], dev["role_source"] = "firewall", "FortiOS config (a FortiGate is a firewall)"
        dev["routing_config"] = {proto for proto, pat in (("ospf", r"^\s*config router ospf\s*$"),
                                                          ("bgp", r"^\s*set as [1-9]"))
                                 if re.search(pat, forti, re.M)}
    elif gaia and re.search(r"^set interface \S+ (state|ipv4-address) ", gaia, re.M):
        dev["ips"] = p.gaia_ips(gaia)
        dev["descriptions"] = {k: {"status": "", "protocol": "", "description": v} for k, v in p.gaia_comments(gaia).items()}
        if not dev["role"]:
            dev["role"], dev["role_source"] = "firewall", "Gaia config (a Check Point gateway is a firewall)"
    else:
        cfg = _read(folder, CMD["config"])
        if cfg:
            dev["ips"] = p.cisco_ips(cfg)
            dev["routing_config"] = set(re.findall(r"^router (ospf|bgp|eigrp)\b", cfg, re.M))
            dev["static_routes"] = p.static_routes(cfg, SKIP_VRFS)
    for key, fn in (("descriptions", p.descriptions), ("trunks", p.trunks), ("vlans", p.vlans),
                    ("portchannels", p.etherchannels)):
        text = _read(folder, CMD[key if key != "portchannels" else "etherchannel"])
        if text is not None:
            dev[key] = fn(text)
            dev["seen_files"].append(key)
    _read_control_plane(dev, folder, topo)      # after the VLANs: a switch with VLANs needs STP output
    if "cdp" not in dev["seen_files"] and "lldp" not in dev["seen_files"]:
        topo["gaps"].append({"device": dev["name"], "gap": "no CDP or LLDP output saved",
                             "fix": "its links can only come from shared subnets or your spreadsheet"})
    elif dev["lldp"] is False and not any(n["source"] == "cdp" for n in dev["neighbors"]):
        topo["gaps"].append({"device": dev["name"], "gap": "LLDP is off and no CDP neighbors",
                             "fix": "turn on LLDP (lldp run) so neighbors can be read"})


def _read_control_plane(dev, folder, topo):
    """Spanning tree and routing neighbors, as the device reported them (network state). Output
    that is missing where the config says the protocol runs is a coverage gap, never a guess."""
    text = _read(folder, CMD["stp"])
    if text is not None:
        dev["stp"] = p.spanning_tree(text)
        if not dev["stp"]["instances"] and not dev["stp"]["none"] and text.strip() and not re.search(r"^\(no output\)", text):
            topo["gaps"].append({"device": dev["name"], "gap": "spanning-tree output saved but not read "
                                 "(a platform or format not parsed yet)",
                                 "fix": "root bridge and blocked ports are unknown here; add its parser to lib/topology"})
    elif dev["vlans"]:
        topo["gaps"].append({"device": dev["name"], "gap": "no spanning-tree output saved",
                             "fix": "root bridge and blocked ports are unknown on this switch; "
                                    "network-snapshot saves show spanning-tree on Cisco IOS/IOS-XE"})
    for key, fn in (("ospf", p.ospf_neighbors), ("ospf_areas", p.ospf_areas), ("bgp", p.bgp_summary),
                    ("eigrp", p.eigrp_neighbors)):
        text = _read(folder, CMD[key])
        if text is not None:
            dev[key] = fn(text)
    for proto, key in (("ospf", "ospf"), ("bgp", "bgp"), ("eigrp", "eigrp")):
        if proto in dev["routing_config"] and dev[key] is None:
            topo["gaps"].append({"device": dev["name"], "gap": f"{proto.upper()} is configured but no "
                                 f"{proto.upper()} neighbor output was saved",
                                 "fix": "its sessions are not drawn; run network-snapshot again"})


# ---------- links ----------
def _add(topo, index, a, ai, b, bi, source, note=""):
    """One link per pair of interfaces; a link two sources both see keeps both sources."""
    key = tuple(sorted([(a, ai), (b, bi)]))
    if key in index:
        index[key]["sources"].add(source)
        return index[key]
    if "" in (ai, bi):     # a spreadsheet row without ports joins any link already between the two
        for (x, _xi), (y, _yi) in list(index):
            if {x, y} == {a, b}:
                index[((x, _xi), (y, _yi))]["sources"].add(source)
                return index[((x, _xi), (y, _yi))]
    (x, xi), (y, yi) = key
    link = {"a": x, "a_intf": xi, "b": y, "b_intf": yi, "sources": {source}, "note": note, "members": []}
    index[key] = link
    return link


def build_links(topo, subnets=True, skip_vrfs=SKIP_VRFS):
    """Neighbor links, then subnet links for interfaces no neighbor link covers, then port-channel
    members folded into one link per channel. Spreadsheet links read by read_csv are kept."""
    devs = topo["devices"]
    index = {tuple(sorted([(l["a"], l["a_intf"]), (l["b"], l["b_intf"])])): l for l in topo["links"]}
    for name, d in list(devs.items()):
        for n in d["neighbors"]:
            if n["remote"] not in devs:
                devs[n["remote"]] = _device(n["remote"], "", "", None)
                devs[n["remote"]]["platform_seen"] = n.get("platform", "")
                if n["remote"] not in topo["unknown_neighbors"]:
                    topo["unknown_neighbors"].append(n["remote"])
            _add(topo, index, name, n["local_intf"], n["remote"], n["remote_intf"], NEIGHBOR)
    if subnets:
        used = {(e, i) for k in index for e, i in k}
        by_net = defaultdict(list)
        for name, d in devs.items():
            for intf, addrs in d["ips"].items():
                for ipi, vrf in addrs:
                    if vrf in skip_vrfs or ipi.network.prefixlen < 30:
                        continue
                    by_net[ipi.network].append((name, intf))
        for net, members in by_net.items():
            if len(members) != 2 or members[0][0] == members[1][0]:
                continue
            (a, ai), (b, bi) = members
            if (a, ai) in used and (b, bi) in used:
                continue     # a neighbor link already covers it
            tunnel = ai.startswith("Tunnel") or bi.startswith("Tunnel")
            _add(topo, index, a, ai, b, bi, TUNNEL if tunnel else SUBNET, note=str(net))
    topo["links"] = _fold_portchannels(devs, list(index.values()))
    for l in topo["links"]:
        l["kind"] = link_kind(l)
    return topo


def _fold_portchannels(devs, links):
    """Links whose both ends are members of the same port-channel pair become one link between
    the port-channels, listing its members."""
    def channel(dev, intf):
        for po, info in devs.get(dev, {}).get("portchannels", {}).items():
            if intf in info["members"]:
                return po
        return None
    out, groups = [], {}
    for l in links:
        pa, pb = channel(l["a"], l["a_intf"]), channel(l["b"], l["b_intf"])
        if pa and pb:
            key = (l["a"], pa, l["b"], pb)
            g = groups.get(key)
            if not g:
                g = groups[key] = {**l, "a_intf": pa, "b_intf": pb, "members": [], "sources": set()}
                out.append(g)
            g["members"].append((l["a_intf"], l["b_intf"]))
            g["sources"] |= l["sources"]
        else:
            out.append(l)
    return out


def link_kind(link):
    """neighbor | spreadsheet | tunnel | subnet: how the drawing shows it (a link any neighbor
    protocol saw is a neighbor link, whatever else also found it)."""
    s = link["sources"]
    for k in (NEIGHBOR, SPREADSHEET, TUNNEL, SUBNET):
        if k in s:
            return k
    return NEIGHBOR


# Header names a links spreadsheet may use, after normalising (lower case, "_ - . /" to spaces,
# "#" dropped, spaces collapsed). Side-specific names first; the generic ones ("device",
# "port") fill device A then device B, port A then port B, left to right.
CSV_COLS = {
    "a": ("device a", "a device", "a", "a end", "a end device", "a side", "a side device", "from",
          "from device", "source", "source device", "local device", "local host", "local hostname",
          "local switch", "local name", "near end", "device 1", "hostname a", "host a", "switch a"),
    "a_intf": ("port a", "a port", "interface a", "a interface", "a end port", "a end interface",
               "a side port", "a side interface", "from port", "from interface", "source port",
               "source interface", "local port", "local interface", "local intf", "intf a",
               "port 1", "interface 1"),
    "b": ("device b", "b device", "b", "z", "z end", "z end device", "b end", "b side", "b side device",
          "to", "to device", "target", "destination", "destination device", "remote device",
          "remote host", "remote hostname", "remote switch", "remote name", "neighbor", "neighbour",
          "neighbor device", "neighbour device", "neighbor hostname", "neighbour hostname", "peer",
          "peer device", "far end", "device 2", "hostname b", "host b", "switch b"),
    "b_intf": ("port b", "b port", "interface b", "b interface", "z end port", "z end interface",
               "b end port", "b side port", "b side interface", "to port", "to interface",
               "destination port", "destination interface", "target port", "target interface",
               "remote port", "remote interface", "remote intf", "neighbor port", "neighbour port",
               "neighbor interface", "neighbour interface", "peer port", "peer interface", "intf b",
               "port 2", "interface 2"),
    "description": ("description", "desc", "note", "notes", "label", "comment", "comments", "purpose"),
    "vlan": ("vlan", "vlans", "vlan id", "vlan ids", "access vlan", "allowed vlans"),
    "speed": ("speed", "bandwidth", "link speed"),
    "site": ("site", "site name", "location"),
}
CSV_GENERIC = {"device": ("device", "device name", "hostname", "host name", "host", "switch", "router",
                          "node", "name", "system name", "sysname"),
               "port": ("port", "port name", "interface", "interface name", "intf", "int", "ifname")}
CSV_REQUIRED = {"a": "device A", "a_intf": "port A", "b_intf": "port B", "b": "device B"}
CSV_LAYOUT = ("a header row naming device A, port A, port B and device B (for example "
              "device_a,port_a,port_b,device_b; hostname, local interface, remote hostname, "
              "remote port and neighbor work too), plus optional description, vlan, speed and site; "
              "or no header row and exactly four columns in this order: device,port,port,device")


class CsvLayoutError(ValueError):
    """A links spreadsheet whose columns can't be mapped safely. Nothing is drawn from it."""

    def __init__(self, path, reason, headers, missing):
        self.path, self.reason, self.headers, self.missing = str(path), reason, list(headers), list(missing)
        found = ", ".join(f'"{h}"' for h in self.headers) or "none"
        hint = (" The file looks separated by ';' or tabs: save it as comma-separated (CSV)."
                if any(";" in h or "\t" in h for h in self.headers) else "")
        super().__init__(
            f"can't read the links spreadsheet {self.path}: {reason}.{hint}\n"
            f"  Headers found: {found}\n"
            f"  No column found for: {', '.join(self.missing) or 'none missing'}\n"
            f"  Accepted layout: {CSV_LAYOUT}.\n"
            f"  Nothing was drawn or written. Map the sheet to that layout in a new CSV and run again.")

    def as_dict(self):
        return {"error": "bad_spreadsheet", "file": self.path, "reason": self.reason,
                "headers_found": self.headers, "missing_columns": self.missing, "accepted_layout": CSV_LAYOUT}


def _norm_header(text):
    text = re.sub(r"[_\-./]+", " ", str(text).lower().replace("#", " "))
    return " ".join(text.split())


_HEADER_NAME = {n: k for k, names in CSV_COLS.items() for n in names}
_GENERIC_NAME = {n: k for k, names in CSV_GENERIC.items() for n in names}


def _looks_like_link(row):
    """A headerless first row must look like data: both devices filled, nothing past column four,
    and a digit somewhere (Gi1/0/1, eth0, sw-01). Header words almost never have one."""
    cells = [c.strip() for c in row]
    return bool(len(cells) >= 4 and cells[0] and cells[3] and not any(cells[4:])
                and any(ch.isdigit() for ch in "".join(cells[:4])))


def csv_columns(rows, path="links.csv"):
    """Map a spreadsheet's columns: ({key: column index or None}, has_header, ignored headers).
    Raises CsvLayoutError rather than guess: a guess could draw header words as devices."""
    first = [c.strip() for c in rows[0]]
    names = [_norm_header(c) for c in first]
    if not any(n in _HEADER_NAME or n in _GENERIC_NAME for n in names):
        if not _looks_like_link(first):
            raise CsvLayoutError(path, "the first row is not a header this skill knows, and it is not a "
                                 "device,port,port,device link row", [c for c in first if c],
                                 list(CSV_REQUIRED.values()))
        wide = next((i + 1 for i, r in enumerate(rows) if any(c.strip() for c in r[4:])), None)
        if wide:
            raise CsvLayoutError(path, f"there is no header row and row {wide} has more than four "
                                 "columns, so its columns can't be told apart", [], list(CSV_REQUIRED.values()))
        col = {k: None for k in CSV_COLS}
        col.update({"a": 0, "a_intf": 1, "b_intf": 2, "b": 3})
        return col, False, []
    col, generic, ignored = {k: None for k in CSV_COLS}, {"device": [], "port": []}, []
    for i, n in enumerate(names):
        k = _HEADER_NAME.get(n)
        if k and col[k] is None:
            col[k] = i
        elif k in CSV_REQUIRED:
            raise CsvLayoutError(path, f'two columns are {CSV_REQUIRED[k]} ("{first[col[k]]}" and "{first[i]}")',
                                 [c for c in first if c], [])
        elif n in _GENERIC_NAME:
            generic[_GENERIC_NAME[n]].append(i)
        elif first[i]:
            ignored.append(first[i])
    for kind, keys in (("device", ("a", "b")), ("port", ("a_intf", "b_intf"))):
        for k in keys:
            if col[k] is None and generic[kind]:
                col[k] = generic[kind].pop(0)
        ignored += [first[i] for i in generic[kind]]
    missing = [label for k, label in CSV_REQUIRED.items() if col[k] is None]
    if missing:
        raise CsvLayoutError(path, "the header row is missing required columns", [c for c in first if c], missing)
    return col, True, ignored


def read_csv(topo, path):
    """Spreadsheet links: device, port, port, device (header row optional), plus any of the
    columns description, vlan, speed and site, found by header name. Returns rows read.
    Raises CsvLayoutError, before adding anything, when the columns can't be mapped. The mapping
    used is kept in topo["spreadsheets"] so the report can show it."""
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            rows = [r for r in csv.reader(f) if any(c.strip() for c in r)]
    except (UnicodeDecodeError, csv.Error) as e:
        raise CsvLayoutError(path, f"it is not a text CSV file (an .xlsx saved as is? {type(e).__name__})",
                             [], list(CSV_REQUIRED.values())) from None
    if not rows:
        return 0
    col, has_header, ignored = csv_columns(rows, path)
    data = rows[1:] if has_header else rows
    topo.setdefault("spreadsheets", []).append({
        "file": str(path), "header": has_header,
        "columns": {k: (rows[0][i].strip() if has_header else f"column {i + 1}")
                    for k, i in col.items() if i is not None},
        "ignored": ignored})
    index = {tuple(sorted([(l["a"], l["a_intf"]), (l["b"], l["b_intf"])])): l for l in topo["links"]}
    count = 0
    for r in data:
        def get(k):
            return r[col[k]].strip() if col[k] is not None and col[k] < len(r) else ""
        a, b = short_host(get("a")), short_host(get("b"))
        if not a or not b:
            continue
        for name in (a, b):
            if name not in topo["devices"]:
                topo["devices"][name] = _device(name, get("site"), "", {"name": name})
        note = " | ".join(x for x in (get("description"), get("vlan") and f"VLAN {get('vlan')}",
                                      get("speed")) if x)
        _add(topo, index, a, norm_intf(get("a_intf")), b, norm_intf(get("b_intf")), SPREADSHEET, note)
        count += 1
    topo["links"] = list(index.values())
    return count


def unlinked(topo):
    """Devices with no link of any kind (CONTEXT.md: unlinked device)."""
    linked = {l[k] for l in topo["links"] for k in ("a", "b")}
    return sorted(n for n in topo["devices"] if n not in linked)
