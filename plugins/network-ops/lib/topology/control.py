# ============================================================
# Module:       topology.control
# Purpose:      The control plane a topology's saved output shows, ready to draw: spanning-tree
#               root bridges and blocked ports (per VLAN or MST instance), and routing
#               adjacencies (OSPF, EIGRP, BGP) placed on the subnet they form over, or as a
#               session between two devices when BGP peers between loopbacks.
#               Read-only, from files already read by topology.read_snapshot.
# Author:       G Talks Tech
# Notes:        Network STATE (CONTEXT.md): what the devices reported at snapshot time, never
#               the design intent. Nothing is inferred: what no device reported is left out and
#               listed as a coverage gap by the reader.
# ============================================================
import ipaddress
from collections import defaultdict

from . import parsers as p
from .parsers import short_intf

SKIP_VRFS = ("MGMT", "Mgmt-vrf", "management", "mgmt")
OSPF_UP = ("FULL", "2WAY")      # 2WAY is the normal end state between two DROTHERs on a LAN


def _v4(addrs):
    return [ipi for ipi, vrf in addrs if isinstance(ipi, ipaddress.IPv4Interface) and vrf not in SKIP_VRFS]


def link_subnet(topo, link):
    """The IPv4 subnet both ends of a link have an address in, or None."""
    if link.get("note") and link.get("kind") in ("subnet", "tunnel"):
        try:
            return ipaddress.ip_network(link["note"])
        except ValueError:
            pass
    ends = []
    for side in ("a", "b"):
        addrs = (topo["devices"].get(link[side], {}).get("ips") or {}).get(link[f"{side}_intf"]) or []
        ends.append({ipi.network for ipi in _v4(addrs)})
    common = ends[0] & ends[1]
    return min(common) if common else None


# ---------- spanning tree ----------
def spanning_tree(topo):
    """{"mode": {device: mode}, "roots": {instance: {"device", "priority", "mac"}},
    "root_of": {device: [instance]}, "ports": {(device, intf): {instance: (role, state)}},
    "blocked": {(device, intf): [instance]}, "outside": [instance]}.
    A root no switch in the snapshot claims is matched by bridge MAC; failing that it is
    "outside" (the root is a switch the snapshot doesn't have)."""
    devs = topo["devices"]
    mac_of = {}
    out = {"mode": {}, "roots": {}, "root_of": defaultdict(list), "ports": defaultdict(dict),
           "blocked": defaultdict(list), "outside": []}
    for n, d in sorted(devs.items()):
        stp = d.get("stp")
        if not stp or not (stp["instances"] or stp.get("none")):
            continue        # not saved, or not read: the reader listed it as a coverage gap
        out["mode"][n] = stp["mode"] or "no instance"
        for inst, info in stp["instances"].items():
            if info["bridge"][1]:
                mac_of.setdefault(info["bridge"][1], n)
            for intf, port in info["ports"].items():
                out["ports"][(n, intf)][inst] = (port["role"], port["state"])
                if port["state"] == "BLK" or port["role"] in ("alternate", "backup"):
                    out["blocked"][(n, intf)].append(inst)
    for n, d in sorted(devs.items()):
        for inst, info in ((d.get("stp") or {}).get("instances") or {}).items():
            prio, mac = info["root"]
            if info["root_self"]:
                out["roots"][inst] = {"device": n, "priority": prio, "mac": mac}
            elif inst not in out["roots"] and mac:
                out["roots"][inst] = {"device": mac_of.get(mac), "priority": prio, "mac": mac}
    for inst, r in out["roots"].items():
        if not r["device"] and r["mac"] in mac_of:
            r["device"] = mac_of[r["mac"]]
        if r["device"]:
            out["root_of"][r["device"]].append(inst)
        else:
            out["outside"].append(inst)
    for v in out["root_of"].values():
        v.sort(key=inst_key)
    for v in out["blocked"].values():
        v.sort(key=inst_key)
    return out


def inst_key(inst):
    name = p.stp_vlan(inst)
    return (0, int(name)) if name.isdigit() else (1, name)


def instances_text(insts, every=None):
    """'VLAN 10, 30' / 'MST0' / 'all VLANs' (when insts covers every instance in `every`)."""
    if every and len(every) > 1 and set(insts) >= set(every):
        return "all VLANs" if all(i.startswith("VLAN") for i in every) else "all instances"
    vlans = [p.stp_vlan(i) for i in insts if i.startswith("VLAN")]
    other = [i for i in insts if not i.startswith("VLAN")]
    return ", ".join(([("VLAN " if len(vlans) == 1 else "VLANs ") + ", ".join(vlans)] if vlans else []) + other)


# ---------- routing ----------
def _ip_owner(topo):
    """{address: (device, intf)} for every interface address outside the management VRFs."""
    own = {}
    for n, d in topo["devices"].items():
        for intf, addrs in (d.get("ips") or {}).items():
            for ipi in _v4(addrs):
                own.setdefault(str(ipi.ip), (n, intf))
    return own


def _connected(dev, address, intf=None):
    """(intf, network) of the device's interface whose subnet holds address, else (intf, None)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return intf, None
    for i, addrs in sorted((dev.get("ips") or {}).items()):
        if intf and i != intf:
            continue
        for ipi in _v4(addrs):
            if ip in ipi.network and ipi.network.prefixlen < 32:
                return i, ipi.network
    return intf, None


def routing(topo):
    """{"subnets": {network: [adjacency]}, "sessions": [adjacency], "unplaced": [text]}.
    adjacency = {"proto", "label", "ok", "ends": {device: text}, "a", "b" (sessions only)}.
    Both ends of one adjacency merge into one entry; a peer that isn't in the snapshot (the ISP)
    is named by its address and router ID or AS."""
    devs = topo["devices"]
    owner = _ip_owner(topo)
    subnets, sessions, unplaced = {}, {}, []

    def entry(table, key, proto, label):
        e = table.get(key)
        if not e:
            e = table[key] = {"proto": proto, "label": label, "ok": True, "ends": {}, "states": []}
        return e

    def peer_name(address):
        return owner.get(address, (None,))[0]

    for n, d in sorted(devs.items()):
        for nb in d.get("ospf") or []:
            intf, net = _connected(d, nb["address"], nb["intf"])
            if not net:
                unplaced.append(f"{n} OSPF neighbor {nb['rid']} on {short_intf(nb['intf'])}: no shared subnet")
                continue
            area = (d.get("ospf_areas") or {}).get(nb["intf"])
            e = entry(subnets, ("OSPF", net), "OSPF", "OSPF")
            if area is not None:          # either end may be the one whose area output was saved
                e.setdefault("areas", set()).add(area)
            peer = peer_name(nb["address"]) or f"{nb['address']} (RID {nb['rid']}, not in the snapshot)"
            e["ends"][n] = f"{n} {short_intf(intf)} -> {peer}: {nb['state']}"
            e["states"].append(nb["state"])
            e["ok"] &= nb["state"] in OSPF_UP
        for nb in d.get("eigrp") or []:
            intf, net = _connected(d, nb["address"], nb["intf"])
            if not net:
                unplaced.append(f"{n} EIGRP neighbor {nb['address']}: no shared subnet")
                continue
            e = entry(subnets, ("EIGRP", net), "EIGRP", f"EIGRP AS {nb['asn']}" if nb["asn"] else "EIGRP")
            peer = peer_name(nb["address"]) or f"{nb['address']} (not in the snapshot)"
            e["ends"][n] = f"{n} {short_intf(intf)} -> {peer}: up"
        bgp = d.get("bgp") or {}
        seen = set()
        for peer in bgp.get("peers") or []:
            if peer["address"] in seen:
                continue        # the same neighbor listed under several address families
            seen.add(peer["address"])
            afs = sorted({x["af"] for x in bgp["peers"] if x["address"] == peer["address"] and x["af"]})
            local, remote = bgp.get("asn"), peer["asn"]
            label = f"iBGP AS {local}" if local == remote else f"eBGP {local}-{remote}"
            state = peer["state"] + (f", {peer['prefixes']} prefix{'' if peer['prefixes'] == 1 else 'es'} received" if peer["prefixes"] is not None else "")
            who = peer_name(peer["address"])
            text = (f"{n} AS {local} -> {who or peer['address']} AS {remote}: {state}"
                    + (f" ({', '.join(afs)})" if afs else ""))
            intf, net = _connected(d, peer["address"])
            if net:
                e = entry(subnets, ("BGP", net), "BGP", label)
            elif who and who != n:
                e = entry(sessions, ("BGP",) + tuple(sorted((n, who))), "BGP", label)
                e["a"], e["b"] = sorted((n, who))
            else:
                unplaced.append(f"{n} BGP peer {peer['address']} AS {remote} ({peer['state']}): not on a "
                                "connected subnet and not in the snapshot (multihop to an outside router)")
                continue
            e["ends"][f"{n}|{peer['address']}"] = text
            e["states"].append(peer["state"])
            e["ok"] &= peer["state"] == "Established"
    by_net = defaultdict(list)
    for (proto, net), e in sorted(subnets.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        by_net[net].append(_finish(e))
    return {"subnets": dict(by_net), "sessions": [_finish(e) for _k, e in sorted(sessions.items())],
            "unplaced": unplaced}


def _finish(e):
    areas = sorted(e.pop("areas", ()))
    if areas:     # two areas on one link is a mismatch: both are shown
        e["label"] = "OSPF area " + "/".join(areas)
    bad = [s for s in e.pop("states") if s not in OSPF_UP + ("Established", "up")]
    e["ends"] = [e["ends"][k] for k in sorted(e["ends"])]
    e["short"] = e["label"] + ("" if e["ok"] else f" ({bad[0]})" if bad else " (down)")
    return e


def static_note(dev):
    """A device tooltip line for its static routes, which the pages never draw."""
    n = dev.get("static_routes") or 0
    return f"static routes: {n} (not drawn)" if n else ""
