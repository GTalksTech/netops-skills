# ============================================================
# Script:       drawio.py
# Purpose:      Write a topology (lib/topology) as one editable draw.io file with a page per
#               layer: Physical (L1) links with interface names, Subnets (L3) with each subnet as
#               a node, and VLANs (L2) with trunks and the VLANs on each switch. The L2 page marks
#               each VLAN's spanning-tree root bridge and every blocked port; the L3 page puts
#               OSPF, EIGRP and BGP adjacencies on the subnet they form over. The file is
#               draw.io's XML (mxfile): app.diagrams.net opens it with no install.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# ============================================================
import html
import ipaddress
import xml.etree.ElementTree as ET
from collections import defaultdict, deque

import pluginlib  # noqa: F401
import topology
from topology import control, short_intf
from topology import parsers as p

TIER = {"provider": 0, "edge": 1, "firewall": 2, "core": 3, "distribution": 4, "access": 5}
UNPLACED = 6
W, H, GAP_X, GAP_Y, SITE_GAP, MARGIN = 60, 60, 190, 160, 90, 40

SHAPE = {"provider": "shape=cloud;", "edge": "shape=mxgraph.cisco19.rect;prIcon=router;",
         "firewall": "shape=mxgraph.cisco19.rect;prIcon=firewall;",
         "core": "shape=mxgraph.cisco19.rect;prIcon=l3_switch;",
         "distribution": "shape=mxgraph.cisco19.rect;prIcon=l3_switch;",
         "access": "shape=mxgraph.cisco19.rect;prIcon=l2_switch;",
         None: "shape=mxgraph.cisco19.rect;prIcon=router;"}
LINE = {topology.NEIGHBOR: "strokeColor=#005073;strokeWidth=2;",
        topology.SPREADSHEET: "strokeColor=#1E8449;strokeWidth=2;",
        topology.SUBNET: "strokeColor=#C0392B;strokeWidth=2;dashed=1;",
        topology.TUNNEL: "strokeColor=#8E44AD;strokeWidth=2;dashed=1;dashPattern=8 4;"}
LEGEND = [(topology.NEIGHBOR, "Neighbor link (CDP / LLDP)"),
          (topology.SUBNET, "Subnet link (shared /30 or /31, no CDP/LLDP)"),
          (topology.TUNNEL, "Tunnel (shared tunnel subnet)"),
          (topology.SPREADSHEET, "From your spreadsheet")]
# Control plane: spanning tree (L2) and routing (L3). Orange is kept for spanning tree only.
STP_ROOT, STP_BLOCK = "#CA6F1E", "#E67E22"
PROTO = {"OSPF": "#1E8449", "EIGRP": "#AF601A", "BGP": "#2471A3"}
DOWN = "#C0392B"
STP_MODE = {"rstp": "rapid-PVST+", "ieee": "PVST+", "mstp": "MST", "pvst": "PVST+"}


# ---------- layout: one column block per site, device roles top to bottom ----------
def tiers(topo):
    """Each device's row: its role's tier; a device without a role sits one row below the
    nearest device that has one (then it is listed in the report as unplaced)."""
    tier = {n: TIER[d["role"]] for n, d in topo["devices"].items() if d["role"] in TIER}
    adj = defaultdict(set)
    for l in topo["links"]:
        adj[l["a"]].add(l["b"])
        adj[l["b"]].add(l["a"])
    q = deque(sorted(tier))
    while q:
        n = q.popleft()
        for m in sorted(adj[n]):
            if m not in tier:
                tier[m] = min(tier[n] + 1, UNPLACED)
                q.append(m)
    for n in topo["devices"]:
        tier.setdefault(n, UNPLACED)
    return tier


def layout(topo):
    """{device: (x, y)} and site boxes [(site, x, y, w, h)]. A site holding only provider
    devices is a band across the top, so its links fan down to every site."""
    tier = tiers(topo)
    sites = defaultdict(list)
    for n, d in topo["devices"].items():
        sites[d["site"] or "not in inventory"].append(n)
    top = [s for s in sites if len(sites) > 1 and all(tier[n] == 0 for n in sites[s])]
    pos, boxes, x0 = {}, [], MARGIN
    order = sorted((s for s in sites if s not in top), key=lambda s: (min(tier[n] for n in sites[s]), -len(sites[s]), s))
    for site in order:
        rows = defaultdict(list)
        for n in sorted(sites[site]):
            rows[tier[n]].append(n)
        width = max(len(r) for r in rows.values()) * GAP_X
        for t, members in rows.items():
            start = x0 + (width - len(members) * GAP_X) / 2
            for i, n in enumerate(members):
                pos[n] = (start + i * GAP_X + (GAP_X - W) / 2, MARGIN + 60 + t * GAP_Y)
        lo, hi = min(rows), max(rows)
        boxes.append((site, x0 - 10, MARGIN + 20 + lo * GAP_Y, width + 20, (hi - lo + 1) * GAP_Y + 20))
        x0 += width + SITE_GAP
    if top:
        names = sorted(n for s in top for n in sites[s])
        width = len(names) * GAP_X
        start = max(MARGIN, (x0 - SITE_GAP + MARGIN - width) / 2)
        for i, n in enumerate(names):
            pos[n] = (start + i * GAP_X + (GAP_X - W) / 2, MARGIN + 60)
        boxes.append((" / ".join(sorted(top)), start - 10, MARGIN + 20, width + 20, GAP_Y - 20))
    return pos, boxes


# ---------- XML helpers ----------
class Page:
    def __init__(self, mxfile, pid, name):
        model = ET.SubElement(ET.SubElement(mxfile, "diagram", id=pid, name=name), "mxGraphModel",
                              grid="1", gridSize="10", guides="1", tooltips="1", page="1",
                              pageWidth="1654", pageHeight="1169")
        self.root = ET.SubElement(model, "root")
        ET.SubElement(self.root, "mxCell", id=f"{pid}-0")
        ET.SubElement(self.root, "mxCell", id=f"{pid}-1", parent=f"{pid}-0")
        self.pid, self.n = pid, 0

    def id(self, prefix):
        self.n += 1
        return f"{self.pid}-{prefix}{self.n}"

    def vertex(self, value, style, x, y, w, h, tooltip=None, parent=None, cid=None):
        cid = cid or self.id("v")
        if tooltip:
            obj = ET.SubElement(self.root, "object", id=cid, label=value, tooltip=tooltip)
            c = ET.SubElement(obj, "mxCell", style=style, vertex="1", parent=parent or f"{self.pid}-1")
        else:
            c = ET.SubElement(self.root, "mxCell", id=cid, value=value, style=style, vertex="1",
                              parent=parent or f"{self.pid}-1")
        ET.SubElement(c, "mxGeometry", x=str(round(x)), y=str(round(y)), width=str(w), height=str(h),
                      **{"as": "geometry"})
        return cid

    def edge(self, src, dst, style, value="", tooltip=None):
        cid = self.id("e")
        if tooltip:
            obj = ET.SubElement(self.root, "object", id=cid, label=value, tooltip=tooltip)
            c = ET.SubElement(obj, "mxCell", style=style, edge="1", parent=f"{self.pid}-1", source=src, target=dst)
        else:
            c = ET.SubElement(self.root, "mxCell", id=cid, value=value, style=style, edge="1",
                              parent=f"{self.pid}-1", source=src, target=dst)
        ET.SubElement(c, "mxGeometry", relative="1", **{"as": "geometry"})
        return cid

    def edge_label(self, edge_id, text, frac, style=""):
        c = ET.SubElement(self.root, "mxCell", id=self.id("l"), value=text,
                          style="edgeLabel;html=1;align=center;verticalAlign=middle;resizable=0;fontSize=10;"
                                "labelBackgroundColor=#FFFFFF;" + style,
                          vertex="1", connectable="0", parent=edge_id)
        ET.SubElement(c, "mxGeometry", x=str(frac), relative="1", **{"as": "geometry"})

    def legend(self, x, y, items):
        for i, (style, text) in enumerate(items):
            if style.startswith("box:"):     # a swatch for a node style (root switch, routed subnet)
                self.vertex("", style[4:], x + 8, y + i * 24 - 8, 24, 16)
                self.vertex(html.escape(text), "text;html=1;align=left;verticalAlign=middle;fontSize=11;",
                            x + 48, y + i * 24 - 10, 420, 20)
                continue
            c = ET.SubElement(self.root, "mxCell", id=self.id("g"), value="", style=f"endArrow=none;html=1;{style}",
                              edge="1", parent=f"{self.pid}-1")
            g = ET.SubElement(c, "mxGeometry", relative="1", **{"as": "geometry"})
            ET.SubElement(g, "mxPoint", x=str(x), y=str(y + i * 24), **{"as": "sourcePoint"})
            ET.SubElement(g, "mxPoint", x=str(x + 40), y=str(y + i * 24), **{"as": "targetPoint"})
            self.vertex(html.escape(text), "text;html=1;align=left;verticalAlign=middle;fontSize=11;",
                        x + 48, y + i * 24 - 10, 420, 20)


def _device_cells(page, topo, pos, boxes, label=lambda d: html.escape(d["name"]), tip=None, extra=None):
    for site, x, y, w, h in boxes:
        page.vertex(html.escape(site), "rounded=1;dashed=1;fillColor=none;strokeColor=#999999;verticalAlign=top;"
                    "align=left;spacingLeft=8;fontStyle=1;html=1;", x, y, w, h)
    ids = {}
    for n, d in sorted(topo["devices"].items()):
        x, y = pos[n]
        known = d["in_inventory"] or bool(d["seen_files"])
        shape = SHAPE[d["role"]] if d["role"] in SHAPE else (SHAPE["access"] if d["vlans"] else SHAPE[None])
        style = (shape +"verticalLabelPosition=bottom;verticalAlign=top;html=1;"
                 "aspect=fixed;align=center;labelBackgroundColor=#FFFFFF;fontStyle=1;fontSize=11;"
                 f"fillColor={'#FAFAFA' if known else '#EEEEEE'};strokeColor={'#005073' if known else '#999999'};"
                 + ("" if known else "dashed=1;") + (extra(d) if extra else ""))
        ids[n] = page.vertex(label(d), style, x, y, W, H, tooltip=tip(d) if tip else None)
    return ids


def _role_tip(d):
    lines = [d["name"], f"site: {d['site'] or '-'}", f"role: {d['role'] or 'not set'}"
             + (f" ({d['role_source']})" if d["role"] and d["role_source"] != "inventory" else "")]
    if not d["in_inventory"] and not d["seen_files"]:
        lines.append("not in the inventory: seen only as a neighbor or in your spreadsheet")
    if control.static_note(d):
        lines.append(control.static_note(d))
    return "\n".join(lines)


def _desc(topo, dev, intf):
    return ((topo["devices"].get(dev, {}).get("descriptions") or {}).get(intf) or {}).get("description", "")


def _ip(topo, dev, intf):
    addrs = (topo["devices"].get(dev, {}).get("ips") or {}).get(intf) or []
    return str(addrs[0][0]) if addrs else ""


# ---------- pages ----------
def routing_lines(topo, routing, link):
    """What routes over a link: each adjacency on the subnet its two ends share (hover text)."""
    net = control.link_subnet(topo, link)
    lines = []
    for adj in routing["subnets"].get(net, []) if net else []:
        lines.append(f"{adj['short']} on {net}")
        lines += [f"  {e}" for e in adj["ends"]]
    return lines


def page_l1(mx, topo, pos, boxes, legend_y, routing=None):
    page = Page(mx, "l1", "Physical (L1)")
    ids = _device_cells(page, topo, pos, boxes, tip=_role_tip)
    for l in sorted(topo["links"], key=lambda l: (l["a"], l["a_intf"])):
        kind = l["kind"]
        tip = [f"{l['a']} {l['a_intf']}  <->  {l['b']} {l['b_intf']}", f"found by: {', '.join(sorted(l['sources']))}"]
        for side in ("a", "b"):
            d = _desc(topo, l[side], l[f"{side}_intf"])
            if d:
                tip.append(f"{l[side]} {short_intf(l[side + '_intf'])}: {d}")
        if l["members"]:
            tip.append("members: " + ", ".join(f"{short_intf(x)}-{short_intf(y)}" for x, y in l["members"]))
        if l["note"]:
            tip.append(l["note"])
        if routing:
            tip += routing_lines(topo, routing, l)
        value = html.escape(l["note"]) if kind in (topology.SUBNET, topology.TUNNEL) else ""
        width = "strokeWidth=4;" if l["members"] else ""
        eid = page.edge(ids[l["a"]], ids[l["b"]], f"endArrow=none;html=1;rounded=0;fontSize=10;"
                        f"labelBackgroundColor=#FFFFFF;{LINE[kind]}{width}", value, "\n".join(tip))
        for side, frac in (("a", -0.6), ("b", 0.6)):
            name = short_intf(l[f"{side}_intf"])
            if l["members"]:
                name += f" ({len(l['members'])} links)"
            if name:
                page.edge_label(eid, html.escape(name), frac)
    page.legend(MARGIN, legend_y, [(LINE[k], t) for k, t in LEGEND])


def _subnets(topo, skip_vrfs=topology.SKIP_VRFS):
    """{network: [(device, intf, ip)]} for every non-management IPv4 subnet on a device."""
    nets = defaultdict(list)
    for n, d in topo["devices"].items():
        for intf, addrs in (d.get("ips") or {}).items():
            for ipi, vrf in addrs:
                if vrf in skip_vrfs or intf.startswith("Loopback") or ipi.network.prefixlen == 32:
                    continue
                nets[ipi.network].append((n, intf, ipi))
    return nets


def page_l3(mx, topo, pos, boxes, legend_y, routing=None):
    page = Page(mx, "l3", "Subnets (L3)")
    routing = routing or {"subnets": {}, "sessions": [], "unplaced": []}
    ids = _device_cells(page, topo, pos, boxes, tip=_role_tip)
    below = defaultdict(int)
    taken = [(x - 15, y - 5, W + 30, H + 35) for x, y in pos.values()]      # device icon + name
    def free(x, y, h=26):
        """The nearest spot to (x, y) that covers no device or subnet: tried above and below in turn."""
        steps = [0] + [sign * k * 30 for k in range(1, 10) for sign in (-1, 1)]
        for dx, dy in [(dx, dy) for dy in steps for dx in (0, 135, -135)]:
            if not any(x + dx < tx + tw and x + dx + 120 > tx and y + dy < ty + th and y + dy + h > ty
                       for tx, ty, tw, th in taken):
                x, y = x + dx, y + dy
                break
        else:
            y += 30 * len(taken)       # nowhere free nearby: below everything, still readable
        taken.append((x, y, 120, h))
        return x, y
    for net, members in sorted(_subnets(topo).items(), key=lambda kv: (kv[0].version, kv[0])):
        xs = [pos[m[0]][0] for m in members]
        ys = [pos[m[0]][1] for m in members]
        adjs = routing["subnets"].get(net, [])
        h = 26 + 14 * len(adjs)
        if len({m[0] for m in members}) > 1:
            x, y = free(sum(xs) / len(xs) + W / 2 - 60, sum(ys) / len(ys) + H / 2 - h / 2, h)
        else:     # a subnet only one device has (a LAN): beside that device
            dev = members[0][0]
            below[dev] += 1
            x, y = free(pos[dev][0] + W + 12, pos[dev][1] - 20 + below[dev] * 30, h)
        tunnel = any(m[1].startswith("Tunnel") for m in members)
        public = not ipaddress.ip_network(net).is_private
        fill = "#F3E5F5" if tunnel else ("#FDEDEC" if public else "#EAF2F8")
        label, stroke = html.escape(str(net)), "strokeColor=#5D6D7E;"
        tip = [f"{m[0]} {m[1]} {m[2]}" for m in members]
        for adj in adjs:
            color = PROTO[adj["proto"]] if adj["ok"] else DOWN
            label += f"<br><font color='{color}'><b>{html.escape(adj['short'])}</b></font>"
            tip += [adj["short"]] + [f"  {e}" for e in adj["ends"]]
        if adjs:
            bad = any(not a["ok"] for a in adjs)
            stroke = f"strokeColor={DOWN if bad else PROTO[adjs[0]['proto']]};strokeWidth=2;"
        sid = page.vertex(label, f"rounded=1;arcSize=50;whiteSpace=wrap;html=1;fontSize=10;"
                          f"fillColor={fill};{stroke}", x, y, 120, h, tooltip="\n".join(tip))
        for dev, intf, ipi in members:
            eid = page.edge(ids[dev], sid, "endArrow=none;html=1;strokeColor=#5D6D7E;", "")
            page.edge_label(eid, html.escape(f"{short_intf(intf)} .{str(ipi.ip).split('.')[-1]}"), -0.4)
    for s in routing["sessions"]:      # BGP between loopbacks: no shared subnet to put it on
        color = PROTO[s["proto"]] if s["ok"] else DOWN
        page.edge(ids[s["a"]], ids[s["b"]], f"endArrow=none;html=1;strokeColor={color};strokeWidth=2;dashed=1;"
                  "dashPattern=1 4;fontSize=10;labelBackgroundColor=#FFFFFF;",
                  html.escape(s["short"]), "\n".join([s["short"]] + s["ends"]))
    page.legend(MARGIN, legend_y, l3_legend(routing))


def l3_legend(routing):
    adjs = [a for v in routing["subnets"].values() for a in v]
    items = [("strokeColor=#5D6D7E;", "Interface in a subnet (label: interface and host address)")]
    for proto in ("OSPF", "EIGRP", "BGP"):
        if any(a["proto"] == proto for a in adjs):
            items.append((f"box:rounded=1;arcSize=50;fillColor=#FFFFFF;strokeColor={PROTO[proto]};strokeWidth=2;",
                          f"{proto} adjacency on this subnet (hover: both ends and their state)"))
    if any(not a["ok"] for a in adjs + routing["sessions"]):
        items.append((f"box:rounded=1;arcSize=50;fillColor=#FFFFFF;strokeColor={DOWN};strokeWidth=2;",
                      "Adjacency not up (OSPF not FULL or 2WAY, BGP not Established)"))
    if routing["sessions"]:
        items.append((f"strokeColor={PROTO['BGP']};strokeWidth=2;dashed=1;dashPattern=1 4;",
                      "BGP session between loopbacks (no shared subnet)"))
    items.append(("strokeColor=none;", "Static routes are not drawn: each device's hover gives their count"))
    return items


def _vlan_label(d, stp=None):
    stp = stp or {"root_of": {}, "roots": {}, "mode": {}}
    extra = ""
    if stp["root_of"].get(d["name"]):
        text = control.instances_text(stp["root_of"][d["name"]], list(stp["roots"]))
        extra = f"<br><font color='{STP_ROOT}'><b>root: {html.escape(text)}</b></font>"
    blocked = sorted((intf, v) for (dev, intf), v in stp.get("blocked", {}).items() if dev == d["name"])
    if blocked:
        text = ", ".join(f"{short_intf(i)} {','.join(p.stp_vlan(x) for x in v)}" for i, v in blocked)
        extra += f"<br><font color='{STP_BLOCK}'><b>BLK {html.escape(text)}</b></font>"
    if not extra and d["vlans"] and d["name"] not in stp["mode"]:
        extra = "<br><font color='#7F8C8D'><i>STP: not read</i></font>"
    if not d["vlans"]:
        return html.escape(d["name"]) + extra
    shown = [html.escape(f"{v} {d['vlans'][v]['name']}") for v in sorted(d["vlans"]) if v != 1]
    return (f"<b>{html.escape(d['name'])}</b>{extra}<br><font style='font-size:9px'>"
            f"{'<br>'.join(shown) or 'VLAN 1 only'}</font>")


def stp_port_lines(stp, dev, intf):
    """Hover text: the port's spanning-tree role and state in each VLAN or instance."""
    ports = stp["ports"].get((dev, intf)) or {}
    if not ports:
        return []
    parts = [f"{control.instances_text([i])} {role} {state}" for i, (role, state) in
             sorted(ports.items(), key=lambda kv: control.inst_key(kv[0]))]
    return [f"{dev} {short_intf(intf)} STP: " + "; ".join(parts)]


def blocked_end(stp, dev, intf):
    """(ALT | BKP | BLK, blocks in every instance on the port) for a blocked port, else (None, False).
    The tag goes on the link end; the interface and its VLANs go under the switch's name."""
    insts = stp["blocked"].get((dev, intf))
    if not insts:
        return None, False
    ports = stp["ports"].get((dev, intf)) or {}
    roles = {ports[i][0] for i in insts if i in ports}
    kind = "ALT" if roles <= {"alternate"} else ("BKP" if roles <= {"backup"} else "BLK")     # all blocking
    return kind, set(insts) >= set(ports)


def page_l2(mx, topo, pos, boxes, legend_y, stp=None):
    page = Page(mx, "l2", "VLANs (L2)")
    stp = stp or control.spanning_tree(topo)
    root_style = f"strokeColor={STP_ROOT};strokeWidth=3;"
    ids = _device_cells(page, topo, pos, boxes, label=lambda d: _vlan_label(d, stp), tip=lambda d: _vlan_tip(d, stp),
                        extra=lambda d: root_style if stp["root_of"].get(d["name"]) else "")
    any_blocked = any_all = False
    for l in sorted(topo["links"], key=lambda l: (l["a"], l["a_intf"])):
        ta = (topo["devices"][l["a"]].get("trunks") or {}).get(l["a_intf"])
        tb = (topo["devices"][l["b"]].get("trunks") or {}).get(l["b_intf"])
        t = ta or tb
        ends = {side: blocked_end(stp, l[side], l[f"{side}_intf"]) for side in ("a", "b")}
        all_blocked = any(text and every for text, every in ends.values())
        tip = [f"{l['a']} {short_intf(l['a_intf'])}  <->  {l['b']} {short_intf(l['b_intf'])}"]
        for side in ("a", "b"):
            tip += stp_port_lines(stp, l[side], l[f"{side}_intf"])
        if t:
            native = t.get("native")
            label = f"trunk {t['allowed']}" + (f" (native {native})" if native and native != "1" else "")
            tip.insert(1, label)
            style = (f"strokeColor={STP_BLOCK};strokeWidth=3;dashed=1;" if all_blocked else
                     "strokeColor=#1F618D;strokeWidth=3;")
            eid = page.edge(ids[l["a"]], ids[l["b"]], f"endArrow=none;html=1;{style}"
                            "fontSize=10;labelBackgroundColor=#FFFFFF;", html.escape(label), "\n".join(tip))
        else:
            style = f"strokeColor={STP_BLOCK};dashed=1;" if all_blocked else "strokeColor=#BBBBBB;dashed=1;"
            eid = page.edge(ids[l["a"]], ids[l["b"]], f"endArrow=none;html=1;{style}", "",
                            "\n".join(tip) if len(tip) > 1 else None)
        for side, frac in (("a", -0.75), ("b", 0.75)):      # close to the switch that blocks
            text = ends[side][0]
            if text:
                any_blocked = True
                page.edge_label(eid, html.escape(text), frac,
                                f"fontColor={STP_BLOCK};fontStyle=1;labelBorderColor={STP_BLOCK};")
        any_all |= all_blocked
    page.legend(MARGIN, legend_y, l2_legend(stp, any_blocked, any_all))


def l2_legend(stp, any_blocked, any_all):
    items = [("strokeColor=#1F618D;strokeWidth=3;", "Trunk (allowed VLANs)"),
             ("strokeColor=#BBBBBB;dashed=1;", "Routed or access link (no trunk)")]
    if stp["root_of"]:
        items.append((f"box:{SHAPE['distribution']}aspect=fixed;fillColor=#FAFAFA;strokeColor={STP_ROOT};",
                      "Spanning-tree root bridge, orange (its VLANs under the name)"))
    if any_blocked:
        items.append((f"box:fillColor=#FFFFFF;strokeColor={STP_BLOCK};",
                      "Blocked port: tag at the blocking end (ALT alternate, BKP backup); "
                      "the switch lists BLK interface and VLANs"))
    if any_all:
        items.append((f"strokeColor={STP_BLOCK};strokeWidth=3;dashed=1;", "Link blocked in every VLAN it carries"))
    if stp["outside"]:
        items.append(("strokeColor=none;", "Root bridge outside this snapshot for "
                      + control.instances_text(stp["outside"]) + " (see the report)"))
    return items


def _vlan_tip(d, stp=None):
    lines = [d["name"]]
    tree = d.get("stp") or {}
    if tree.get("instances"):
        lines.append(f"spanning tree: {STP_MODE.get(tree['mode'], tree['mode'] or 'mode not shown')}")
        for inst, info in sorted(tree["instances"].items(), key=lambda kv: control.inst_key(kv[0])):
            name = control.instances_text([inst])
            if info["root_self"]:
                lines.append(f"  {name}: root bridge (priority {info['bridge'][0]})")
            else:
                root = (stp or {}).get("roots", {}).get(inst, {})
                via = f" via {short_intf(info['root_port'])}" if info["root_port"] else ""
                lines.append(f"  {name}: root is {root.get('device') or info['root'][1]}{via}"
                             f" (own priority {info['bridge'][0]})")
    elif tree.get("none"):
        lines.append("spanning tree: no instance (no switched VLAN port is up)")
    elif d["vlans"]:
        lines.append("spanning tree: not read (no output saved, or a platform not parsed yet)")
    for v in sorted(d["vlans"]):
        info = d["vlans"][v]
        ports = ", ".join(short_intf(x) for x in info["ports"])
        lines.append(f"VLAN {v} {info['name']}" + (f": {ports}" if ports else ""))
    if not d["vlans"]:
        lines.append("no VLAN output saved (router, firewall, or a platform not read yet)")
    return "\n".join(lines)


def _links_under_devices(root):
    """Order a page's cells so site boxes are at the back, then links and their labels, then
    devices on top: a link never hides a device's name."""
    def rank(el):
        cell = el if el.tag == "mxCell" else el.find("mxCell")
        if cell.get("edge") == "1":
            return 2
        if cell.get("vertex") != "1":
            return 0
        if "dashed=1;fillColor=none" in (cell.get("style") or ""):
            return 1
        return 3 if cell.get("connectable") == "0" else 4
    kids = list(root)
    for k in kids:
        root.remove(k)
    for k in sorted(kids, key=rank):      # sorted() is stable: same-rank cells keep their order
        root.append(k)


def has_l2(topo):
    return any(d["vlans"] or d["trunks"] for d in topo["devices"].values())


def write(path, topo, title="Network"):
    pos, boxes = layout(topo)
    legend_y = max((b[2] + b[4] for b in boxes), default=400) + 40
    routing = control.routing(topo)
    mx = ET.Element("mxfile", host="netops-skills network-diagram", type="device")
    page_l1(mx, topo, pos, boxes, legend_y, routing)
    page_l3(mx, topo, pos, boxes, legend_y + GAP_Y, routing)
    if has_l2(topo):
        page_l2(mx, topo, pos, boxes, legend_y, control.spanning_tree(topo))
    for d in mx.iter("diagram"):
        d.set("name", f"{title}: {d.get('name')}")
    for root in mx.iter("root"):
        _links_under_devices(root)
    ET.indent(mx)
    path.write_text(ET.tostring(mx, encoding="unicode"), encoding="utf-8")
    return [d.get("name") for d in mx.iter("diagram")]
