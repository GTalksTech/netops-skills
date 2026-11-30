# ============================================================
# Script:       preview.py
# Purpose:      Draw the Physical (L1) page as one small, self-contained SVG for a quick look
#               in a chat (an inline visual) or on GitHub, without opening draw.io. Same layout
#               as the .drawio Physical page (sites side by side, device roles top to bottom),
#               same line colours and dash styles, a legend of the link kinds drawn, and each
#               link labelled with its subnet. Hover a link or device for its interfaces.
# Author:       G Talks Tech
# GitHub:       github.com/GTalksTech/netops-skills (plugins/network-ops)
# ============================================================
import ipaddress
import xml.etree.ElementTree as ET

import pluginlib  # noqa: F401
import topology
from topology import short_intf

import drawio

BOX_W, BOX_H = 150, 40
LINE = {topology.NEIGHBOR: ("#005073", None), topology.SPREADSHEET: ("#1E8449", None),
        topology.SUBNET: ("#C0392B", "6 4"), topology.TUNNEL: ("#8E44AD", "8 4")}
FILL = {"firewall": ("#FDEDEC", "#C0392B"), "provider": ("#F4F6F7", "#5D6D7E")}
KNOWN, UNKNOWN = ("#FAFAFA", "#005073"), ("#EEEEEE", "#999999")
FONT = "font-family:Segoe UI,Helvetica,Arial,sans-serif"


def _shared_subnet(topo, l):
    """The subnet both ends of a link have an address in ("" when none): a neighbor link's label."""
    if l["note"] and l["kind"] in (topology.SUBNET, topology.TUNNEL):
        return l["note"]
    ends = []
    for side in ("a", "b"):
        addrs = (topo["devices"].get(l[side], {}).get("ips") or {}).get(l[f"{side}_intf"]) or []
        ends.append({ipi.network for ipi, _vrf in addrs if isinstance(ipi, ipaddress.IPv4Interface)})
    common = ends[0] & ends[1]
    return str(min(common)) if common else ""


def _label(topo, l):
    net = _shared_subnet(topo, l)
    if l["kind"] == topology.TUNNEL:
        return " ".join(x for x in ("tunnel", short_intf(l["a_intf"]), net) if x)
    if l["members"]:
        return " ".join(x for x in (short_intf(l["a_intf"]), f"({len(l['members'])} links)", net) if x)
    return net


def svg(topo, title="Network"):
    """The Physical (L1) preview as SVG text."""
    pos, boxes = drawio.layout(topo)
    center = {n: (x + drawio.W / 2, y + drawio.H / 2) for n, (x, y) in pos.items()}
    right = max([x + w for _s, x, _y, w, _h in boxes] + [cx + BOX_W / 2 for cx, _ in center.values()] + [420])
    bottom = max([y + h for _s, _x, y, _w, h in boxes] + [cy + BOX_H / 2 for _, cy in center.values()] + [100])
    kinds = [k for k, _t in drawio.LEGEND if any(l["kind"] == k for l in topo["links"])] or [topology.NEIGHBOR]
    legend_y = bottom + 30
    width, height = right + drawio.MARGIN, legend_y + 22 * len(kinds) + 10

    root = ET.Element("svg", xmlns="http://www.w3.org/2000/svg", viewBox=f"0 0 {round(width)} {round(height)}",
                      width=str(round(width)), height=str(round(height)), role="img")
    ET.SubElement(root, "title").text = f"{title}: Physical (L1)"
    ET.SubElement(root, "rect", x="0", y="0", width="100%", height="100%", fill="#FFFFFF")
    t = ET.SubElement(root, "text", x=str(drawio.MARGIN), y="28", style=f"{FONT};font-size:16px;font-weight:600",
                      fill="#1B2631")
    t.text = f"{title}: Physical (L1), {len(topo['devices'])} devices, {len(topo['links'])} links"

    for site, x, y, w, h in boxes:      # site boxes at the back
        ET.SubElement(root, "rect", x=str(round(x)), y=str(round(y)), width=str(round(w)), height=str(round(h)),
                      rx="10", fill="none", stroke="#999999", **{"stroke-dasharray": "5 4"})
        s = ET.SubElement(root, "text", x=str(round(x + 10)), y=str(round(y + 18)),
                          style=f"{FONT};font-size:13px;font-weight:600", fill="#566573")
        s.text = site

    labels = []
    for l in sorted(topo["links"], key=lambda l: (l["a"], l["a_intf"])):     # links under the devices
        (x1, y1), (x2, y2) = center[l["a"]], center[l["b"]]
        color, dash = LINE[l["kind"]]
        g = ET.SubElement(root, "g")
        ET.SubElement(g, "title").text = (f"{l['a']} {short_intf(l['a_intf'])} - {l['b']} {short_intf(l['b_intf'])}"
                                          f" ({l['kind']})")
        attrs = {"stroke": color, "stroke-width": "4" if l["members"] else "2"}
        if dash:
            attrs["stroke-dasharray"] = dash
        ET.SubElement(g, "line", x1=str(round(x1)), y1=str(round(y1)), x2=str(round(x2)), y2=str(round(y2)), **attrs)
        text = _label(topo, l)
        if text:
            labels.append((text, (x1 + x2) / 2, (y1 + y2) / 2, color))

    for n, d in sorted(topo["devices"].items()):
        cx, cy = center[n]
        known = d["in_inventory"] or bool(d["seen_files"])
        fill, stroke = FILL.get(d["role"], KNOWN) if known else UNKNOWN
        g = ET.SubElement(root, "g")
        ET.SubElement(g, "title").text = drawio._role_tip(d)
        attrs = {"stroke-dasharray": "4 3"} if not known else {}
        ET.SubElement(g, "rect", x=str(round(cx - BOX_W / 2)), y=str(round(cy - BOX_H / 2)), width=str(BOX_W),
                      height=str(BOX_H), rx="18" if d["role"] == "provider" else "6", fill=fill, stroke=stroke,
                      **{"stroke-width": "1.5"}, **attrs)
        name = ET.SubElement(g, "text", x=str(round(cx)), y=str(round(cy + 4)), fill="#1B2631",
                             style=f"{FONT};font-size:12px;font-weight:600", **{"text-anchor": "middle"})
        name.text = n

    for text, x, y, color in labels:      # labels last, so no device covers one
        w = 6.2 * len(text) + 10
        ET.SubElement(root, "rect", x=str(round(x - w / 2)), y=str(round(y - 9)), width=str(round(w)), height="16",
                      rx="3", fill="#FFFFFF", **{"fill-opacity": "0.9"})
        lt = ET.SubElement(root, "text", x=str(round(x)), y=str(round(y + 3)), fill=color,
                           style=f"{FONT};font-size:10px", **{"text-anchor": "middle"})
        lt.text = text

    for i, kind in enumerate(kinds):
        y = legend_y + i * 22
        color, dash = LINE[kind]
        attrs = {"stroke-dasharray": dash} if dash else {}
        ET.SubElement(root, "line", x1=str(drawio.MARGIN), y1=str(y), x2=str(drawio.MARGIN + 40), y2=str(y),
                      stroke=color, **{"stroke-width": "2"}, **attrs)
        lt = ET.SubElement(root, "text", x=str(drawio.MARGIN + 50), y=str(y + 4), fill="#1B2631",
                           style=f"{FONT};font-size:11px")
        lt.text = dict(drawio.LEGEND)[kind]
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def write(path, topo, title="Network"):
    path.write_text(svg(topo, title) + "\n", encoding="utf-8")
