# ============================================================
# Script:       pqcworkbook.py
# Purpose:      The Excel workbook of an audit: a summary, every finding with its proof, every source with
#               its link, the certificates, what was seen but not audited and what was not checked. Without
#               the openpyxl package, the same rows as one CSV file for each sheet.
# Usage:        book = pqcworkbook.write(rep, items, folder)
#               # {kind: "xlsx" or "csv", files: [Path][, how]}: how says why there is no workbook, or why
#               # it has another name
# Author:       G Talks Tech
# Notes:        Built from the report record; decides nothing. Cells, formula-like text and CSVs:
#               lib/tablefile. Excel on Windows locks an open workbook: the new one is then written beside it
#               under another name, so nothing of the run is lost and the page links to the right file.
# ============================================================
import io

import classic
import findings as fd
import pluginlib  # noqa: F401  (puts the network-ops lib on the path)
import pqcrank
import pqcsummary as say
import tablefile
import vpnreport
from pagetext import ENGINEER
from vpnproof import PHASES

HOW = ("The Excel workbook needs the Python package openpyxl, which is not installed. This run wrote the same rows as CSV files "
       "instead. To get the workbook, install it with 'python -m pip install openpyxl' (ask the user first) and run the same "
       "command again.")
TAKEN = ("{old} could not be replaced: it is probably open in Excel. It still holds an earlier run. This run's is {new}. Close "
         "the old one and delete it.")
FAILED = ("The {kind} could not be written ({error}). Close {name} if it is open and run the same command again. The page and "
          "the JSON file are complete.")
TRIES = 9
FINDINGS = ("Order", "Status", "Use of encryption", "Devices", "Name", "When", "Check first", "What to do next", "How",
            "Why it has this place", "What was found", "Proof", "Works on the running release", "First release that adds it",
            "Planned", "Sources", "Ranking step",
            "Crosses the internet or a carrier", "Private for more than 5 years", "Older key exchange or key in use", "Lead, not a result", "Change plan key")
SOURCES = ("Order", "Devices", "Use of encryption", "Question", "Answer", "Vendor's words", "Link", "Page date", "Checked",
           "Saved copy", "Copy saved on", "Copy age in days", "Warnings")
CERTIFICATES = ("Device", "Name", "What it is", "Type", "Size in bits", "Expires", "Expired", "NSA and NIST", "Problem", "File", "Line")
SEEN = ("What", "Kind", "Name", "Address", "Model it gives", "Seen from", "Why it is here")
UNCHECKED = ("What", "Item", "Why", "What to do")
WIDTHS = {
    "Findings": dict(zip(FINDINGS, (7, 20, 20, 22, 26, 18, 46, 46, 46, 46, 40, 60, 14, 14, 24, 60, 30, 14, 14, 40, 24, 22))),
    "Sources": dict(zip(SOURCES, (7, 22, 20, 34, 16, 70, 60, 12, 22, 24, 13, 10, 40))),
    "Certificates": dict(zip(CERTIFICATES, (22, 28, 24, 12, 10, 12, 10, 50, 50, 34, 8))),
    "Seen, not audited": dict(zip(SEEN, (16, 18, 28, 18, 28, 50, 50))),
    "Not checked": dict(zip(UNCHECKED, (24, 50, 60, 60)))}
PARTS = {"running": "Works on the running release", "first_release": "First release that adds it", "planned": "Planned"}
BLUE = "2F4FB5"
NOT_ENCRYPTED, NOT_SET_UP, UNPROTECTED = "Not encrypted", "Not configured", "Runs without protection"
FILLS = {fd.CONFIRMED: "DFF3E4", fd.NO_CHANGE: "DFF3E4", fd.CONFIGURED: "FFF3CC", fd.UNCONFIRMED: "FFF3CC",
         fd.SUPPORTED: "FCE3D3", fd.NOT_SUPPORTED: "FCE3D3", NOT_ENCRYPTED: "FCE3D3"}


def _lines(parts):
    return "\n".join(p for p in parts if p)


# ---------- one finding ----------
def _ends(f):
    """Every judged part of a finding: the finding itself, or each judged end of a VPN."""
    return [e for e in f["vpn"]["ends"] if e["judged"]] if f.get("vpn") else [f]


def _supports(f):
    """[(device, what the question is about, the three-part support answer)]."""
    out = []
    for e in _ends(f):
        out += [(e["device"], "", e["support"])] if e["support"] else []
        out += [(e["device"], "Post-quantum pre-shared key: ", e["stopgap"])] if e.get("stopgap") else []
    return out


def _line(e):
    who = f"{e['device']}, " if "device" in e else ""
    how = f" (live output of {e['taken'].replace('T', ' ')}" + (", supplied by the engineer)" if e["supplied_by_engineer"] else ")") \
        if "taken" in e else ""
    return f"{who}{e['file']} line {e['line']}: {e['text']}{how}" if "file" in e else f"{who}{e['text']}"


def _proof(f):
    vpn, out = f.get("vpn"), []
    if vpn:
        out += [f"VPN {vpn['id']}"]
        if vpn["paired"]:
            out += [f"Paired because {vpn['paired']['why']}", *map(_line, vpn["paired"]["evidence"])]
    for e in _ends(f):
        if vpn:
            out.append(f"{e['device']}, {e['name']}:" + "".join(
                f" {title}: {vpnreport.SAYS[e['phases'][p]['post_quantum']]}." for p, title in PHASES.items() if e["phases"]))
        out += [_line(r) for r in e["evidence"] + ((e.get("unprotected") or {}).get("lines") or [])] + [f"Not in {a['file']}: {a['text']}" for a in e["absent"]]
        ppk = (e.get("pre_shared_key") or {}).get("line")
        out += [f"Post-quantum pre-shared key, {e['pre_shared_key']['state']}: {_line(ppk)}"] if ppk else []
    if vpn and vpn["stopgap"]:
        out += [f"Stopgap: {vpnreport.BOTH[vpn['stopgap']['both_ends']]} {vpn['stopgap']['limits']}"]
    if vpn and vpn["protected"] != "no":
        out += [f"To confirm on {p['device']}: {' and '.join(p['commands'])}" + (
            f". Run it yourself and save only its output as {p['save_as']}. Never save the unfiltered output: it holds session keys"
            if p["save_as"] else " (a new snapshot collects it)") for p in vpn["prove_with"]]
    crosses = vpn["crosses"] if vpn else f.get("crosses")
    out += [f"Crosses the internet or a carrier: {crosses['answer']} ({crosses['why']})", *map(_line, crosses["evidence"])] \
        if crosses else []
    return _lines(out)


def source_rows(rep):
    """One row for each quoted sentence and each page checked, in the order of the findings."""
    out = []

    def add(order, devices, use, question, part):
        for s in part["sources"] + part.get("pages_checked", []):
            copy, quote = s["copy"], s.get("quote")
            seen = s["checked"] if quote else s["opened"] or bool(copy)
            out.append({
                "Order": order, "Devices": devices, "Use of encryption": use, "Question": question,
                "Answer": part.get("answer"), "Vendor's words": quote or "(page checked, nothing found)", "Link": s["url"],
                "Page date": s.get("page_date"), "Checked": "yes, on a saved copy" if seen and copy else
                "yes" if seen else "no, the page did not open",
                "Saved copy": None if not copy else "from the engineer" if copy["from"] == ENGINEER else "from an earlier run",
                "Copy saved on": copy and copy["saved"], "Copy age in days": copy and copy["age_days"],
                "Warnings": " ".join((copy["warnings"] if copy else []) + ([s["note"]] if s.get("note") else [])) or None})
    for w in rep["wrong_pairs"]:
        add(None, w["device"], "Model and release", "First release for this model", {**w, "answer": w["first_release"]})
    for f in rep["findings"]:
        for device, about, support in _supports(f):
            for k, label in PARTS.items():
                if support.get(k):
                    add(f["rank"], device, rep["use_titles"][f["use"]] + (f": {f['name']}" if f["name"] else ""), about + label,
                        support[k])
    return out


def _source_text(f):
    """The sources in one cell: each quoted sentence or page once, with every question it answers. The
    Sources sheet has them one by one, with links to click."""
    said = {}
    for r in source_rows({"wrong_pairs": [], "findings": [f], "use_titles": {f["use"]: ""}}):
        copy = f" {r['Saved copy']}, {r['Copy saved on']}, {r['Copy age in days']} days old. {r['Warnings']}".rstrip() \
            if r["Saved copy"] else ""
        said.setdefault((r["Vendor's words"], r["Link"], r["Checked"] + copy), {})[r["Question"]] = True
    return _lines(f"{', '.join(asked)}: \"{words}\" {link}. Checked: {checked}" for (words, link, checked), asked in said.items())


def _tunnel_rows(rep):
    """The tunnels with no encryption at all. They have no rank: nobody needs a quantum computer to read them."""
    return [{"Status": NOT_ENCRYPTED, "Use of encryption": "None: a tunnel with no IPsec", "Devices": t["between"],
             "Name": ", ".join(dict.fromkeys(x.split(" ", 1)[1] for x in t["tunnels"])), "What to do next": t["next_step"],
             "Check first": None if t["mapped"] else say.LICENSE, "Why it has this place": t["why"], "Proof": _lines(map(_line, t["lines"])),
             "Crosses the internet or a carrier": t["crosses"]} for t in rep["plain_tunnels"]]


def _use(rep, f):
    """The use, or what the device has in place of it: SNMP with a community string is not SNMPv3."""
    if f["answer"] != fd.NOT_IN_USE:
        return rep["use_titles"][f["use"]]
    return f["unprotected"]["name"] if f["unprotected"] else rep["feature_titles"][f["use"]]


def _classical(f):
    """The Diffie-Hellman groups of a VPN by key exchange, and what NSA and NIST say of the older ones."""
    old = f.get("classical")
    if not old:
        return None
    said = {p: ["not shown" if g is None else str(g) for g in groups] for p, groups in old["groups"].items()}
    return _lines([f"{PHASES[p]}: {'Diffie-Hellman group ' + ', '.join(g) if g else 'no key exchange of its own'}" for p, g in said.items()]
                  + [old["say"]])


def finding_rows(rep):
    out, warned = _tunnel_rows(rep), set()
    for f in rep["findings"]:
        def answers(k, f=f):
            said = [(d, s[k]["answer"] + ("" if s[k]["checked"] else " (not checked)")) for d, about, s in _supports(f)
                    if not about and s.get(k)]
            return said[0][1] if len(said) == 1 else _lines(f"{d}: {a}" for d, a in said)
        vpn = f.get("vpn")
        crosses = vpn["crosses"] if vpn else f.get("crosses")
        out.append({
            "Order": f["rank"], "Status": f["status"] or (UNPROTECTED if f["unprotected"] else NOT_SET_UP), "Use of encryption": _use(rep, f),
            "Devices": " and ".join(say.devices(f)), "Name": f["name"], "Check first": say.check_first([f], warned),
            "What to do next": f["next_step"], "How": _lines(
                (f"{e['device']}: " if vpn else "") + e["how"] for e in _ends(f) if e.get("how")), "When": f["when"],
            "Why it has this place": f["rank_reason"], "What was found": _lines(
                (f"{e['device']}: " if vpn else "") + e["reasoning"] for e in _ends(f) if e["reasoning"]),
            "Proof": _proof(f), "Works on the running release": answers("running"),
            "First release that adds it": answers("first_release"), "Planned": answers("planned"), "Sources": _source_text(f),
            "Ranking step": f"{f['rank_step']}. {pqcrank.STEPS[f['rank_step']]}" if f["rank_step"] else None,
            "Crosses the internet or a carrier": crosses and crosses["answer"],
            "Private for more than 5 years": vpn and (vpn["privacy"]["answer"] or ("nobody answered, ranks as yes" if f["rank"] else "nobody answered")),
            "Older key exchange or key in use": _classical(f), "Lead, not a result": f["lead"], "Change plan key": f["key"] if say.is_open(f) else None})
    return out


# ---------- the other sheets ----------
def certificate_rows(rep):
    return [{"Device": c["device"], "Name": c["name"], "What it is": c["what"], "Type": c["type"], "Size in bits": c["size"],
             "Expires": c["expires"], "Expired": "yes" if c["expires"] and c["expires"] < rep["date"] else None,
             "NSA and NIST": (classic.key(c) or {}).get("say"), "Problem": c["problem"], "File": c["file"], "Line": c["line"]} for c in rep["certificates"]]


def seen_rows(rep):
    return [{"What": s["what"], "Kind": s.get("kind"), "Name": s.get("name"), "Address": s["address"],
             "Model it gives": s.get("platform"), "Seen from": _lines(f"{x['device']}, {x.get('port') or x.get('vpn')}"
                                                                      for x in s["seen_from"]),
             "Why it is here": s["why"]} for s in rep["seen_not_audited"]]


def unchecked_rows(rep):
    """Everything the page's last section says, one row each."""
    row = lambda what, item, why="", do="": dict(zip(UNCHECKED, (what, item, why, do)))  # noqa: E731
    out = [row("Scope", f"this run looked at {k} {v} only") for k, v in rep["scope"].items() if v]
    out += [row("Inventory", w["device"], w["text"], "Correct the model or release, or take a new snapshot. Then run again.")
            for w in rep["wrong_pairs"]]
    out += [row("Device", d["name"], d["why"]) for d in rep["not_covered"]]
    out += [row("Use of encryption", rep["use_titles"][u], f"not covered yet on {p}") for p, us in rep["uses_not_covered"].items()
            for u in us]
    for k, word in (("declined", "the user said no"), ("refused", ""), ("not_run", "")):
        out += [row("Saved output", f"{r['device']}: {r['command']}", r.get("why") or word, r.get("permission") or "")
                for r in rep["missing_output"][k]]
    out += [row("VPN far end", " and ".join(say.devices(f)) + f": {f['name']}", f["vpn"]["far_end"]["why"], f["next_step"])
            for f in rep["findings"] if (f.get("vpn") or {}).get("far_end")]
    out += [row("VPN far end", d, "it takes any VPN peer, so it may have far ends the saved config does not show")
            for d in dict.fromkeys(d for f in rep["findings"] for d in (f.get("vpn") or {}).get("takes_any_peer", []))]
    out += [row("Vendor page", p["url"], f"{p['why']}. Needed for {', '.join(p['needed_for'])}", p["what_to_do"])
            for p in rep["pages_not_opened"]]
    out += [row("Saved page", p["file"], p["why"]) for p in rep["saved_pages_not_used"]]
    out += [row("Certificate or key", f"{c['device']}: {c['name']}", c["problem"]) for c in rep["certificates"] if c["problem"]]
    out += [row("Virtual image", v["device"], f"{v['image']}. No hardware model, so only its release was judged")
            for v in rep["virtual_images"]]
    out += [row("Privacy answer", v, "nobody answered, so it ranks as more than 5 years") for v in rep["privacy"]["not_answered"]]
    out += [row("Neighbors", d, "no CDP or LLDP neighbor list is saved, or it is turned off") for d in rep["neighbors"]["not_read"]]
    if rep["neighbors"]["no_name"]:
        out.append(row("Neighbors", f"{rep['neighbors']['no_name']} gave no name", "they are not on the seen list"))
    return out + [row("Note", n) for n in rep["notes"]]


def summary_rows(rep, items):
    out = [("Verdict", rep["verdict"]), ("Date", rep["date"]), ("Saved output", rep["snapshot"]["text"]), ("", "")]
    out[1:1] = [("Tunnel with no encryption", f"{t['between']}: {t['why']}") for t in rep["plain_tunnels"]]
    out += [(f"Do first, {n}", _lines([i["what"], i["check_first"] and f"Check first: {i['check_first']}", i["next_step"]]))
            for n, i in enumerate(items[:say.TOP], 1)] or [("Do first", "Nothing in what was checked")]
    certs = [f["status"] for f in rep["findings"] if f["use"] == "certificates"]
    rest = [f["status"] for f in rep["findings"] if f["use"] != "certificates"]
    out += [("", "")] + [(s, f"{rest.count(s)}, and {certs.count(s)} for certificates and host keys" if s in certs else rest.count(s))
                         for s in fd.STATUSES]
    off = [bool(f["unprotected"]) for f in rep["findings"] if f["answer"] == fd.NOT_IN_USE]
    out += [(NOT_SET_UP, off.count(False)), (UNPROTECTED, off.count(True)), ("", "")]
    out += [(f"What \"{s}\" means", w) for s, w in say.STATUS_WORDS.items()]
    out += [(f"What \"{NOT_SET_UP}\" means", "the device does not use this feature, so there is nothing to change for post-quantum"),
            (f"What \"{UNPROTECTED}\" means", "it is on without encryption or without a key, such as plain syslog. A hardening job for today, not a post-quantum one")]
    out += [("", ""), ("What NSA and NIST say", f"{classic.ABOUT} {classic.SHORT}"), ("NSA statement", classic.RULES["sources"]["nsa"]),
            ("NIST dates", classic.RULES["sources"]["nist"])]
    return out + [("", ""), ("Limits", "This audit reads saved output only. It may not have found every use of encryption. See the "
                                       "sheets \"Seen, not audited\" and \"Not checked\".")]


# ---------- writing ----------
def _sheets(rep):
    """[(name, columns, rows, link columns)], for the workbook and the CSV files."""
    return [("Findings", FINDINGS, finding_rows(rep), ()), ("Sources", SOURCES, source_rows(rep), {"Link"}),
            ("Certificates", CERTIFICATES, certificate_rows(rep), ()), ("Seen, not audited", SEEN, seen_rows(rep), ()),
            ("Not checked", UNCHECKED, unchecked_rows(rep), ())]


def _xlsx(rep, items, xl):
    wb = xl.Workbook()
    wb.remove(wb.active)
    ws = tablefile.sheet(wb, "Summary", ("Item", "Value"), [dict(zip(("Item", "Value"), r)) for r in summary_rows(rep, items)],
                         {"Item": 40, "Value": 95}, header=BLUE)
    ws.auto_filter.ref = None                   # a page to read, not a table
    for cell in ws["A"][1:]:
        cell.font = xl.styles.Font(name="Calibri", bold=True)
    for cell in ws["B"][1:]:
        cell.alignment = xl.styles.Alignment(wrap_text=True, vertical="top", horizontal="left")
    for name, columns, rows, links in _sheets(rep):
        tablefile.sheet(wb, name, columns, rows, WIDTHS[name], links, header=BLUE, fills={"Status": FILLS})
    for ws in wb:                               # printed: one page wide, with the header on each page
        ws.page_setup.orientation, ws.page_setup.fitToHeight = "landscape", 0
        ws.sheet_properties.pageSetUpPr = xl.worksheet.properties.PageSetupProperties(fitToPage=True)
        ws.print_title_rows = "1:1"
    wb["Findings"].freeze_panes = "E2"          # the first columns stay in view too
    wb.properties.title = f"Post-quantum readiness {rep['date']}"
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _place(folder, stem, suffix, put):
    """Write one file with put(path): under its own name, or beside it when that one can't be replaced.
    Returns (path, the first error or None). Raises OSError when no name works."""
    first = None
    for n in range(1, TRIES + 1):
        path = folder / f"{stem}{f'-{n}' if n > 1 else ''}{suffix}"
        try:
            put(path)
            return path, first
        except OSError as e:
            first = first or e
    raise first


def write(rep, items, folder):
    xl = tablefile.openpyxl()
    kind, stem, how, files = "xlsx" if xl else "csv", rep["date"], [] if xl else [HOW], []
    if xl:
        data = _xlsx(rep, items, xl)
        todo = [(stem, lambda p: p.write_bytes(data))]
    else:
        todo = [(f"{stem}-{name.lower().replace(',', '').replace(' ', '-')}", lambda p, c=columns, r=rows:
                 tablefile.write_csv(p, c, r)) for name, columns, rows, _ in _sheets(rep)]
    for name, put in todo:
        try:
            path, trouble = _place(folder, name, f".{kind}", put)
            files.append(path)
            if trouble:
                how.append(TAKEN.format(old=f"{name}.{kind}", new=path.name))
        except OSError as e:
            how.append(FAILED.format(kind="workbook" if xl else "CSV file", name=f"{name}.{kind}", error=type(e).__name__))
    return {"kind": kind, "files": files, **({"how": " ".join(how)} if how else {})}
