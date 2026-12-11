# ============================================================
# Script:       workbook.py
# Purpose:      The Excel workbook a run writes next to its JSON and HTML reports, to attach to a
#               ticket (issue #64): a summary sheet, the findings (one row per CVE on each device),
#               the upgrade plan and the unconfirmed calls, each with filters and clickable source
#               links. Without the openpyxl package it writes the same rows as one CSV instead and
#               says how to get the workbook.
# Author:       G Talks Tech
# Notes:        Built from the same report the JSON and HTML come from; nothing here calls the
#               model. Device output is masked again (common.mask). A cell is never a formula:
#               text from advisories or device output that starts like one (= + - @) stays text
#               (OWASP CSV injection). Links are https only.
# ============================================================
import csv
import re

import report
from common import mask

HOW = ("The Excel workbook needs the Python package openpyxl, which is not installed: this run wrote "
       "the same rows as a CSV instead. To get the workbook from the next run, install it with "
       "'python -m pip install openpyxl' (ask the user first).")
COLUMNS = ("Priority", "Score", "CVE or finding", "Title", "Advisory", "CVE record", "Device", "Version", "Call",
           "Why (cited lines)", "Priority rule and drivers", "Fix options", "Upgrade target", "Sources",
           "CISA KEV", "Internet-facing", "What closes it", "Check commands")
LINKS = {"Advisory", "CVE record"}        # https only; the rest is text
UPGRADE_COLUMNS = ("Device", "Version", "Model", "Worst", "Affected CVEs", "In CISA KEV", "Upgrade to",
                   "Clears", "Other trains that fix them all", "Upgrade path", "No fixed release",
                   "End of security support", "Look up fixed releases")
CELL_MAX = 32000                          # Excel holds at most 32,767 characters in a cell
FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
WIDTHS = {"Priority": 9, "Score": 7, "CVE or finding": 17, "Title": 40, "Advisory": 14, "CVE record": 14,
          "Device": 18,
          "Version": 12, "Call": 12, "Why (cited lines)": 70, "Priority rule and drivers": 45,
          "Fix options": 60, "Upgrade target": 14, "Sources": 40, "CISA KEV": 9, "Internet-facing": 10,
          "What closes it": 50, "Check commands": 40}


def _openpyxl():
    """The openpyxl module, or None when it is not installed (the run then writes the CSV)."""
    try:
        import openpyxl
    except ImportError:
        return None
    return openpyxl


# ---------- the rows (shared by the workbook and the CSV) ----------
def _join(parts, sep="\n"):
    return sep.join(p for p in parts if p)


def _evidence(p):
    """The proof of one call: the version line, the condition, the vendor's sentence with its
    source, then each cited line with its file and line number (masked: device output)."""
    out = [report.proof_text(p)]
    q = p.get("vendor_quote") or {}
    if q.get("text") and q["text"] not in str(p.get("condition")):
        out.append(f"Vendor ({q.get('source') or 'advisory'}): \"{q['text']}\"")
    cited = {}          # (file, line): the line as cited; a check's output adds its command
    for e in p.get("evidence") or []:
        cited.setdefault((e.get("file"), e.get("line")), f"{e.get('file')}:{e.get('line')}: {e.get('text')}")
    for c in p.get("checks") or []:
        for x in c.get("lines") or []:
            cited.setdefault((c.get("file"), x.get("line")),
                             f"{c.get('file')}:{x.get('line')}: {x.get('text')} (check: {c.get('command')})")
    lines = list(cited.values()) or [f"config: {x}" for x in p.get("lines") or []]
    return _join([*out, *(mask(str(x)) for x in lines)])


def _fix_options(f):
    fo = f.get("fix_options") or {}
    if not fo:
        return f.get("fix") or ""
    lines = [fo.get("statement")]
    for name, part in (("Workaround", fo.get("workaround") or {}), ("Fixed release", fo.get("fixed_release") or {})):
        t = part.get("trade_off") or {}
        if t.get("line"):
            lines.append(f"{name} trade-off: {t['line']}")
    return _join(lines)


def _sources(f, x=None):
    """Where the call and its priority came from: the version match, the vendor's text, the
    severity, CISA KEV and EPSS."""
    p = (x or {}).get("proof") or {}
    out = [f"version match: {x['matched_by']}" if (x or {}).get("matched_by") else None,
           f"condition: {(p.get('vendor_quote') or {}).get('source')}" if (p.get("vendor_quote") or {}).get("source")
           else None,
           f"call: {p['basis']}" if p.get("basis") else None,
           f"severity: {(f.get('severity') or {}).get('text')}" if (f.get("severity") or {}).get("text") else None,
           f"CISA KEV, added {f['kev'].get('dateAdded')}" if f.get("kev") else None,
           f"FIRST EPSS {f['epss']['epss']:.3f} ({f['epss'].get('date')})" if (f.get("epss") or {}).get("epss")
           is not None else None,
           ]
    if not x:
        out += [str(s) for s in f.get("sources") or []]
    return _join(out)


def _rule(x):
    return report._rule_text(x) or x.get("rule") or ""


def upgrade_target(plan_row, cve, x):
    """The release to move this device to for this CVE: the device's one upgrade target when the
    upgrade plan counts it as fixing this CVE, 'none named' when the plan lists it without a fixed
    release, else (an unconfirmed call, which the plan does not count) the CVE's own fixed releases."""
    r = plan_row or {}
    if r.get("upgrade_to") and cve in (r.get("fixed_per_cve") or {}):
        return r["upgrade_to"]
    if any(n.get("cve") == cve for n in r.get("no_fixed_release") or []):
        return "none named: see the advisory"
    fixed = x.get("fixed_releases") or []
    return f"fixed in {', '.join(fixed)}" if fixed else ""


def missing_note(rep, x):
    """For a call unconfirmed for want of saved output (issue #66): the commands the run asked to run
    on its device, refused or ran, and what the user decided (rep['missing_output']). '' otherwise."""
    mo, dev = rep.get("missing_output") or {}, x.get("device")
    if not mo or (x.get("reason") or {}).get("code") != "output missing":
        return ""
    ran = mo.get("ran") or {}
    q = lambda cs: ", ".join(repr(c) for c in cs)  # noqa: E731
    parts = [f"asked: {q(e['commands'])}" for e in mo.get("commands") or [] if e.get("device") == dev]
    parts += [f"refused, never run: {q([r['command']])}" for r in (mo.get("refused") or []) + (ran.get("refused") or [])
              if r.get("device") == dev]
    if ran.get("saved", {}).get(dev):
        parts.append(f"ran and saved: {q([r['command'] for r in ran['saved'][dev]])}")
    if ran.get("rejected", {}).get(dev):
        parts.append(f"rejected by the device: {q(ran['rejected'][dev])}")
    return f"Missing output ({mo.get('decision')}): " + "; ".join(parts) if parts else ""

def cve_rows(rep, section, call=None):
    """One row per CVE on each device in rep[section] ('findings', 'unconfirmed')."""
    plan = {r["device"]: r for r in rep.get("upgrade_plan") or []}
    rows = []
    for f in rep.get(section) or []:
        if f.get("type") != "cve":
            continue
        for x in f["devices"]:
            reason = x.get("reason") or {}
            closes = reason.get("closes") or ("settle the unknown features: " + ", ".join(x["unknown"])
                                              if x.get("unknown") else "")
            target = upgrade_target(plan.get(x["device"]), f["id"], x)
            why = _evidence(x.get("proof") or {})
            if section == "unconfirmed":
                why = _join(report.why_unconfirmed(x) + [why])
            rows.append({"Priority": x.get("priority") or f.get("priority"), "Score": x.get("score", f.get("score")),
                         "CVE or finding": f["id"], "Title": f.get("title") or "",
                         "Advisory": (f.get("links") or {}).get("advisory") or "",
                         "CVE record": (f.get("links") or {}).get("cve") or "",
                         "Device": x["device"], "Version": x.get("version") or "",
                         "Call": call or x.get("status") or "", "Why (cited lines)": why,
                         "Priority rule and drivers": _rule(x), "Fix options": _fix_options(f),
                         "Upgrade target": target, "Sources": _sources(f, x),
                         "CISA KEV": "yes" if f.get("kev") else "no",
                         "Internet-facing": "yes" if (x.get("inputs") or {}).get("publicly_exposed") else "no",
                         "What closes it": mask(_join([closes, missing_note(rep, x)])),
                         "Check commands": _join(x.get("check_commands") or [])})
    return rows


def event_rows(rep):
    """The event findings (attempts seen in the logs): one row each, with the device(s) they name."""
    rows = []
    for f in rep.get("findings") or []:
        if f.get("type") != "event":
            continue
        rows.append({"Priority": f.get("priority"), "Score": f.get("score"),
                     "CVE or finding": f["id"] + (f" ({f['cve']})" if f.get("cve") else ""),
                     "Title": f.get("title") or "", "Advisory": "", "CVE record": "", "Device": "", "Version": "",
                     "Call": "event", "Why (cited lines)": mask(_join([f.get("detail")] + [
                         str(e) for e in (f.get("evidence") or [])[:report.LOG_LINES]])),
                     "Priority rule and drivers": _rule(f), "Fix options": f.get("fix") or "",
                     "Upgrade target": "", "Sources": _sources(f),
                     "CISA KEV": "yes" if (f.get("inputs") or {}).get("actively_exploited") else "no",
                     "Internet-facing": "yes" if (f.get("inputs") or {}).get("publicly_exposed") else "no",
                     "What closes it": "", "Check commands": ""})
    return rows


def finding_rows(rep):
    return cve_rows(rep, "findings") + event_rows(rep)


def upgrade_rows(rep):
    eos = {w["device"]: w for w in rep.get("end_of_security_support") or []}
    out = []
    for r in rep.get("upgrade_plan") or []:
        w = r.get("end_of_security_support") or eos.get(r["device"]) or {}
        out.append({"Device": r["device"], "Version": r.get("version") or "", "Model": r.get("model") or "",
                    "Worst": r.get("worst") or "", "Affected CVEs": r.get("cves", 0), "In CISA KEV": r.get("kev", 0),
                    "Upgrade to": r.get("upgrade_to") or "none named in the advisory data",
                    "Clears": r.get("clears", 0), "Other trains that fix them all": ", ".join(r.get("upgrade_options") or []),
                    "Upgrade path": (r.get("upgrade_path") or {}).get("line") or "",
                    "No fixed release": _join(f"{n['cve']}: see {n.get('advisory') or 'the vendor advisory'}"
                                              for n in r.get("no_fixed_release") or []),
                    "End of security support": f"{report.support_level(w)}: {w['line']}" if w.get("line") else "",
                    "Look up fixed releases": r.get("check_fixed_release") or ""})
    return out


def summary_rows(rep):
    """(label, value) pairs: the run, the counts, the top actions and the ways to improve the scan."""
    c = rep.get("counts_unique") or rep.get("counts") or {}
    cache = rep.get("advisory_cache") or {}
    fr = rep.get("snapshot_freshness") or {}
    gaps = (rep.get("coverage") or {}).get("counts") or {}
    rows = [("Report", f"{report._title(rep)}, {str(rep.get('generated', ''))[:16].replace('T', ' ')}"),
            ("Devices scanned", len(rep.get("devices") or [])),
            ("Snapshot", f"{fr.get('decision', '')}; oldest {fr.get('oldest') or 'unknown'}" if fr else ""),
            ("Advisory data", f"fetched {str(cache.get('fetched', ''))[:10]}, {cache.get('age_days')} day(s) old"
             if cache else "no advisory cache")]
    rows += [(f"{p} findings", c.get(p, 0)) for p in ("P1", "P2", "P3", "P4")]
    rows += [("Unconfirmed CVEs", len(rep.get("unconfirmed") or [])),
             ("Accepted risk", len(rep.get("accepted_risk") or [])),
             ("Coverage gaps", f"{gaps.get('new', 0)} new, {gaps.get('still_open', 0)} still open, "
                               f"{gaps.get('fixed', 0)} fixed" if gaps else "")]
    rows.append(("", ""))
    rows += [(f"Top action {i} ({a.get('priority', '')})", f"{a['action']}. {'; '.join(a.get('reasons') or [])}")
             for i, a in enumerate((rep.get("summary") or {}).get("top_actions") or [], 1)]
    tips = rep.get("setup_tips") or []
    if tips:
        rows.append(("", ""))
        rows += [(f"{report.TIPS_HEAD} ({t['id']})", report.tip_text(t)) for t in tips]
    rows += [("", ""), ("Full detail", "the HTML report next to this file; every call's proof is in the JSON report")]
    return rows


# ---------- writing ----------
_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")   # control characters a workbook cell refuses


def _text(v):
    """A cell's value: numbers stay numbers, text is cut to what a cell holds."""
    if v is None:
        return ""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    s = _ILLEGAL.sub(" ", str(v))
    return s if len(s) <= CELL_MAX else s[:CELL_MAX - 20] + " ... (cut; see JSON)"


def csv_safe(v):
    """A CSV cell that a spreadsheet opens as text, never as a formula (OWASP CSV injection),
    leading spaces included: a spreadsheet may trim them before it reads the cell."""
    v = _text(v)
    return "'" + v if isinstance(v, str) and v.lstrip(" ").startswith(FORMULA_START) else v


def write_csv(rep, path):
    rows = finding_rows(rep) + cve_rows(rep, "unconfirmed", "unconfirmed")
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:     # the BOM lets Excel read UTF-8
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        for r in rows:
            w.writerow([csv_safe(r.get(k)) for k in COLUMNS])
    return path


def _sheet(wb, title, columns, rows, widths=None, links=()):
    from openpyxl.styles import Alignment, Font
    from openpyxl.utils import get_column_letter
    ws = wb.create_sheet(title)
    ws.append(list(columns))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for r in rows:
        ws.append([""] * len(columns))
        row = ws.max_row
        for i, k in enumerate(columns, 1):
            cell = ws.cell(row=row, column=i)
            v = _text(r.get(k))
            if k in links and isinstance(v, str) and v.startswith("https://"):
                cell.value = v
                cell.hyperlink = v
                cell.style = "Hyperlink"
                continue
            cell.value = v
            if isinstance(v, str):
                cell.data_type = "s"            # text that starts with '=' is not a formula
            cell.alignment = Alignment(wrap_text=True, vertical="top")
    for i, k in enumerate(columns, 1):
        ws.column_dimensions[get_column_letter(i)].width = (widths or {}).get(k, 18)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{max(ws.max_row, 1)}"
    return ws


def write_xlsx(rep, path, openpyxl):
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    _sheet(wb, "Summary", ("Item", "Value"), [{"Item": k, "Value": v} for k, v in summary_rows(rep)],
           {"Item": 34, "Value": 120})
    _sheet(wb, "Findings", COLUMNS, finding_rows(rep), WIDTHS, LINKS)
    _sheet(wb, "Upgrade plan", UPGRADE_COLUMNS, upgrade_rows(rep),
           {"Upgrade path": 60, "No fixed release": 50, "End of security support": 60, "Look up fixed releases": 30},
           {"Look up fixed releases"})
    _sheet(wb, "Unconfirmed", COLUMNS, cve_rows(rep, "unconfirmed", "unconfirmed"), WIDTHS, LINKS)
    wb.properties.title = report._title(rep)
    wb.save(path)
    return path


def write(rep, out, stamp):
    """Write <stamp>.xlsx, or <stamp>.csv without openpyxl. Returns {kind, path[, how]}: how says
    why there is no workbook (the package missing, or the file could not be written)."""
    xl = _openpyxl()
    kind = "xlsx" if xl else "csv"
    path = out / f"{stamp}.{kind}"
    try:
        write_xlsx(rep, path, xl) if xl else write_csv(rep, path)
    except OSError as e:        # most often the same file still open in Excel: the JSON and HTML stand
        return {"kind": kind, "path": path, "how": f"{path.name} could not be written ({type(e).__name__}: {e}); "
                                                   "close it if it is open and run the scan again"}
    return {"kind": kind, "path": path, **({} if xl else {"how": HOW})}
