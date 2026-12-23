# ============================================================
# Script:       pqcreport.py
# Purpose:      Write a checked audit as files in <folder>/reports: <date>.html, one self-contained
#               page, and the same data as <date>.json and last-report.json.
# Author:       G Talks Tech
# Notes:        Shows what the report record holds (readiness.py builds it) and decides nothing.
#               Every value is escaped: device names, saved lines and vendor text are not ours.
# ============================================================
import json
from html import escape
from pathlib import Path

import findings
from pagetext import ENGINEER
import vpnreport

CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1d2433;background:#fff}
h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:1.6rem 0 .4rem}.meta{color:#5a6374}.verdict{font-size:1.15rem;font-weight:600}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:.45rem .6rem;border-bottom:1px solid #dde1e8}
details{margin-top:.3rem}summary{cursor:pointer;color:#3b5bdb}code{background:#f2f4f8;padding:.1rem .25rem;overflow-wrap:anywhere}
blockquote{margin:.3rem 0;padding-left:.7rem;border-left:3px solid #c9d0dc}a{color:#3b5bdb;overflow-wrap:anywhere}"""
LABELS = {"running": "Running release", "first_release": "First release that adds it", "planned": "Planned"}


NEXT = {findings.SUPPORTED: "The running release supports it. It is not turned on yet.",
        findings.CONFIGURED: "It is set up, but no saved output shows a live session using it."}


def _link(url):
    return f'<a href="{escape(url)}">{escape(url)}</a>'


def _copy_text(copy):
    """Which saved page a quote was checked on, because the page itself did not open."""
    who = "a page supplied by the engineer, saved" if copy["from"] == ENGINEER else "the copy saved"
    days = copy["age_days"]
    return f"{who} {copy['saved']} ({days} day{'s' if days != 1 else ''} old)"


def _origin(s):
    """How far a quote was checked: empty when it was found on the page itself."""
    copy = s["copy"]
    if s["checked"]:
        return " <strong>" + escape(f"Checked on {_copy_text(copy)}. {' '.join(copy['warnings'])}".strip()) + "</strong>" \
            if copy else ""
    return (" <strong>Not checked: the page could not be opened" + (
        f", and {escape(_copy_text(copy))} does not hold this sentence" if copy else "") + ".</strong>")


def _saved_support(sup):
    """Which support answers rest on a saved page, shown without unfolding the proof."""
    used = {}
    for key, label in LABELS.items():
        part = sup.get(key) or {"sources": [], "pages_checked": []}
        for s in part["sources"] + part["pages_checked"]:
            if s["copy"] and s.get("checked", True):
                text = f"checked on {_copy_text(s['copy'])}. {' '.join(s['copy']['warnings'])}".strip()
                used.setdefault(text, {})[label] = True
    return "".join(f"<div>{escape(', '.join(labels))}: {escape(text)}</div>" for text, labels in used.items())


def _sources(part):
    out = "".join(f"<blockquote>\"{escape(s['quote'])}\"<br>{_link(s['url'])}"
                  + (f" (page dated {escape(s['page_date'])})" if s["page_date"] else "")
                  + _origin(s) + "</blockquote>" for s in part["sources"])
    if part.get("pages_checked"):
        out += "<br>Pages checked: " + ", ".join(
            _link(p["url"]) + (f" ({escape(_copy_text(p['copy']))})" if p["copy"] else
                                "" if p["opened"] else " (could not be opened by the script)")
            for p in part["pages_checked"])
    return out


def _proof_rows(f):
    if f.get("vpn"):
        return vpnreport.proof(f["vpn"], _end_rows)
    return _end_rows(f)


def _end_rows(f):
    rows = [f"<p>{escape(f['reasoning'])}</p>"]
    rows += [f"<div>{escape(e['file'])} line {e['line']}: <code>{escape(e['text'])}</code>"
             f"{vpnreport.taken(e)}</div>" for e in f["evidence"]]
    rows += [f"<div>Not in {escape(a['file'])}: <code>{escape(a['text'])}</code></div>" for a in f["absent"]]
    for key, label in LABELS.items():
        part = (f["support"] or {}).get(key)
        if part:
            rows.append(f"<div><strong>{label}:</strong> {escape(part['answer'])}{_sources(part)}</div>")
    return "".join(rows)


def _proof(f):
    return f"<details><summary>Proof and sources</summary>{_proof_rows(f)}</details>"


def _next(f):
    """What the status needs beside it: the release that helps, or what settles it."""
    sup = f["support"] or {}
    if f.get("vpn") and f["status"] == findings.CONFIGURED:
        return f["settled_by"] or NEXT[f["status"]]
    if f["status"] == findings.NOT_SUPPORTED:
        said = [f"{label}: {sup[key]['answer']}{'' if sup[key]['checked'] else ' (not checked)'}"
                for key, label in list(LABELS.items())[1:]]
        return ". ".join(said) + "."
    if f["lead"]:
        return f"{f['settled_by']} Lead, not a result: {f['lead']}."
    return f["settled_by"] or NEXT.get(f["status"], "")


def _one_line(label, found, titles):
    """Findings that ask nothing of the engineer: one line that names each use and where, with the
    reasons folded under it. A use found in more than three places gives their number."""
    if not found:
        return ""
    where = {}
    for f in found:
        where.setdefault(f["use"], []).append(f["device"] + (f" {f['name']}" if f["name"] else ""))
    said = ", ".join(f"{titles[u]} ({', '.join(w) if len(w) <= 3 else f'in {len(w)} places'})" for u, w in where.items())
    why = "".join(f"<div><strong>{escape(f['device'])}, {escape(titles[f['use']])}"
                  f"{': ' + escape(f['name']) if f['name'] else ''}</strong>{_proof_rows(f)}</div>" for f in found)
    return f"<p>{label}: {escape(said)}.</p><details><summary>Why</summary>{why}</details>"


def _certificates(rows, today):
    """The table of certificates and host keys, as the script decoded them."""
    out = ""
    for c in rows:
        cells = [c["device"], c["name"], c["what"], c["type"] or "", f"{c['size']} bits" if c["size"] else ""]
        out += "<tr>" + "".join(f"<td>{escape(v)}</td>" for v in cells)
        ends = escape(c["expires"] or "") + (" <strong>Expired</strong>" if c["expires"] and c["expires"] < today else "")
        out += f"<td>{ends}{escape(c['problem'] or '')}</td></tr>"
    return ("<table><tr><th>Device</th><th>Name</th><th>What</th><th>Type</th>"
            f"<th>Size</th><th>Expires</th></tr>{out}</table>") if out else ""


def _items(rows):
    return "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>"


def _pages(rep):
    """The vendor pages the script could not open, each with what to do, and the engineer's saved files
    it could not use."""
    closed = [f"{_link(p['url'])} could not be opened ({escape(p['why'])}). Needed for "
              f"{escape(', '.join(p['needed_for']))}. {escape(p['what_to_do'])}" for p in rep["pages_not_opened"]]
    unused = [f"{escape(f['file'])}: {escape(f['why'])}." for f in rep["saved_pages_not_used"]]
    return (("<h2>Vendor pages the script could not open</h2>" + _items(closed) if closed else "")
            + ("<h2>Saved pages that were not used</h2>" + _items(unused) if unused else ""))


def _findings(found, titles):
    """A table of findings in the order they come, with the place of each and why it has it."""
    rows = "".join(
        f"<tr><td>{f['rank'] or ''}</td><td>{escape(vpnreport.devices(f))}</td><td>{escape(titles[f['use']])}"
        f"{': ' + escape(f['name']) if f['name'] else ''}</td><td>{escape(f['status'])}</td><td>{escape(_next(f))}"
        f"{_saved_support(f['support'] or {})}{vpnreport.summary(f)}<div>Why here: {escape(f['rank_reason'])}</div>{_proof(f)}"
        "</td></tr>" for f in found)
    return ("<table><tr><th>Order</th><th>Device</th><th>Use of encryption</th><th>Status</th><th>Details</th></tr>"
            f"{rows}</table>") if rows else ""


def html(rep):
    titles = rep["use_titles"]
    body = ["<h1>Post-quantum readiness</h1>",
            f"<p class=meta>{escape(rep['date'])}. Snapshot: {escape(rep['snapshot']['text'])}.</p>",
            f"<p class=verdict>{escape(rep['verdict'])}</p>"]
    if rep["wrong_pairs"]:
        body.append("<h2>Check the inventory</h2>"
                    + _items(escape(w["text"]) + _sources(w) for w in rep["wrong_pairs"]))
    fine = [f for f in rep["findings"] if f["status"] == findings.NO_CHANGE]
    off = [f for f in rep["findings"] if f["answer"] == findings.NOT_IN_USE]
    shown = [f for f in rep["findings"] if f["status"] not in (None, findings.NO_CHANGE)]
    keys = [f for f in shown if f["use"] == "certificates"]             # their own list, after everything else
    rows = _findings([f for f in shown if f["use"] != "certificates"], titles)
    body.append("<h2>Findings, in the order to work on them</h2>")
    if rows:
        body.append(rows)
    elif not rep["findings"]:
        body.append("<p>No device here is covered yet.</p>")
    body += [_one_line("No change needed", fine, titles), _one_line("Not in use", off, titles),
             "<h2>Certificates and host keys</h2>" if keys or rep["certificates"] else "",
             _certificates(rep["certificates"], rep["date"]), _findings(keys, titles)]
    if rep["virtual_images"]:
        body.append("<h2>Virtual images</h2>" + _items(
            f"{escape(v['device'])}: {escape(v['image'])}. A virtual image, not a hardware model, so only its release "
            "was judged." for v in rep["virtual_images"]))
    gaps = [f"{escape(d['name'])}: {escape(d['why'])}." for d in rep["not_covered"]]
    gaps += [f"{escape(p)}: {escape(', '.join(titles[u] for u in us))}. Not covered yet."
             for p, us in rep["uses_not_covered"].items() if us]
    gaps += vpnreport.gaps(rep)
    gaps += [escape(n) for n in rep["notes"]]
    body.append("<h2>What this audit did not check</h2>" + _items(gaps)
                + "<p>This audit reads saved output only. It may not have found every use of encryption.</p>")
    body.append(_pages(rep))
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport "
            "content=\"width=device-width,initial-scale=1\"><title>Post-quantum readiness</title>"
            f"<style>{CSS}</style></head><body>{''.join(body)}</body></html>")


def write(rep, folder):
    """Write the report files. Returns {html, json}: where they are."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    data = json.dumps(rep, indent=1)
    page, record = folder / f"{rep['date']}.html", folder / f"{rep['date']}.json"
    page.write_text(html(rep), encoding="utf-8")
    record.write_text(data, encoding="utf-8")
    (folder / "last-report.json").write_text(data, encoding="utf-8")
    return {"html": str(page), "json": str(record)}
