# ============================================================
# Script:       pqcreport.py
# Purpose:      Write a checked audit as files in <folder>/reports: <date>.html, one self-contained page
#               that fits one sheet of paper, <date>.xlsx with every finding (pqcworkbook.py), and the
#               data as <date>.json and last-report.json.
# Author:       G Talks Tech
# Notes:        Shows what the report record holds (readiness.py builds it) and decides nothing.
#               The page has the same sections in the same order on every run, also when one is empty:
#               verdict, what to do first, what is left per use of encryption, seen but not audited, not
#               checked. It shows the proof of the top five only, folded. Everything else is in the
#               workbook, and each list that is cut says by how much.
#               Every value is escaped: device names, saved lines and vendor text are not ours. The page
#               loads nothing and runs nothing.
#               _link and _copy_text are used by planpage.py too.
# ============================================================
import json
from html import escape
from pathlib import Path

import catalog
import findings
import pqcsummary as say
import pqcworkbook
import seenneighbors
import vpnreport
from pagetext import ENGINEER

CSS = """*{box-sizing:border-box}
body{font:15px/1.45 system-ui,sans-serif;max-width:54rem;margin:1.5rem auto;padding:0 1rem;color:#1d2433;background:#fff;overflow-wrap:anywhere}
h1{font-size:1.4rem;line-height:1.25;margin:0}h2{font-size:1.1rem;margin:1.4rem 0 .4rem;padding-bottom:.2rem;border-bottom:2px solid #3b5bdb}
p{margin:.35rem 0}.meta,.small{color:#5a6374}.small{font-size:.87rem}a{color:#3b5bdb}
.verdict{font-size:1.15rem;font-weight:600;line-height:1.4;border-left:4px solid #3b5bdb;padding:.5rem .8rem;margin:.8rem 0;background:#f4f6fc}
ol.first{list-style:none;margin:0;padding:0}ol.first>li{display:grid;grid-template-columns:1.7rem 1fr;padding:.55rem 0;border-bottom:1px solid #eceff4}
.n{font-weight:700;color:#3b5bdb;font-size:1.05rem}.what{font-weight:600;margin-right:.4rem}ol.first p{margin:.15rem 0}
.s{display:inline-block;font-size:.8rem;font-weight:600;border:1px solid;border-radius:.25rem;padding:0 .4rem;white-space:nowrap}
.key code{white-space:nowrap}.key{font-size:.8rem;color:#5a6374;margin-left:.4rem;display:inline-block}.s.change{color:#9a3412;background:#fff4ec}.s.confirm{color:#7a4b00;background:#fff9e3}
table{border-collapse:collapse;width:100%;margin:.3rem 0}th,td{text-align:left;vertical-align:top;padding:.35rem .6rem .35rem 0;border-bottom:1px solid #dde1e8}
th{font-size:.85rem;color:#5a6374}td:first-child{width:43%}td:last-child{width:32%}.plain{display:block}
dl{display:grid;grid-template-columns:11rem 1fr;gap:.25rem .8rem;margin:.3rem 0}dt{font-weight:600}dd{margin:0}
details{margin:.2rem 0}summary{cursor:pointer;color:#3b5bdb;font-size:.87rem}details>div{font-size:.87rem;border-left:3px solid #dde1e8;padding-left:.7rem;margin:.3rem 0}
details h3{font-size:.95rem;margin:.6rem 0 .2rem}code{background:#f2f4f8;padding:.05rem .25rem;font-size:.92em}
blockquote{margin:.3rem 0;padding-left:.7rem;border-left:3px solid #c9d0dc}ul{margin:.2rem 0;padding-left:1.1rem}
@media(max-width:34rem){dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:.45rem}td,th{font-size:.82rem;overflow-wrap:normal;padding-right:.4rem}td:first-child{width:36%}}
@media print{@page{margin:8mm 11mm}body{font-size:8.1pt;line-height:1.22;margin:0;padding:0;max-width:none}h1{font-size:13pt}
h2{font-size:10.5pt;margin:.35rem 0 .08rem;padding-bottom:0;break-after:avoid}.verdict{font-size:10.5pt;padding:.25rem .6rem;margin:.3rem 0}
p{margin:.12rem 0}ol.first>li{padding:.06rem 0;break-inside:avoid}ol.first p{margin:.03rem 0}.small,.s,.key,th{font-size:7.6pt}.plain,.line{display:inline}td:first-child{width:45%}td:last-child{width:25%}th,td{padding:.05rem .5rem .05rem 0}tr{break-inside:avoid}td{line-height:1.2}
dl{gap:0 .8rem;grid-template-columns:9rem 1fr;margin:.15rem 0}details:not([open]){display:none}.verdict,.s{print-color-adjust:exact;-webkit-print-color-adjust:exact}}"""
LABELS = {"running": "Running release", "first_release": "First release that adds it", "planned": "Planned"}
ABOUT = ("Someone can record encrypted traffic today and read it years from now. Post-quantum encryption, such as "
         "the ML-KEM standard, protects against that.")
NONE = "None."


# ---------- proof and sources (folded) ----------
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


def _end_rows(f):
    rows = [f"<p>{escape(f['reasoning'])}</p>"] if f["reasoning"] else []
    rows += [f"<div>{escape(e['file'])} line {e['line']}: <code>{escape(e['text'])}</code>"
             f"{vpnreport.taken(e)}</div>" for e in f["evidence"]]
    rows += [f"<div>Not in {escape(a['file'])}: <code>{escape(a['text'])}</code></div>" for a in f["absent"]]
    for key, label in LABELS.items():
        part = (f["support"] or {}).get(key)
        if part:
            rows.append(f"<div><strong>{label}:</strong> {escape(part['answer'])}{_sources(part)}</div>")
    return "".join(rows)


def _proof(f):
    lead = f"<p>Lead, not a result: {escape(f['lead'])}.</p>" if f["lead"] else ""
    body = vpnreport.summary(f) + vpnreport.proof(f["vpn"], _end_rows) if f.get("vpn") else _end_rows(f)
    settled = f"<p>What settles it: {escape(f['settled_by'])}</p>" if f["settled_by"] else ""
    return lead + settled + body


def _fold(title, body):
    return f"<details><summary>{escape(title)}</summary><div>{body}</div></details>" if body else ""


def _list(rows):
    """rows: already escaped."""
    rows = list(rows)
    return "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>" if rows else ""


# ---------- the sections ----------
def _status(text):
    kind = "change" if text in say.TO_CHANGE else "confirm"
    return f"<span class=\"s {kind}\">{escape(text)}</span>"


def _first(rep, items, book):
    """What to do first: at most five things, each with its next step and the key of its change plan."""
    shown, out = items[:say.TOP], []
    for n, i in enumerate(shown, 1):
        keys, found = i["keys"], i["findings"]
        fold = _proof(found[0]) if found else _list(escape(w["text"]) + _sources(w) for w in rep["wrong_pairs"])
        of = f" of {found[0]['device']}" if len(found) > 1 else ""
        plan = f" <span class=key>Change plan key: <code>{escape(keys[0])}</code></span>" if keys else ""
        if len(keys) > 1:
            plan += f" <span class=key>for {escape(found[0]['device'])}, the other {len(keys) - 1} in the {book}</span>"
        out.append(f"<li><span class=n>{n}</span><div><span class=what>{escape(i['what'])}</span>"
                   + (_status(i["status"]) if i["status"] else "") + plan
                   + f"<p><strong>Next:</strong> {escape(i['next_step'])}</p><p class=small>Why here: {escape(i['why'])}</p>"
                   + _fold(f"Proof and sources{of}", fold) + "</div></li>")
    more = len(items) - len(shown)
    say_more = (f"{more} more {'thing' if more == 1 else 'things'} to do {'is' if more == 1 else 'are'} not listed here: the "
                f"{book} has them all, in order." if more else "That is everything on this list." if shown else
                "Nothing to do first in what was checked.")
    asks = " For a change plan, ask Claude for one by its key." if any(i["keys"] for i in shown) else ""
    return "<h2>Do these first</h2>" + (f"<ol class=first>{''.join(out)}</ol>" if out else "") \
        + f"<p class=small>{say_more}{asks}</p>"


def _line(label, found, titles):
    """Findings that ask nothing of the engineer: one line that names each use and where. A use found in
    more than three places gives their number."""
    where = {}
    for f in found:
        where.setdefault(f["use"], []).append(" and ".join(say.devices(f)) + (f" {f['name']}" if f["name"] else ""))
    said = ", ".join(f"{titles[u]} ({', '.join(w) if len(w) <= 3 else f'in {len(w)} places'})" for u, w in where.items())
    return f"<p class=line>{label}: {escape(said) or 'none'}. </p>"


def _table(rep, book):
    """One row for each use with something left, always in the same order, and the uses that are fine."""
    titles, plain, rows = rep["use_titles"], catalog.load_uses(), ""
    left = [f for f in rep["findings"] if say.is_open(f)]
    for u in titles:
        mine = [f for f in left if f["use"] == u]
        if mine:
            counts = [(s, sum(f["status"] == s for f in mine)) for s in findings.STATUSES]
            rows += (f"<tr><td><strong>{escape(titles[u])}</strong> <span class=\"small plain\">{escape(plain[u]['plain'])}</span></td><td>"
                     + ", ".join(f"{n} {escape(s)}" for s, n in counts if n)
                     + f"</td><td>{escape(say.names([d for f in mine for d in say.devices(f)]))}</td></tr>")
    out = "<h2>What is left, by use of encryption</h2>"
    out += ("<table><tr><th>Use of encryption</th><th>Findings by status</th><th>Devices</th></tr>" + rows + "</table>"
            f"<p class=small>These are all {len(left)} open findings, grouped. Each one is a row in the {book}, with its proof."
            "</p>" if rows else "<p>Nothing is left in what was checked.</p>")
    out += _line("Confirmed in use", [f for f in rep["findings"] if f["status"] == findings.CONFIRMED], titles)
    out += _line("No change needed", [f for f in rep["findings"] if f["status"] == findings.NO_CHANGE], titles)
    return out + _line("Not in use", [f for f in rep["findings"] if f["answer"] == findings.NOT_IN_USE], titles)


def _dl(rows):
    """rows: [(label, sentence, folded html)], the sentence as plain text. Those with nothing to say share the
    last line, so each label is there on every run."""
    empty = [k[0].lower() + k[1:] if k[1:2].islower() else k for k, v, _ in rows if v == NONE]
    rows = [r for r in rows if r[1] != NONE] + ([("Nothing on", ", ".join(empty) + ".", "")] if empty else [])
    return "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}{fold}</dd>" for k, v, fold in rows) + "</dl>"


def _seen(rep, book):
    far = [s["address"] for s in rep["seen_not_audited"] if s["what"] == "VPN far end"]
    near = {k: [s["name"] for s in rep["seen_not_audited"] if s.get("kind") == k] for k in seenneighbors.KINDS}
    others = [say._n(len(near[k]), k) for k in seenneighbors.KINDS[1:] if near[k]]
    read, missing = rep["neighbors"]["read"], rep["neighbors"]["not_read"]
    no_name = rep["neighbors"]["no_name"]
    where = f"A neighbor list was read from {len(read)} of {say._n(len(read) + len(missing), 'device')}."
    if missing:
        where += f" None is saved, or it is turned off, on {say.names(missing)}."
    if no_name:
        where += f" {say._n(no_name, 'neighbor')} gave no name."
    return "<h2>Seen but not audited</h2><p class=small>These are not in the inventory. Add the ones that are yours.</p>" + _dl([
        ("Far ends of VPNs", say.names(far, 5) + "." if far else NONE, ""),
        ("Network devices", say.names(near[seenneighbors.DEVICE], 5) + "." if near[seenneighbors.DEVICE] else NONE, ""),
        ("Other neighbors", f"{', '.join(others)}. Only counted here, named in the {book}." if others else NONE, ""),
        ("Neighbor lists", where, "")])


def _output(rep):
    """(sentence, folded rows) about the commands a run asked for and did not get."""
    said, rows, words = [], [], {"declined": "were declined", "refused": "were refused by a device or a guard", "not_run": "did not run"}
    for k, word in words.items():
        found = rep["missing_output"][k]
        if found:
            said.append(f"{say._n(len(found), 'command')} {word if len(found) > 1 else word.replace('were', 'was')}")
        rows += [f"{escape(r['device'])}: <code>{escape(r['command'])}</code> {escape(word.replace('were ', ''))}"
                 + (f". {escape(r['why'])}" if r.get("why") else "") + (f". To allow it: {escape(r['permission'])}"
                                                                       if r.get("permission") else "") for r in found]
    return ", ".join(said) + "." if said else NONE, rows


def _pages(rep):
    """(sentence, folded rows) about the vendor pages the script could not open and the saved ones it used
    or could not use."""
    closed, unused, copies = rep["pages_not_opened"], rep["saved_pages_not_used"], [p["copy"] for p in rep["pages_not_opened"] if p["copy"]]
    said = [f"{say._n(len(closed), 'page')} could not be opened, so answers may be unconfirmed"] if closed else []
    if copies:
        said.append(f"for {len(copies)} a saved copy was used, the oldest from {min(c['saved'] for c in copies)}")
    if unused:
        said.append(f"{say._n(len(unused), 'saved page')} could not be used")
    rows = [f"{_link(p['url'])} could not be opened ({escape(p['why'])}). Needed for "
            f"{escape(say.names(p['needed_for'], 5))}. {escape(p['what_to_do'])}" + (
                f" Used instead: {escape(_copy_text(p['copy']))}." if p["copy"] else "") for p in closed]
    return "; ".join(said) + "." if said else NONE, rows + [f"{escape(f['file'])}: {escape(f['why'])}." for f in unused]


def _unchecked(rep, book):
    """What this audit could not check: the same rows every time."""
    others, uses = rep["not_covered"], [(p, u) for p, us in rep["uses_not_covered"].items() for u in us]
    output, output_rows = _output(rep)
    pages, page_rows = _pages(rep)
    far = vpnreport.gaps(rep)
    bad = [c for c in rep["certificates"] if c["problem"]]
    unanswered, images = rep["privacy"]["not_answered"], rep["virtual_images"]
    scope = " and ".join(f"{k} {v}" for k, v in rep["scope"].items() if v)
    return "<h2>What this audit could not check</h2>" + _dl([
        ("Devices", (f"This run looked at {scope} only. " if scope else "") + (
            f"{say.names([d['name'] for d in others], 5)}: not covered yet." if others else "" if scope else
            "Every inventory device was covered."),
         _fold("Why", _list(f"{escape(d['name'])}: {escape(d['why'])}." for d in others))),
        ("Uses of encryption", "Not covered yet: " + say.names([f"{rep['use_titles'][u]} on {p}" for p, u in uses], 5) + "."
         if uses else NONE, ""),
        ("Saved output", output, _fold("Which commands", _list(output_rows))),
        ("VPN far ends", f"{len(far)} could not be judged." if far else NONE, _fold("Which ones", _list(far))),
        ("Vendor pages", pages, _fold("Which pages, and what to do", _list(page_rows))),
        ("Certificates and keys", f"{len(bad)} of {len(rep['certificates'])} could not be read." if bad else NONE, _fold(
            "Why", _list(f"{escape(d)}: {escape(p)}." for d, p in dict.fromkeys((c["device"], c["problem"]) for c in bad)))),
        ("Virtual images", f"{say.names([v['device'] for v in images], 5)}: no hardware model, so only the release was judged."
         if images else NONE, _fold("Which images", _list(f"{escape(v['device'])}: {escape(v['image'])}" for v in images))),
        ("Privacy answers", f"Nobody said how long the data of {say._n(len(unanswered), 'VPN')} must stay private, so "
         f"{'it ranks' if len(unanswered) == 1 else 'they rank'} as more than 5 years." if unanswered else NONE, ""),
        ("Notes", f"{say._n(len(rep['notes']), 'note')} from this run, also in the {book}." if rep["notes"] else NONE,
         _fold("Read them", _list(escape(n) for n in rep["notes"])))]) + (
        "<p class=line><strong>This audit reads saved output only. It may not have found every use of encryption.</strong> </p>")


def _certificates(rep, book):
    rows = rep["certificates"]
    old = [f"{c['name']} on {c['device']}" for c in rows if c["expires"] and c["expires"] < rep["date"]]
    return ("<p class=line>Certificate and key list: " + (f"{len(rows)} in the {book}"
            + (f", {len(old)} expired ({escape(say.names(old))})" if old else ", none expired that could be read")
            + ". They prove who a device is, so they come last." if rows else "empty.") + "</p>")


def html(rep, items, book):
    """The page. items: pqcsummary.top_items. book: pqcworkbook.write's answer."""
    named = "workbook" if book["kind"] == "xlsx" else "CSV files" if book["files"] else "JSON file next to this page"
    files = " and ".join(f'<a href="{escape(p.name)}">{escape(p.name)}</a>' for p in book["files"])
    body = ["<h1>Post-quantum readiness</h1>",
            f"<p class=meta>{escape(rep['date'])}. Saved output: {escape(rep['snapshot']['text'])}.</p>",
            f"<p class=verdict>{escape(rep['verdict'])}</p><p>{ABOUT}</p>",
            _first(rep, items, named), _table(rep, named), _certificates(rep, named), _seen(rep, named), _unchecked(rep, named),
            "<p class=\"small line\">" + (f"Every finding, with proof and links: {files}." if files else
                                 "Every finding, with proof and links, is in the JSON file next to this page.")
            + (f" {escape(book['how'])}" if "how" in book else "") + " Keep these files private: they name weak spots.</p>"]
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport "
            "content=\"width=device-width,initial-scale=1\"><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; "
            "style-src 'unsafe-inline'\"><title>Post-quantum readiness</title>"
            f"<style>{CSS}</style></head><body>{''.join(body)}</body></html>")


def write(rep, folder):
    """Write the report files, the data first. Returns {html, json, xlsx or csv (a list)[, workbook]}:
    where they are, and in workbook why there is no Excel file or why it has another name."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    data = json.dumps(rep, indent=1)
    page, record = folder / f"{rep['date']}.html", folder / f"{rep['date']}.json"
    record.write_text(data, encoding="utf-8")
    (folder / "last-report.json").write_text(data, encoding="utf-8")
    items = say.top_items(rep["findings"], rep["wrong_pairs"], rep["use_titles"])
    book = pqcworkbook.write(rep, items, folder)
    page.write_text(html(rep, items, book), encoding="utf-8")
    files = [str(p) for p in book["files"]]
    return {"html": str(page), "json": str(record), **({book["kind"]: files if book["kind"] == "csv" else files[0]} if files else {}),
            **({"workbook": book["how"]} if "how" in book else {})}
