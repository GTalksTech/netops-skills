# ============================================================
# Script:       pqcreport.py
# Purpose:      Write a checked audit as files in <folder>/reports: <date>.html, one self-contained page
#               of one or two sheets of paper, <date>.xlsx with every finding (pqcworkbook.py), and the
#               data as <date>.json and last-report.json.
# Author:       G Talks Tech
# Notes:        Shows what the report record holds (readiness.py builds it) and decides nothing.
#               The page has the same sections in the same order on every run, also when one is empty:
#               verdict, the VPNs, what to do first, what comes after, what to leave alone, seen but not
#               audited, not checked. It is written for an engineer who is new to this, so what a term means is
#               said once, on the page. It shows the proof of the top five only, folded. Everything else is in the
#               workbook, and each list that is cut says by how much.
#               Every value is escaped: device names, saved lines and vendor text are not ours. The page
#               loads nothing and runs nothing.
#               _link, _with_links and _copy_text are used by planpage.py too.
# ============================================================
import json
import re
from html import escape
from pathlib import Path

import classic
import findings
import nextstep
import pqcrank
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
.key code{white-space:nowrap}.key{font-size:.8rem;color:#5a6374;margin-left:.4rem;display:inline-block}.s.change{color:#9a3412;background:#fff4ec}.s.confirm{color:#7a4b00;background:#fff9e3}.s.now{color:#17603a;background:#ecf8f0}.safe{border:1px solid #dde1e8;border-left:4px solid #c2410c;padding:.4rem .7rem}
table{border-collapse:collapse;width:100%;margin:.3rem 0}th,td{text-align:left;vertical-align:top;padding:.35rem .6rem .35rem 0;border-bottom:1px solid #dde1e8}
th{font-size:.85rem;color:#5a6374}td:first-child{width:32%}td:last-child{width:46%}.plain{display:block}
dl{display:grid;grid-template-columns:11rem 1fr;gap:.25rem .8rem;margin:.3rem 0}dt{font-weight:600}dd{margin:0}
details{margin:.2rem 0}summary{cursor:pointer;color:#3b5bdb;font-size:.87rem}details>div{font-size:.87rem;border-left:3px solid #dde1e8;padding-left:.7rem;margin:.3rem 0}
details h3{font-size:.95rem;margin:.6rem 0 .2rem}code{background:#f2f4f8;padding:.05rem .25rem;font-size:.92em}
blockquote{margin:.3rem 0;padding-left:.7rem;border-left:3px solid #c9d0dc}ul{margin:.2rem 0;padding-left:1.1rem}
@media(max-width:34rem){dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:.45rem}td,th{font-size:.82rem;overflow-wrap:normal;padding-right:.4rem}td:first-child{width:36%}}
@media print{@page{margin:8mm 11mm}body{font-size:8.1pt;line-height:1.22;margin:0;padding:0;max-width:none}h1{font-size:13pt}
h2{font-size:10.5pt;margin:.35rem 0 .08rem;padding-bottom:0;break-after:avoid}.verdict{font-size:10.5pt;padding:.25rem .6rem;margin:.3rem 0}
p{margin:.12rem 0}ol.first>li{padding:.06rem 0;break-inside:avoid}ol.first p{margin:.03rem 0}.small,.s,.key,th{font-size:7.6pt}.plain,.line{display:inline}td:first-child{width:32%}td:last-child{width:46%}th,td{padding:.05rem .5rem .05rem 0}tr{break-inside:avoid}td{line-height:1.2}
dl{gap:0 .8rem;grid-template-columns:9rem 1fr;margin:.15rem 0}details:not([open]){display:none}.verdict,.s{print-color-adjust:exact;-webkit-print-color-adjust:exact}}"""
LABELS = {"running": "Running release", "first_release": "First release that adds it", "planned": "Planned"}
ABOUT = ("Why this matters now: someone can record your encrypted traffic today and decrypt it years from now, once a quantum computer "
         "can break the key exchange. That is the Diffie-Hellman step where both ends of a VPN or SSH session agree on a key. AES itself "
         "is not the problem. The fix is ML-KEM, the new post-quantum key exchange. Where a device can't do ML-KEM yet, an IKEv2 VPN can use a "
         "post-quantum pre-shared key (PPK) until then: a long random secret that both ends mix into the key.")
SAFELY = ("Before you change a VPN: have a way in to the far end that does not use that VPN, pick a change window, and know how "
          "to go back. Afterwards, check on a live session that ML-KEM or the PPK is really in use")
NOT_CONFIGURED = "Not configured on these devices"
NOT_CONFIGURED_WHY = ("The devices don't use these features, so there is nothing to change for post-quantum. You don't need to turn "
                      "them on because of this report.")
UNPROTECTED = "Running without protection today"
UNPROTECTED_WHY = ("These are on, but without encryption or without a key, so someone on the path can read or fake this traffic today. "
                   "Fixing that is normal hardening, not post-quantum work, so it is not ranked above. The list holds only what this "
                   "audit came across. It is not a full security review.")
FINE = "They use keys or passwords that both ends already have, so there is no key exchange for a quantum computer to break"
NONE = "None."
MAX_VPNS, MAX_AFTER, MAX_CHECKS, MAX_COLLECT, MAX_HOW = 40, 8, 5, 6, 4      # rows of each list on the page: the workbook has the rest


# ---------- proof and sources (folded) ----------
def _link(url):
    return f'<a href="{escape(url)}">{escape(url)}</a>'


def _with_links(shown, rows):
    """Escaped text with the vendor pages of these beforeupgrade.py rows as links."""
    for url in {r["facts"]["page"] for r in rows}:
        shown = shown.replace(escape(url), _link(url))
    return shown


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
                  + _origin(s) + (f" {escape(s['note'])}" if s["note"] else "") + "</blockquote>" for s in part["sources"])
    if part.get("pages_checked"):
        out += "<br>Pages checked: " + ", ".join(
            _link(p["url"]) + (f" ({escape(_copy_text(p['copy']))})" if p["copy"] else
                                "" if p["opened"] else " (could not be opened by the script)")
            for p in part["pages_checked"])
    if part.get("pages_not_read"):
        out += "<br>Could not be read during this audit: " + ", ".join(_link(u) for u in part["pages_not_read"])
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
    status = f"<p>Status in the workbook: {escape(f['status'])}.</p>" if f["status"] else ""
    lead = f"<p>Lead, not a result: {escape(f['lead'])}.</p>" if f["lead"] else ""
    body = vpnreport.summary(f) + vpnreport.proof(f["vpn"], _end_rows) if f.get("vpn") else _end_rows(f)
    settled = f"<p>What settles it: {escape(f['settled_by'])}</p>" if f["settled_by"] else ""
    return status + lead + settled + body


def _fold(title, body):
    return f"<details><summary>{escape(title)}</summary><div>{body}</div></details>" if body else ""


def _list(rows):
    """rows: already escaped."""
    rows = list(rows)
    return "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>" if rows else ""


# ---------- the sections ----------
def _code(text):
    """The text, with what stands between backticks shown as code."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escape(text))


def _check_first(i):
    """What to check first, with the vendor's page as a link."""
    rows = [r for f in i["findings"] for r in f.get("before_upgrade") or []]
    return f"<strong>Check first:</strong> {_with_links(_code(i['check_first']), rows)}" if i["check_first"] else ""


def _when(i):
    """When it can be done, and the status the workbook gives it."""
    kind = "now" if i["when"] == nextstep.NOW else "change" if i["when"] in (nextstep.UPGRADE, nextstep.WAIT, nextstep.FAR) else "confirm"
    return f"<span class=\"s {kind}\">{escape(i['when'])}</span>" if i["when"] else ""


def _how(i):
    many = len(i["how"]) > 1 or any(f.get("vpn") for f in i["findings"])
    rows = []
    for h in i["how"]:
        on = f" on {escape(h['device'])}" if many else ""
        rows.append(f"<p><strong>How{on}:</strong> {_code(h['how'])}</p>")
    more = len(rows) - MAX_HOW
    return "".join(rows) if more < 2 else "".join(rows[:MAX_HOW]) + _fold(f"How on the other {more}", "".join(rows[MAX_HOW:]))


def _vpns(rep):
    """Every VPN with what protects it today: the table a reader looks for first."""
    rows = "".join(f"<tr><td>{escape(v['vpn'])}</td><td><strong>{escape(v['today'])}</strong></td><td>{escape(v['why'])}</td></tr>"
                   for v in rep["vpns"][:MAX_VPNS])
    bare = rep["plain_tunnels"]
    more = sum(max(0, len(x) - MAX_VPNS) for x in (rep["vpns"], bare))
    rows = "".join(f"<tr><td>{escape(t['between'])}</td><td><strong>Not encrypted</strong></td><td>{escape(t['why'])}</td></tr>"
                   for t in bare[:MAX_VPNS]) + rows
    return f"<h2>Your VPNs{' and tunnels' if bare else ''}</h2>" + (
        f"<table class=vpns><tr><th>Between</th><th>Post-quantum today?</th><th>Why</th></tr>{rows}</table>" if rows else
        "<p>No VPN was found in what was checked.</p>") + (f"<p class=small>{more} more are in the Excel workbook.</p>" if more > 0 else "")


def _without(text, sentences):
    for s in sentences:
        text = text.replace(s, "")
    return text.strip()


def _first(rep, items, book):
    """What to do first: at most five things, each with its next step, how, and the key of its change plan."""
    shown, out = items[:say.TOP], []
    said = [p for p in pqcrank.PRIVACY.values() if sum(p in i["why"] for i in shown) > 1]      # once for all, not in each
    for n, i in enumerate(shown, 1):
        # no plan is offered where output comes first, or where nothing has to change
        found = i["findings"]
        keys = [] if i["when"] == nextstep.COLLECT or i["status"] == findings.CONFIGURED else i["keys"]
        fold = _list(f"{escape(r['device'])}, {escape(r['file'])}, line {r['line']}: <code>{escape(r['text'])}</code>" for r in i["lines"]) \
            if "lines" in i else _proof(found[0]) if found and i["when"] != nextstep.COLLECT else _list(escape(w["text"]) + _sources(w) for w in rep["wrong_pairs"]) \
            if not found else ""
        of = f" of {found[0]['device']}" if len(found) > 1 else ""
        plan = f" <span class=key>Change plan key: <code>{escape(keys[0])}</code></span>" if keys else ""
        if len(keys) > 1:
            plan += f" <span class=key>for {escape(found[0]['device'])}, the other {len(keys) - 1} in the {book}</span>"
        out.append(f"<li><span class=n>{n}</span><div><span class=what>{escape(i['what'])}</span>" + _when(i) + plan
                   + (f"<p>{_check_first(i)}</p>" if i["check_first"] else "")
                   + f"<p><strong>Do:</strong> {_code(i['next_step'])}</p>" + _how(i)
                   + f"<p class=small>Why it ranks here: {escape(_without(i['why'], said))}"
                   + "</p>" + _fold(f"Proof and sources{of}", fold) + "</div></li>")
    key = next((k for li in out for k in re.findall(r"Change plan key: <code>([^<]+)", li)), None)
    asks = f"Want the exact commands for an item, with a rollback? Ask Claude: \"write the change plan for {key}\"." if key else ""
    if key and any("lines" in i for i in shown):
        asks += f" There is no plan for number {next(n for n, i in enumerate(shown, 1) if 'lines' in i)}, because a new IPsec tunnel is a design of its own."
    asks += "".join(f" {'VPNs' if n == 0 else 'Others'} above: {p[0].lower() + p[1:]}" for n, p in enumerate(said))
    images = {v["device"] for v in rep["virtual_images"]} & {d for i in shown for f in i["findings"] for d in say.devices(f)}
    if images and any(i["when"] == nextstep.UPGRADE for i in shown):
        asks += f" {say.names(sorted(images))} above {'is a virtual image' if len(images) == 1 else 'are virtual images'} with no hardware " \
                "model, so only the release was checked. Before you upgrade real hardware, check that the model supports that release."
    asks += "".join(f" {n['text']}" for n in rep["numbering"] if any(i["when"] == nextstep.UPGRADE and re.search(n["after"], i["next_step"]) for i in shown))
    steps = [(i["findings"][0]["use"], i["next_step"]) for i in shown if i["when"] == nextstep.UPGRADE]
    if len(set(steps)) > len({use for use, _ in steps}):
        asks += " The upgrade releases can differ: each is the first one the vendor names for that kind of device."
    closed = [str(n) for n, i in enumerate(shown, 1) if i["source_not_opened"]]
    if closed:
        asks += (f" The script could not open the vendor's page itself for number {say.names(closed, 5)}. "
                 "Claude read it instead: compare the quote under Proof with the page before you act.")
    older = _older(rep)
    return "<h2>Do these first</h2>" + (f"<ol class=first>{''.join(out)}</ol>" if out else "") \
        + (f"<p class=small>{asks.strip()}</p>" if asks else "" if out else "<p class=small>Nothing to do first in what was checked.</p>") \
        + older + (f"<p class=safe><strong>{escape(SAFELY)}</strong>{_checks(rep)}.</p>" if any(f.get("vpn") for i in shown for f in i["findings"])
           else "")


def _older(rep):
    """What NSA and NIST say of the older algorithms, with their pages, when this network has one of them."""
    found = [(f, f["classical"]) for f in rep["findings"] if (f.get("classical") or {}).get("say")]
    if not found:
        return ""
    to, said = classic.RULES["sources"], f"{escape(classic.SHORT)} " if any(c["groups"] and c["fix"] for _, c in found) else ""
    ssh = [f["device"] for f, c in found if f["use"] == "ssh" and not c["fix"]]
    if ssh:
        said += f"SSH on {say._n(len(ssh), 'device')} offers P-256 or a similar curve, which NSA wants gone quickly. ML-KEM for SSH fixes that. "
    return (f"<p class=small><strong>NSA and NIST:</strong> {said}<a href=\"{escape(to['nsa'])}\">NSA statement</a>, <a href=\"{escape(to['nist'])}\">NIST dates</a>.</p>")


def _checks(rep):
    """The commands that show it, from the VPNs of this run."""
    cmds = dict.fromkeys(c for f in rep["findings"] if f.get("vpn") for p in f["vpn"]["prove_with"] for c in p["commands"])
    return f": {', '.join(f'<code>{escape(c)}</code>' for c in cmds)}" if cmds else ""


def _after(rep, items, book):
    """Everything after the top five, one row each, and what nobody has to touch."""
    titles, rest = rep["use_titles"], items[say.TOP:]
    out = "".join(f"<tr><td>{escape(i['what'])}</td><td>{escape(i['when'] or '')}</td><td>"
                  + (f"{_check_first(i)} <strong>Do:</strong> " if i["check_first"] else "") + _code(i["next_step"])
                  + "".join(f" {_code(h['how'])}" for h in i["how"][:1]) + "</td></tr>" for i in rest[:MAX_AFTER])
    more = len(rest) - MAX_AFTER
    out = "<h2>After those</h2>" + (f"<table class=after><tr><th>What</th><th>When</th><th>Do</th></tr>{out}</table>" if out else
                                   "<p>No other post-quantum work in what was checked, apart from the certificates and host keys.</p>")
    out += f"<p class=small>{more} more {'thing' if more == 1 else 'things'} to do {'is' if more == 1 else 'are'} not listed here: the " \
           f"{book} has them all, in order.</p>" if more > 0 else ""
    out += _checks_left(rest[MAX_AFTER:], book) + _certificates(rep, book)
    fine = [f for f in rep["findings"] if f["status"] == findings.NO_CHANGE]
    out += _running_bare(rep) + "<h2>Nothing to change here</h2>" + (_line("In use, and no change needed", fine, titles, FINE) if fine else "")
    if any(f["next_step"] == nextstep.KEEP_WPA3 for f in fine):
        out += f"<p class=line><strong>Wi-Fi:</strong> {escape(nextstep.KEEP_WPA3)}</p>"
    proven = [f for f in rep["findings"] if f["status"] == findings.CONFIRMED]
    out += _line("Already using post-quantum encryption", proven, titles) if proven else ""
    return out + (_not_configured(rep) or ("" if fine or proven else "<p>Nothing in what was checked.</p>"))


def _on(devices):
    """(which devices, in words, the folded list of them when only their number is said)."""
    return (escape(say.names(devices)), "") if len(devices) <= 4 else (
        f"{len(devices)} devices", _fold("Which devices", f"<p>{escape(', '.join(devices))}</p>"))


def _running_bare(rep):
    """What runs with no encryption or no key. Never under "Leave these alone": nobody may read it as fine."""
    rows = [f"<strong>{escape(r['name'])}</strong> on {_on(r['devices'])[0]}: {escape(r['what'])}.{_on(r['devices'])[1]}" for r in rep["unprotected"]]
    return f"<h2>{UNPROTECTED}</h2><p class=line>{UNPROTECTED_WHY}</p>{_list(rows)}" if rows else ""


def _not_configured(rep):
    """The features that are not configured, those on the same devices together."""
    off, same = {}, {}
    for f in rep["findings"]:
        if f["answer"] == findings.NOT_IN_USE and not f["unprotected"]:
            off.setdefault(f["use"], []).append(f["device"])
    for u, on in off.items():
        same.setdefault(tuple(on), []).append(rep["feature_titles"][u])
    if not same:
        return ""
    every = len({f["device"] for f in rep["findings"]})
    rows = [f"<strong>{'All ' + str(every) + ' devices' if len(on) == every > 1 else _on(on)[0]}:</strong> {escape(', '.join(uses))}."
            + (_on(on)[1] if len(on) < every else "") for on, uses in sorted(same.items(), key=lambda x: -len(x[0]))]
    return f"<p class=line><strong>{NOT_CONFIGURED}:</strong> {NOT_CONFIGURED_WHY}</p>{_list(rows)}"


def _checks_left(cut, book):
    """What is set up and needs only a check ranks after what has no protection. Those the page has no row for are named
    here, so a quick check is never lost at the end of a long list."""
    found = [i["what"] for i in cut if i["when"] == nextstep.PROVE and i["findings"][0]["rank_step"] == pqcrank.SET_UP]
    more = len(found) - MAX_CHECKS
    said = "; ".join(found[:MAX_CHECKS]) + (f"; and {more} more in the {book}" if more > 0 else "")
    return (f"<p class=line><strong>{escape(nextstep.PROVE)}:</strong> these come later in the list, because they are set up already "
            f"and need only a check on a live session: {escape(said)}.</p>") if found else ""


def _line(label, found, titles, why=""):
    """Findings that ask nothing of the engineer: one line that names each use and where. A use found in
    more than three places gives their number."""
    where, pairs = {}, [say.devices(f) for f in found if f.get("vpn")]
    for f in found:
        on = say.devices(f)
        # two devices name their VPN, unless they have more than one
        named = f["name"] and not (f.get("vpn") and len(on) == 2 and pairs.count(on) == 1)
        where.setdefault(f["use"], []).append(" and ".join(on) + (f" {f['name']}" if named else ""))
    said = ", ".join(f"{titles[u]} ({', '.join(w) if len(w) <= 3 else f'in {len(w)} places'})" for u, w in where.items())
    return f"<p class=line><strong>{label}:</strong> {escape(said) or 'none'}. {escape(why + '. ' if why else '')}</p>"


def _dl(rows, none):
    """rows: [(label, sentence, folded html)], the sentence as plain text. Those with nothing to say share the
    last line, so each label is there on every run. none: the label of that line."""
    empty = [k[0].lower() + k[1:] if k[1:2].islower() else k for k, v, _ in rows if v == NONE]
    rows = [r for r in rows if r[1] != NONE] + ([(none, ", ".join(empty) + ".", "")] if empty else [])
    return "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}{fold}</dd>" for k, v, fold in rows) + "</dl>"


def _seen(rep, book):
    far = [s["address"] for s in rep["seen_not_audited"] if s["what"] == "VPN far end"]
    near = {k: [s["name"] for s in rep["seen_not_audited"] if s.get("kind") == k] for k in seenneighbors.KINDS}
    others = [say._n(len(near[k]), k) for k in seenneighbors.KINDS[1:] if near[k]]
    read, missing = rep["neighbors"]["read"], rep["neighbors"]["not_read"]
    no_name = rep["neighbors"]["no_name"]
    where = f"Neighbors were read from {len(read)} of {say._n(len(read) + len(missing), 'device')}."
    if missing:
        where += f" No list is saved, or CDP and LLDP are off, on {say.names(missing)}."
    if no_name:
        where += f" {say._n(no_name, 'neighbor')} gave no name."
    if not rep["seen_not_audited"]:
        bare = any(len(t["tunnels"]) == 1 for t in rep["plain_tunnels"])        # its far end is in no list here
        return (f"<h2>Seen but not audited</h2><p>No VPN peers or neighbors were found outside your inventory{', apart from the far end of the tunnel above' if bare else ''}.</p>"
                + _dl([("CDP and LLDP", where, "")], ""))
    return "<h2>Seen but not audited</h2><p class=small>Neighbors and VPN peers that are not in your inventory, so nobody checked them. Add the ones that are yours.</p>" + _dl([
        ("Far ends of VPNs", say.names(far, 5) + "." if far else NONE, ""),
        ("Network devices", say.names(near[seenneighbors.DEVICE], 5) + "." if near[seenneighbors.DEVICE] else NONE, ""),
        ("Other neighbors", f"{', '.join(others)}. Only counted here, named in the {book}." if others else NONE, ""),
        ("CDP and LLDP", where, "")], "None this time")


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


def _collect(rep):
    """Which uses on which device wait for output that is not saved, the ones that matter most by name, and what it is where
    one thing settles them all."""
    rows = rep["to_collect"]
    return " ".join(f"{r['device']}: {say.names(r['uses'], 2, 'more uses')}"
                    + (f", settled by {r['settle_with'][0]}" if len(r["settle_with"]) == 1 else ".") for r in rows[:MAX_COLLECT]) + (f" {len(rows) - MAX_COLLECT} more devices are in the workbook." if
                                                     len(rows) > MAX_COLLECT else "") if rows else NONE


def _pages(rep):
    """(sentence, folded rows) about the vendor pages the script could not open and the saved ones it used
    or could not use."""
    closed, unused, copies = rep["pages_not_opened"], rep["saved_pages_not_used"], [p["copy"] for p in rep["pages_not_opened"] if p["copy"]]
    said = [f"{say._n(len(closed), 'page')} could not be opened by the script. Claude read {'it' if len(closed) == 1 else 'them'} and quotes {'it' if len(closed) == 1 else 'them'}: compare the quote before you act on one"] if closed else []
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
            f"{say.names([d['name'] for d in others], 5)}: this skill does not support the platform yet." if others else "" if scope else
            "Every device in the inventory was checked."),
         _fold("Why", _list(f"{escape(d['name'])}: {escape(d['why'])}." for d in others))),
        ("Features it can't check yet", "Not covered yet: " + say.names([f"{rep['use_titles'][u]} on {p}" for p, u in uses], 5) + "."
         if uses else NONE, ""),
        ("Not settled yet", _collect(rep), _fold("Which uses, and what settles them", _list(
            f"{escape(r['device'])}, {escape(', '.join(u))}: {escape(how)}" for r in rep["to_collect"] for u, how in zip(r["uses_of"], r["settle_with"])))),
        ("Commands that gave no output", output, _fold("Which commands", _list(output_rows))),
        ("VPN far ends it could not check", f"{len(far)} could not be checked." if far else NONE, _fold("Which ones", _list(far))),
        ("Vendor pages with a problem", pages, _fold("Which pages, and what to do", _list(page_rows))),
        ("Certificates it could not read", f"{len(bad)} of {len(rep['certificates'])} could not be read." if bad else NONE, _fold(
            "Why", _list(f"{escape(d)}: {escape(p)}." for d, p in dict.fromkeys((c["device"], c["problem"]) for c in bad)))),
        ("Virtual images", f"{say.names([v['device'] for v in images], 5)}: no hardware model, so only the release was checked."
         if images else NONE, _fold("Which images", _list(f"{escape(v['device'])}: {escape(v['image'])}" for v in images))),
        ("Missing privacy answers", f"Nobody said how long the data of {say._n(len(unanswered), 'VPN')} must stay private, so "
         f"{'it ranks' if len(unanswered) == 1 else 'they rank'} as more than 5 years." if unanswered else NONE, ""),
        ("Notes", f"{say._n(len(rep['notes']), 'note')} from this run, also in the {book}." if rep["notes"] else NONE,
         _fold("Read them", _list(escape(n) for n in rep["notes"])))], "None this time") + (
        "<p class=line><strong>This audit reads saved output only, so it can miss something that uses encryption.</strong> </p>")


def _certificates(rep, book):
    rows = rep["certificates"]
    none = [f["device"] for f in rep["findings"] if f["use"] == "certificates" and say.is_open(f) and f["device"] not in {c["device"] for c in rows}]
    old = [f"{c['name']} on {c['device']}" for c in rows if c["expires"] and c["expires"] < rep["date"]]
    keys = [(c, classic.key(c)) for c in rows]
    due = [c for c, k in keys if k]
    dsa = [f"{c['name']} on {c['device']}" for c in due if c["type"] == "DSA"]
    kinds = say.names(list(dict.fromkeys(f"{c['type']} {c['size'] or ''}".strip() for c in due)))
    first = (f"{len(due)} {'uses' if len(due) == 1 else 'use'} what NSA or NIST want replaced early ({kinds}): "
             + (f"replace DSA now ({say.names(dsa)}), any other " if dsa else "replace those ") + "by the end of 2027. ") if due else ""
    return (f"<p class=line><strong>Certificates and host keys {'come next' if due else 'can wait'}:</strong> they prove who a device is, so traffic "
            "recorded today does not expose them later. " + (escape(first) or "They need replacing too, after the rest. ") + (f"{len(rows)} are listed in the {book}" if len(rows) > 1 else f"One is listed in the {book}"
            if rows else "The saved output holds no certificate this audit could read, so none is listed") + (f", {len(old)} expired ({escape(say.names(old))})" if old else "")
            + (f". None could be read from {escape(say.names(none, 5))}" if rows and none else "") + ".</p>")


def html(rep, items, book):
    """The page. items: pqcsummary.top_items. book: pqcworkbook.write's answer."""
    named = "Excel workbook" if book["kind"] == "xlsx" else "CSV files" if book["files"] else "JSON file next to this page"
    files = " and ".join(f'<a href="{escape(p.name)}">{escape(p.name)}</a>' for p in book["files"])
    body = ["<h1>Post-quantum readiness</h1>",
            f"<p class=meta>{escape(rep['date'])}. Based on saved device output, {escape(rep['snapshot']['text'])}.</p>",
            f"<p class=verdict>{escape(rep['verdict'])}</p><p>{ABOUT}</p>",
            _vpns(rep), _first(rep, items, named), _after(rep, items, named), _seen(rep, named), _unchecked(rep, named),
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
    items = say.top_items(rep["findings"], rep["wrong_pairs"], rep["use_titles"], rep["plain_tunnels"])
    book = pqcworkbook.write(rep, items, folder)
    page.write_text(html(rep, items, book), encoding="utf-8")
    files = [str(p) for p in book["files"]]
    return {"html": str(page), "json": str(record), **({book["kind"]: files if book["kind"] == "csv" else files[0]} if files else {}),
            **({"workbook": book["how"]} if "how" in book else {})}
