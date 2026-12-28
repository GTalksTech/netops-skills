# ============================================================
# Script:       planpage.py
# Purpose:      Write a checked change plan as one self-contained page, two or three pages when printed:
#               what to know first, then pre-check, action, post-check and rollback.
# Author:       G Talks Tech
# Notes:        Shows what plancheck.py and changeplan.py decided, and escapes every value. The page
#               loads nothing: its policy allows only its own style and the one script that copies commands.
# ============================================================
import base64
import hashlib
from html import escape
from pathlib import Path

import beforeupgrade
from plancheck import (BACKUP, CLIENTS, FALLBACK_OFF, FAR_END, FRAGMENTATION, NEGOTIATED, NOT_BACK, OOB, REKEY, REMOTE_USERS, SECTIONS,
                       TODAY, TOOLS, UPGRADE)
from pqcreport import _copy_text, _link, _with_links
from vpnjudge import RFC

LABELS = {OOB: "Out-of-band access", BACKUP: "A copy of the config", FRAGMENTATION: "IKEv2 fragmentation", CLIENTS: "Your clients and tools",
          REMOTE_USERS: "Remote users", FAR_END: "The far end", UPGRADE: "Upgrade", NEGOTIATED: "Proof", REKEY: "After a rekey",
          TODAY: "The VPN today", FALLBACK_OFF: "Without the older method",
          NOT_BACK: "If it does not come back"}
KEY_WARNING = ("Never send a new key across the VPN it will protect. Agree on it another way, such as a phone call or a shared "
               "password vault, and never write it in this plan.")
KEY_WARNING_OTHER = ("Never send a new key across the connection it will protect. Agree on it another way, and never write it in "
                     "this plan.")
STOPGAP = ("This is a stopgap, not ML-KEM. A post-quantum pre-shared key protects the keys of the data tunnel. It does not "
           "protect the first key exchange: someone who records it can later read the identities of both ends, the settings "
           "they exchange and which traffic the tunnel carries.")
FRAGMENTS = ("ML-KEM makes the key exchange too big for one packet. IKEv2 fragmentation splits it up. Without it the VPN can fail "
             "to come up.")
KEEP_OLD = ("This plan adds the new method beside the older ones. Remove the older ones in a later change, after every client and "
            "tool has logged in with the new one: {}.")
FAR = ("This audit could not check {}. Do not start until whoever runs it confirms that it can use the same method and agrees when to "
       "change. With the change at one end only, the VPN can go down. A VPN that stays up after the far end's change proves nothing yet: "
       "the old session can still be running.")
FAR_IS_OFF = "Go on only when the far end confirms that the older method is off there, or that it was never on."
MAX_QUOTE = 150         # characters of a quote on the page: a whole sample config is no reading matter
COPY = """for(const b of document.querySelectorAll('button')){b.hidden=false;b.onclick=async()=>{
const p=b.nextElementSibling,t=[...p.querySelectorAll('.c')].map(e=>e.textContent).join('\\n');
try{await navigator.clipboard.writeText(t);b.textContent='Copied'}catch(e){
const r=document.createRange();r.selectNodeContents(p);getSelection().removeAllRanges();getSelection().addRange(r);
b.textContent=document.execCommand('copy')?'Copied':'Selected'}
setTimeout(()=>b.textContent='Copy',1500)}}"""
CSS = """*{box-sizing:border-box}
body{font:15px/1.45 system-ui,sans-serif;max-width:50rem;margin:1.5rem auto;padding:0 1rem;color:#1d2433;background:#fff;overflow-wrap:anywhere}
h1{font-size:1.4rem;line-height:1.25;margin:0}h2{font-size:1.1rem;margin:1.3rem 0 .3rem;padding-bottom:.2rem;border-bottom:2px solid #3b5bdb}
.meta{color:#5a6374;margin:.2rem 0 .8rem}.for{font-weight:600;margin:.2rem 0 0;overflow-wrap:anywhere}
.first{border:1px solid #dde1e8;border-left:4px solid #c2410c;padding:.5rem .8rem;margin:.6rem 0}
.first p{margin:.25rem 0}a{color:#3b5bdb;overflow-wrap:anywhere}
ol.steps{list-style:none;margin:0;padding:0}ol.steps>li{display:grid;grid-template-columns:1.6rem 1fr;padding:.4rem 0;border-bottom:1px solid #eceff4}
.n{font-weight:600;color:#5a6374}.at{display:inline-block;font-size:.85em;font-weight:600;border:1px solid #9aa5b8;border-radius:.25rem;padding:0 .35rem;margin-right:.35rem}
.at.b{background:#e7ecfb;border-color:#3b5bdb}.cmds{position:relative;margin:.3rem 0 0}
pre{margin:0;padding:.4rem 4rem .4rem .6rem;background:#f2f4f8;font:13px/1.5 ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
pre>span{display:block;padding-left:1.2rem;text-indent:-1.2rem}pre i{font:600 11px/1 system-ui,sans-serif;user-select:none;-webkit-user-select:none;margin-left:.5rem;color:#5a6374}
pre i.u{color:#9a3412;border:1px solid #c2410c;border-radius:.2rem;padding:0 .25rem}
button{position:absolute;right:.3rem;top:.3rem;font:12px system-ui,sans-serif;padding:.25rem .5rem;border:1px solid #9aa5b8;border-radius:.25rem;background:#fff;color:#1d2433;cursor:pointer}
.expect{margin:.25rem 0 0;color:#3d4658}.src{font-size:.8rem;padding-left:1.4rem;color:#3d4658;margin:.3rem 0}.src li{margin:.15rem 0}
@media print{@page{margin:12mm}body{font-size:9.6pt;line-height:1.35;margin:0;padding:0;max-width:none}button{display:none}
h1{font-size:14pt}h2{font-size:11pt;margin:.7rem 0 .15rem;break-after:avoid}ol.steps>li{padding:.18rem 0;break-inside:avoid}
pre{font-size:8.6pt;line-height:1.35;padding:.2rem .5rem}.first{padding:.25rem .6rem;margin:.4rem 0}.first p{margin:.12rem 0}.meta{margin:.1rem 0 .3rem}
.src{font-size:7.6pt;margin:.15rem 0}.src li{margin:.05rem 0}pre,.at.b{print-color-adjust:exact;-webkit-print-color-adjust:exact}}"""


def _page(title, body):
    digest = base64.b64encode(hashlib.sha256(COPY.encode("utf-8")).digest()).decode("ascii")
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport "
            "content=\"width=device-width,initial-scale=1\"><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; "
            f"style-src 'unsafe-inline'; script-src 'sha256-{digest}'\"><title>{escape(title)}</title><style>{CSS}</style></head>"
            f"<body>{body}<script>{COPY}</script></body></html>")


def _head(head, heading):
    return (f"<h1>{escape(heading)}</h1><p class=for>{escape(head['title'])}</p>"
            f"<p class=meta>Written {escape(head['date'])} from the audit of {escape(head['report_date'])}. Status there: "
            f"{escape(head['status'])}.</p>")


def _box(rows):
    return f"<div class=first>{''.join(f'<p>{r}</p>' for r in rows)}</div>" if rows else ""


def _command(c):
    mark = f"<i>[{c['source']}]</i>" if c["source"] else ""
    mark = mark or ("<i>from this skill</i>" if c["own"] else "<i>from your saved config</i>" if c["before"] else "")
    return (f"<span><span class=c>{escape(c['text'])}</span>{mark}"
            + ("" if c["verified"] else "<i class=u>Unverified</i>") + "</span>")


def _step(s, n, ends):
    second = " b" if len(ends) > 1 and s["device"] == ends[1] else ""
    label = LABELS.get(s["check"])
    if not label and s["undoes"]:
        label = f"Undoes action {' and '.join(map(str, s['undoes']))}"
    out = f"<li><span class=n>{n}</span><div><span class=\"at{second}\">{escape(s['device'])}</span>"
    out += (f"<strong>{label}.</strong> " if label else "") + escape(s["do"])
    blocks = []                             # a wait splits them, so one Copy never takes the commands on both sides of it
    for c in s["commands"]:
        if c["wait"] or not blocks:
            blocks.append([])
        blocks[-1].append(c)
    if blocks and s["check"] == FALLBACK_OFF:
        out += f"<p class=expect><strong>Stop here first.</strong> {escape(FAR_IS_OFF)}</p>"
    for b in blocks:
        out += (f"<p class=expect>{escape(b[0]['wait'])}</p>" if b[0]["wait"] else "") + (
            f"<div class=cmds><button type=button hidden>Copy</button><pre>{''.join(map(_command, b))}</pre></div>")
    return out + (f"<p class=expect><strong>Expect:</strong> {escape(s['expect'])}</p>" if s["expect"] else "") + "</div></li>"


def _excerpt(quote, command):
    """The part of a long quote around the command it shows, so the reader sees the line that counts."""
    if len(quote) <= MAX_QUOTE:
        return quote
    words, at = command.split(), -1
    while words and at < 0:
        at = quote.lower().find(" ".join(words).lower())
        words.pop()
    start = max(0, at - MAX_QUOTE // 3)
    start = quote.rfind(" ", 0, start) + 1 if start else 0
    part = quote[start:start + MAX_QUOTE]
    return ("..." if start else "") + part + ("..." if start + MAX_QUOTE < len(quote) else "")


def _source(s):
    quote = _excerpt(s["quote"], s.get("shows") or "")
    how = "" if s["checked"] and not s["copy"] else f" Checked on {_copy_text(s['copy'])}. {' '.join(s['copy']['warnings'])}" \
        if s["checked"] else " Not checked: the page could not be opened."
    return f"<li>\"{escape(quote)}\" {_link(s['url'])}<strong>{escape(how.rstrip())}</strong></li>"


def plan(head, p, use):
    """The plan's page."""
    heading = f"Change plan: {'add a post-quantum pre-shared key' if p['method'] == 'stopgap' else f'post-quantum for {use}'}"
    if not p["steps"]["action"]:
        heading = f"Change plan: prove post-quantum for {use}"
    first = [f"<strong>Upgrade first.</strong> {escape(u['device'])}: from {escape(u['from'])} to {escape(u['to'])}, before "
             "anything else in this plan." + ("" if u["checked"] else " <strong>Unverified:</strong> the page that names this "
                                              "release could not be opened.") for u in p["upgrades"]]
    if rows := p["before_upgrade"]:
        first.append(f"<strong>Remote users:</strong> {_with_links(escape(beforeupgrade.text(rows)), rows)}")
    if head["far_end"]:
        first.insert(0, f"<strong>The far end:</strong> {escape(FAR.format(head['far_end']))}")
    first.append(f"<strong>Outage:</strong> {escape(p['outage'])}")
    if p["method"] == "stopgap":
        first.append(f"<strong>What it does not protect:</strong> {escape(STOPGAP)} <a href=\"{RFC}\">RFC 8784, section 6</a>")
    if p["fragmentation"]:
        off = " and ".join(p["fragmentation_off"])
        off = f" It is off today on {off}, so the action turns it on." if off else ""
        first.append(f"<strong>Packet size:</strong> {escape(FRAGMENTS + off)}")
    if head["use"] in TOOLS and p["steps"]["action"]:
        first.append(f"<strong>Logins:</strong> {escape(KEEP_OLD.format(TOOLS[head['use']]))}")
    if p["key"]:
        first.append(f"<strong>Keys:</strong> {escape(KEY_WARNING if head['use'] == 'vpn' else KEY_WARNING_OTHER)}")
    if p["fill_in"]:
        first.append(f"<strong>Fill in first:</strong> {', '.join(f'<code>{escape(x)}</code>' for x in p['fill_in'])} in the "
                     "commands below.")
    if p["unverified"]:
        n = len(p["unverified"])
        first.append(f"<strong>{n} command{'s' if n != 1 else ''} marked Unverified:</strong> not found on a vendor page. Test "
                     "each one on a spare device or ask the vendor before the change.")
    first += [f"<strong>Check:</strong> {escape(w)}" for w in head["warnings"]]
    body = _head(head, heading) + _box(first)
    for k, name in SECTIONS.items():
        rows = "".join(_step(s, n, p["ends"]) for n, s in enumerate(p["steps"][k], 1))
        body += f"<h2>{name}</h2>" + (f"<ol class=steps>{rows}</ol>" if rows else
                                      "<p>Nothing to change: it is set up already. What is missing is the proof.</p>")
    if p["sources"]:
        body += f"<h2>Sources</h2><ol class=src>{''.join(map(_source, p['sources']))}</ol>"
    return _page(heading, body + "<p class=meta>This is a plan. Nothing was changed on any device.</p>")


def no_plan(head, body):
    """The page when nothing can be planned: what to settle first, or what would change that."""
    settle = body["kind"] == "settle first"
    out = _head(head, "No change plan yet" if settle else "Nothing can be planned today")
    out += ("<p>It is not confirmed what this item can do, so a change would rest on a guess. Settle this first:</p>" if settle
            else "<p>No change that both ends support would make this post-quantum today.</p>" if head["use"] == "vpn" else
            "<p>No change that this device supports would make this post-quantum today.</p>")
    if body["known"]:
        out += "<ul>" + "".join(f"<li>{escape(r)}</li>" for r in body["known"]) + "</ul>"
    if not settle:
        out += "<h2>What would change that</h2>"
    out += "<ul>" + "".join(f"<li>{escape(r)}</li>" for r in body["rows"]) + "</ul>"
    out += _box([f"<strong>Check:</strong> {escape(w)}" for w in head["warnings"]])
    return _page("No change plan yet", out + "<p class=meta>Then run the audit again and ask for the plan. Nothing was changed on "
                                             "any device.</p>")


def write(folder, head, html):
    """Write the page. Returns its path."""
    folder.mkdir(parents=True, exist_ok=True)
    path = Path(folder) / f"{head['date']}-{head['key']}.html"
    path.write_text(html, encoding="utf-8")
    return str(path)
