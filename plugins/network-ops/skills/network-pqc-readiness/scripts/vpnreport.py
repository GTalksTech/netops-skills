# ============================================================
# Script:       vpnreport.py
# Purpose:      The VPN parts of the report page: which two devices, both key exchanges of each end, the
#               stopgap, how to prove the negotiation, and the far ends that were not judged.
# Author:       G Talks Tech
# Notes:        Used by pqcreport.py. Shows what vpnjudge.py decided and escapes every value.
# ============================================================
from html import escape

import findings
from vpnproof import PHASES

SAYS = {"in use": "ML-KEM in use", "configured": "ML-KEM configured", "not configured": "no ML-KEM"}
BOTH = {"yes": "Both ends support it on their running release.", "no": "At least one end does not support it.",
        "unknown": "Whether both ends support it is not confirmed."}


def devices(f):
    return " and ".join(e["device"] for e in f["vpn"]["ends"]) if f.get("vpn") else f["device"]


def taken(e):
    """When a line of live output was taken, and that it came from the engineer when it did."""
    if "taken" not in e:
        return ""
    return escape(f" (live output of {e['taken'].replace('T', ' ')}" + (", run and supplied by the engineer)" if
                                                                       e["supplied_by_engineer"] else ")"))


def _phases(end):
    if not end["judged"]:
        return "not judged in this run"
    if not end["phases"]:
        return "unconfirmed"
    return ". ".join(f"{title}: {SAYS[end['phases'][p]['post_quantum']]}" for p, title in PHASES.items())


def summary(f):
    """Shown in the row itself: each end's two key exchanges, how to prove it and the stopgap."""
    vpn = f.get("vpn")
    if not vpn:
        return ""
    out = "".join(f"<div><strong>{escape(e['device'])}:</strong> {escape(_phases(e))}.</div>" for e in vpn["ends"])
    private = vpn["privacy"]
    out += "<div>Data must stay private for more than 5 years: " + escape(
        f"{private['answer']} (from {'the inventory' if private['from'] == 'inventory' else 'this audit'})" if private["answer"]
        else "not answered, so it ranks as yes" if f["rank"] else "not answered") + ".</div>"
    if vpn["may_fall_back"]:
        out += "<div>The settings allow a fallback to older encryption.</div>"
    if vpn["protected"] != "no":
        for p in vpn["prove_with"]:
            cmds = " and ".join(f"<code>{escape(c)}</code>" for c in p["commands"])
            out += f"<div>To confirm on {escape(p['device'])}: " + (
                f"run {cmds} yourself and save only its output as {escape(p['save_as'])}. Never save the unfiltered output: it "
                "holds session keys." if p["save_as"] else f"a new snapshot collects {cmds}.") + "</div>"
    gap = vpn["stopgap"]
    if gap:
        out += (f"<div><strong>Stopgap, a post-quantum pre-shared key:</strong> {escape(BOTH[gap['both_ends']])} "
                f"{escape(gap['limits'])} <a href=\"{escape(gap['source'])}\">RFC 8784, section 6</a></div>")
    return out


def _lines(rows):
    return "".join(f"<div>{escape(r['device'])}: <code>{escape(r['text'])}</code></div>" for r in rows)


def proof(vpn, end_rows):
    """The folded part. end_rows: how the report shows one judged answer."""
    out = f"<p>VPN {escape(vpn['id'])}.</p>"
    if vpn["paired"]:
        out += f"<p>Paired because {escape(vpn['paired']['why'])}.</p>{_lines(vpn['paired']['evidence'])}"
    out += f"<p>Crosses the internet or a carrier: {escape(vpn['crosses']['answer'])}"
    out += (f" ({escape(vpn['crosses']['why'])})" if vpn["crosses"]["why"] else "") + f".</p>{_lines(vpn['crosses']['evidence'])}"
    for e in vpn["ends"]:
        out += f"<h3>{escape(e['device'])}, {escape(e['name'])}</h3>"
        out += end_rows(e) if e["judged"] else "<p>Not judged in this run.</p>"
        ppk = e["pre_shared_key"]
        if ppk["line"]:
            out += (f"<div>Post-quantum pre-shared key: {escape(ppk['state'])}. {escape(ppk['line']['file'])} line "
                    f"{ppk['line']['line']}: <code>{escape(ppk['line']['text'])}</code></div>")
        if e["stopgap"]:
            out += "<div><strong>Support for a post-quantum pre-shared key</strong></div>"
            out += end_rows({"reasoning": "", "evidence": [], "absent": [], "support": e["stopgap"]})
    return out


def gaps(rep):
    """The far ends this audit did not judge, one line each (escaped)."""
    out = []
    for f in rep["findings"]:
        far = (f.get("vpn") or {}).get("far_end")
        if far and f["status"] != findings.CONFIRMED:
            out.append(escape(f"{f['device']}, VPN {f['name'] or ''}: {far['why']}"))
        for d in (f.get("vpn") or {}).get("takes_any_peer", []):
            line = escape(f"{d}: it takes any VPN peer, so it may have far ends the saved config does not show.")
            if not (far and far["state"] == "any") and line not in out:
                out.append(line)
    return out
