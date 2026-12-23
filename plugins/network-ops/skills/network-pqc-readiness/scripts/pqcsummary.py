# ============================================================
# Script:       pqcsummary.py
# Purpose:      What a person reads first: the verdict in one sentence, the next step for each finding in
#               one line, and the top five things to do. The page, the workbook and the printed JSON all
#               show these same words.
# Usage:        verdict(checked, covered, gaps)       # gaps: whether something was not checked
#               next_step(finding)
#               top_items(findings, wrong_pairs, titles)      # all of them; the page shows the first TOP
# Author:       G Talks Tech
# Notes:        Decides no status and no order: findings.py, vpnjudge.py and pqcrank.py do.
#               - The verdict is about what was checked, never about the whole network.
#               - Certificates and host keys never fill the top five, also when it has room: they are their
#                 own list, and nothing recorded today is exposed by them later.
#               - The same step for the same use on several devices is one thing to do, in the place of its
#                 first finding. A VPN is always its own.
#               - A device whose model never ran its release comes first, as one item: nothing else about it
#                 counts until that is right.
# ============================================================
import findings as fd
import pqcrank

TOP = 5
TO_CHANGE, TO_CONFIRM = (fd.SUPPORTED, fd.NOT_SUPPORTED), (fd.CONFIGURED, fd.UNCONFIRMED)
STATUS_WORDS = {
    fd.CONFIRMED: "a live session was seen using post-quantum encryption",
    fd.CONFIGURED: "it is set up, but nothing saved shows it in use",
    fd.SUPPORTED: "the device can do it today, and it is not turned on",
    fd.NOT_SUPPORTED: "the release on the device can't do it yet",
    fd.UNCONFIRMED: "the saved output or the vendor's pages do not settle it",
    fd.NO_CHANGE: "it rests on shared keys only, which do not have to change"}


def names(items, show=3, what="more"):
    """'a, b, c and 11 more': how many are left out is always said."""
    items = list(dict.fromkeys(items))
    if len(items) <= show + 1:
        return " and ".join(x for x in (", ".join(items[:-1]), items[-1]) if x) if items else ""
    return f"{', '.join(items[:show])} and {len(items) - show} {what}"


def _n(count, one, many=None):
    return f"{count} {one if count == 1 else many or one + 's'}"


def is_open(f):
    return f["status"] in TO_CHANGE + TO_CONFIRM


def devices(f):
    return [e["device"] for e in f["vpn"]["ends"]] if f.get("vpn") else [f["device"]]


# ---------- the verdict ----------
def verdict(checked, covered, gaps):
    """One sentence on what was checked, never on the whole network. gaps: something was not checked."""
    if not covered:
        return "Nothing was checked: no device in this run is covered yet."
    used = [f for f in checked if f["status"]]
    where = f"on {_n(len(covered), 'device')}"
    if not used:
        return f"No use of encryption was found {where}" + (
            ", but parts of the network were not checked, so this is no all-clear." if gaps else
            "; this audit may not have found every use.")
    change, confirm = (sum(f["status"] in s for f in used) for s in (TO_CHANGE, TO_CONFIRM))
    if change or confirm:
        left = [f"{change} still {'has' if change == 1 else 'have'} to change"] if change else []
        left += [f"{confirm} still {'has' if confirm == 1 else 'have'} to be confirmed"] if confirm else []
        return (f"Not ready yet: of the {_n(len(used), 'use')} of encryption checked {where}, {' and '.join(left)}"
                + ("; parts of the network were not checked." if gaps else "."))
    fine = f"nothing is left to change in the {_n(len(used), 'use')} of encryption checked {where}"
    return (f"Not known for the whole network: {fine}, but other parts were not checked." if gaps else
            f"Ready in what was checked: {fine}; this audit may not have found every use.")


# ---------- the next step ----------
def _sentence(text):
    text = (text or "").strip()
    return text if not text or text[-1] in ".!?" else text + "."


def _change(ends, use_is_vpn):
    """What turns post-quantum encryption on: for each end that lacks it, in the order the ends come."""
    import changeplan                   # here: changeplan's page needs pqcreport, which needs this module
    ready, upgrade, out = [], {}, []
    for e in ends:
        phases = e.get("phases")
        if e["post_quantum"] in (fd.SET, fd.IN_USE) and not (phases and any(
                p["post_quantum"] == fd.NOT_SET for p in phases.values())):
            continue
        state, why, first = changeplan._can(e["support"], e["settled_by"])
        on = f"{e['device']}: " if use_is_vpn else ""
        if state == changeplan.YES:
            ready.append(e["device"])
        elif state == changeplan.UPGRADE:
            upgrade.setdefault(first, []).append(e["device"])
        elif state == changeplan.NO:
            first, planned = e["support"]["first_release"]["answer"], e["support"]["planned"]
            if first != fd.NOTHING:
                out.append(f"{on}Wait for release {first}, which is planned to add it.")
            elif planned["answer"] != fd.NOTHING:
                out.append(f"{on}Wait for what the vendor has announced: {_sentence(planned['answer'])}"
                           + ("" if planned["checked"] else " (That page could not be opened, so check it first.)"))
            else:
                out.append(f"{on}Ask the vendor when it comes: " + ("its pages name no release that adds it."
                           if planned["checked"] else "the pages on its plans could not be opened."))
        else:
            out.append(on + _sentence(why))
    out = [f"Upgrade {names(d) + ' ' if use_is_vpn else ''}to release {r} or later, then turn on post-quantum."
           for r, d in upgrade.items()] + out
    if ready:
        out.insert(0, f"Turn on post-quantum at {names(ready)}: the running release supports it." if use_is_vpn else
                   "Turn on post-quantum: the running release supports it.")
    return " ".join(dict.fromkeys(out))


def _far(vpn):
    """How to settle the end this audit could not judge."""
    far = vpn["far_end"]
    who = {"outside": f"Ask who runs the far end, {far['address']}, whether it uses ML-KEM",
           "any": "Find out which far ends connect here",
           "not judged": f"Run the audit for {far['address']} too",
           "not paired": f"Find out which device the far end {far['address']} is",
           "not read": "Find out what the far end is"}[far["state"]]
    return who + ("" if far["state"] == "not judged" else ", or save live output that shows ML-KEM in use") + "."


def next_step(f):
    """What to do next about one finding, in one line."""
    vpn, status = f.get("vpn"), f["status"]
    if not is_open(f):
        return "Nothing to do."
    if fd.FIX_PAIR in (f["settled_by"] or ""):
        return fd.FIX_PAIR
    judged = [e for e in vpn["ends"] if e["judged"]] if vpn else [f]
    if status in TO_CHANGE:
        text = _change(judged, bool(vpn))
        if vpn and (vpn["stopgap"] or {}).get("both_ends") == "yes":
            text += " Until then, a post-quantum pre-shared key at both ends is a stopgap."
        return text
    if vpn and vpn["protected"] == "no" and not any(
            p["post_quantum"] == fd.NOT_SET for e in judged if e["phases"] for p in e["phases"].values()):
        return "Find out why it fell back: live output shows this VPN up without ML-KEM."
    if status == fd.CONFIGURED:
        if not vpn:
            return "Check on the device what a live session uses: it is set up, and nothing saved shows it in use."
        by = [p["device"] for p in vpn["prove_with"] if p["run_by"] == "engineer"]
        return (f"Prove it is in use: run the filtered command (under Proof) on {names(by)}, then audit again." if by else
                "Prove it is in use: take a new snapshot while the VPN is up, then audit again.")
    if vpn and vpn["far_end"]:
        own = [e for e in judged if e["phases"] and e["support"] and e["status"] in TO_CHANGE]
        mine = _change(own, True) if own else " ".join(
            _sentence(e["settled_by"]) for e in judged if e["status"] == fd.UNCONFIRMED)
        return " ".join(x for x in (mine, _far(vpn)) if x)
    return _sentence(f["settled_by"])


# ---------- the top five ----------
def _title(found, titles):
    f = found[0]
    use = titles[f["use"]]
    if f.get("vpn"):
        ends = [e["device"] for e in f["vpn"]["ends"]]
        if len(ends) == 2:
            return f"{use} between {ends[0]} and {ends[1]} ({f['name']})"
        return f"{use} on {ends[0]}: {f['name']}"
    if len(found) == 1 and f["name"]:
        return f"{use} on {f['device']}: {f['name']}"
    places = [x["device"] for x in found]
    more = len(found) - len(set(places))
    return f"{use} on {names(places, what='more devices')}" + (f" ({len(found)} in all)" if more else "")


def top_items(findings, wrong_pairs, titles):
    """Everything worth doing except certificates, in order: [{what, status, next_step, why, keys, findings}].
    findings holds the findings an item is about."""
    items, groups = [], {}
    if wrong_pairs:
        where = names([w["device"] for w in wrong_pairs])
        one = len(wrong_pairs) == 1
        items.append({"what": f"Check the inventory: {where} {'runs' if one else 'run'} a release "
                              f"{'its' if one else 'their'} model never had", "status": None,
                      "next_step": "Correct the model or the release, or take a new snapshot. Then run the audit again.",
                      "why": "Nothing else about " + ("this device" if one else "these devices") + " counts until this is right.",
                      "keys": [], "findings": []})
    for f in findings:
        if not f["rank"] or f["use"] == "certificates" or f["next_step"] == fd.FIX_PAIR:
            continue
        same = f["vpn"]["id"] if f.get("vpn") else (f["use"], f["status"], f["rank_step"], f["next_step"], f["lead"])
        groups.setdefault(same, []).append(f)
    for found in groups.values():
        reasons = {f["rank_reason"] for f in found}
        step = found[0]["rank_step"]
        items.append({"what": _title(found, titles), "status": found[0]["status"], "next_step": found[0]["next_step"],
                      "why": found[0]["rank_reason"] if len(reasons) == 1 else f"{pqcrank.STEPS[step]}.",
                      "keys": [f["key"] for f in found], "findings": found})
    return items
