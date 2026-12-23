# ============================================================
# Script:       pqcsummary.py
# Purpose:      What a person reads first: the verdict in one or two sentences, what each VPN has today, the
#               top five things to do and what output is missing. The page, the workbook and the printed JSON all
#               show these same words. nextstep.py has the next step of each finding.
# Usage:        verdict(checked, covered, gaps)       # gaps: whether something was not checked
#               vpn_table(findings)                          # each VPN: is it protected today, and why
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
import nextstep
import pqcrank
from nextstep import names

TOP = 5
TO_CHANGE, TO_CONFIRM = (fd.SUPPORTED, fd.NOT_SUPPORTED), (fd.CONFIGURED, fd.UNCONFIRMED)
STATUS_WORDS = {
    fd.CONFIRMED: "a live session was seen using post-quantum encryption",
    fd.CONFIGURED: "it is set up, but nothing saved shows it in use",
    fd.SUPPORTED: "the device can do it today, and it is not turned on",
    fd.NOT_SUPPORTED: "the release on the device can't do it yet",
    fd.UNCONFIRMED: "the saved output does not settle it, or the vendor's pages do not say",
    fd.NO_CHANGE: "it rests on shared keys only, which do not have to change"}


def _n(count, one, many=None):
    return f"{count} {one if count == 1 else many or one + 's'}"


def is_open(f):
    return f["status"] in TO_CHANGE + TO_CONFIRM


def devices(f):
    return [e["device"] for e in f["vpn"]["ends"]] if f.get("vpn") else [f["device"]]


# ---------- the VPNs ----------
def vpn_table(findings):
    """One row for each VPN: {vpn, today, why, when}. today: whether post-quantum encryption protects it."""
    out = []
    for f in findings:
        vpn = f.get("vpn")
        if not vpn:
            continue
        has = pqcrank.vpn_state(f) if f["status"] != fd.CONFIRMED else None
        first = {e["device"]: e["phases"]["first_exchange"]["post_quantum"] != fd.NOT_SET for e in vpn["ends"] if e["phases"]}
        far = vpn["far_end"] and vpn["far_end"]["address"]
        without, having = [d for d, on in first.items() if not on], [d for d, on in first.items() if on]
        lacks = [e["device"] for e in vpn["ends"] if e["phases"] and e["phases"]["data_tunnel"]["post_quantum"] == fd.NOT_SET]
        today, why = {
            None: ("Yes", "Live output shows ML-KEM in use"),
            pqcrank.SET: ("Set up, not proven", "ML-KEM is set up" + (" at both ends" if len(first) == 2 else "")
                          + ", and no saved output shows a session that uses it"),
            pqcrank.REKEY: ("Partly", f"ML-KEM is in the first key exchange. The data tunnel lacks its own at {names(lacks)}"),
            pqcrank.OLD: ("No", "It is set up, but live output shows the VPN up without ML-KEM"),
            pqcrank.OPEN: ("Not known", "The saved output does not settle it")}.get(has) or ("No", (
                f"{names(having)} offers ML-KEM and {names(without)} does not, so they use the old method" if having else
                "Neither end has ML-KEM" if len(without) == 2 else f"{names(without)} has no ML-KEM"))
        if has not in (None, pqcrank.SET) and any(e["ike_version"] == 1 for e in vpn["ends"]):
            why += ". It uses the older IKEv1"
        out.append({"vpn": " and ".join([e["device"] for e in vpn["ends"]] + ([far or "an unknown far end"] if len(vpn["ends"]) == 1 else [])),
                    "name": f["name"], "today": today, "why": why + ".", "when": f["when"], "key": f["key"]})
    return out


def _vpns_in_short(checked):
    rows = vpn_table(checked)
    if not rows:
        return ""
    count = [(w, sum(r["today"] == t for r in rows)) for t, w in (
        ("No", "no post-quantum protection"), ("Partly", "it in part"), ("Set up, not proven", "it set up but not proven in use"),
        ("Not known", "a state that is not known"), ("Yes", "it proven in use"))]
    said = [f"{n} {'has' if n == 1 else 'have'} {w}" for w, n in count if n]
    return f"Of {_n(len(rows), 'VPN')}, " + ", ".join(said[:-1]) + (" and " if len(said) > 1 else "") + said[-1] + ". "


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
        left += [f"{confirm} could not be confirmed"] if confirm else []
        return ("Not ready yet. " + _vpns_in_short(checked)
                + f"Of the {_n(len(used), 'use')} of encryption checked {where}, {' and '.join(left)}"
                + ("; parts of the network were not checked." if gaps else "."))
    fine = f"nothing is left to change in the {_n(len(used), 'use')} of encryption checked {where}"
    return (f"Not known for the whole network: {fine}, but other parts were not checked." if gaps else
            f"Ready in what was checked: {fine}; this audit may not have found every use.")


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


def _mismatch(f):
    why = (f.get("vpn") or {}).get("mismatch")
    return f"The saved settings of the two ends do not match, so this VPN may not come up again after a change: {why}" if why else None


def _hows(found):
    """[{device, how}]: which setting to change, in the model's words, once for each different text."""
    out = {}
    for f in found:
        for e in f["vpn"]["ends"] if f.get("vpn") else [f]:
            if e.get("how"):
                out.setdefault(e["how"], []).append(e["device"])
    return [{"device": names(d), "how": how} for how, d in out.items()]


def to_collect(findings, titles):
    """What saved output is missing, one row for each device: [{device, uses, settle_with}]."""
    out = {}
    for f in findings:
        if f["rank"] and f["when"] == nextstep.COLLECT and f["next_step"] != fd.FIX_PAIR:
            row = out.setdefault(f["device"], {"device": f["device"], "uses": [], "settle_with": []})
            for k, v in (("uses", titles[f["use"]]), ("settle_with", f["next_step"])):
                row[k] += [v] if v not in row[k] else []
    return list(out.values())


def top_items(findings, wrong_pairs, titles):
    """Everything worth doing except certificates, in order: [{what, status, when, next_step, how, check_first,
    why, source_not_opened, keys, findings}]. findings holds the findings an item is about. All missing output is one item, in the place of the
    first finding that needs it."""
    items, groups = [], {}
    if wrong_pairs:
        where = names([w["device"] for w in wrong_pairs])
        one = len(wrong_pairs) == 1
        items.append({"what": f"Check the inventory: {where} {'runs' if one else 'run'} a release "
                              f"{'its' if one else 'their'} model never had", "status": None, "when": None,
                      "next_step": "Correct the model or the release, or take a new snapshot. Then run the audit again.", "how": [],
                      "check_first": None, "source_not_opened": False,
                      "why": "Nothing else about " + ("this device" if one else "these devices") + " counts until this is right.",
                      "keys": [], "findings": []})
    for f in findings:
        if not f["rank"] or f["use"] == "certificates" or f["next_step"] == fd.FIX_PAIR:
            continue
        same = nextstep.COLLECT if f["when"] == nextstep.COLLECT else f["vpn"]["id"] if f.get("vpn") else (
            f["use"], f["status"], f["rank_step"], f["next_step"], f["lead"])
        groups.setdefault(same, []).append(f)
    for same, found in groups.items():
        reasons = {f["rank_reason"] for f in found}
        step, collect = found[0]["rank_step"], same == nextstep.COLLECT
        rows = to_collect(found, titles) if collect else []
        items.append({"what": f"Collect missing output from {names([r['device'] for r in rows])}" if collect else _title(found, titles),
                      "status": found[0]["status"], "when": found[0]["when"],
                      "next_step": (f"{_n(len(found), 'use')} of encryption could not be settled without it. The audit can ask for "
                                    "the read-only commands and network-snapshot runs them." if len(found) > 1 or not rows else
                                    found[0]["next_step"]) if collect else found[0]["next_step"],
                      "how": [] if collect else _hows(found), "check_first": _mismatch(found[0]),
                      "source_not_opened": any(nextstep.unopened(f) for f in found),
                      "why": "It is not known yet whether anything there has to change." if collect else
                      found[0]["rank_reason"] if len(reasons) == 1 else f"{pqcrank.STEPS[step]}.",
                      "keys": [f["key"] for f in found], "findings": found})
    return items
