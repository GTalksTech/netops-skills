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
#                 own list, and nothing recorded today is exposed by them later. A DSA key is the exception (classic.py).
#               - The same step for the same use on several devices is one thing to do, in the place of its
#                 first finding. So are VPNs with the same step on the same platform: twelve branches that need one
#                 setting are one job, and would hide every other job in the top five. A VPN whose two ends do not
#                 match is its own item, because it has to be checked first.
#               - An upgrade can take SSL VPN away from a FortiGate: check_first says so, whole once for each device.
#               - A device whose model never ran its release comes first, as one item: nothing else about it
#                 counts until that is right.
# ============================================================
import re

import beforeupgrade
import findings as fd
import nextstep
import pqcrank
import vpnpolicy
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
def _keyed(vpn):
    ends = names([e["device"] for e in vpn["ends"] if e["pre_shared_key"]["state"] in ("required", "optional")])
    return f"A post-quantum pre-shared key (PPK) is set at {ends}, in place of ML-KEM. No saved output shows a session that uses it"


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
            pqcrank.KEYED: ("Set up, not proven", _keyed(vpn)),
            pqcrank.SET: ("Set up, not proven", "ML-KEM is set up" + (" at both ends" if len(first) == 2 else "")
                          + ", and no saved output shows a session that uses it"),
            pqcrank.REKEY: ("Partly", f"ML-KEM is in the first key exchange. The data tunnel lacks its own at {names(lacks)}" if lacks
                            else "Live output shows ML-KEM in the first key exchange, and not in the data tunnel yet"),
            pqcrank.KEY_USED: ("Partly", "Live output shows a post-quantum pre-shared key (PPK) in use, in place of ML-KEM. It "
                               "protects the data, not the first key exchange"),
            pqcrank.OLD: ("No", "It is set up, but live output shows the VPN up without ML-KEM"),
            pqcrank.OPEN: ("Not known", "The saved output does not settle it")}.get(has) or ("No", (
                f"{names(having)} offers ML-KEM and {names(without)} does not. {names(having)} takes no older method, so with these "
                "settings the VPN should not come up" if having and not vpn["may_fall_back"] and not vpn["live"] else
                f"{names(having)} offers ML-KEM and {names(without)} does not, so they use the old method" if having else
                "Neither end has ML-KEM" if len(without) == 2 else f"{names(without)} has no ML-KEM"))
        if has == pqcrank.OPTIONAL:
            why += (f". The post-quantum pre-shared key (PPK) at {pqcrank.optional_key(vpn)} is optional, so a far end without it can "
                    "still connect")
        if has in (pqcrank.NONE, pqcrank.PART) and nextstep.keyed(vpn):
            why += ". Live output shows a session without the post-quantum pre-shared key (PPK) that is set"
        if has not in (None, pqcrank.SET) and any(e["ike_version"] == 1 for e in vpn["ends"]):
            why += ". It uses the older IKEv1"
        if (f.get("classical") or {}).get("say"):
            why += f". {f['classical']['say'].rstrip('.')}"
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


# ---------- tunnels with no encryption at all ----------
ENCRYPT = ("Put IPsec with IKEv2 on it now, at both ends. Do not wait for ML-KEM: turn that on too when both ends run a release that "
           "has it.")

LICENSE = "The model and the license of each end have to allow IPsec."


def plain_tunnels(network, covered):
    """One row for each tunnel with no IPsec of its own and an end on a covered device: {between, tunnels, crosses, why,
    mapped, next_step, lines}. Nobody needs a quantum computer to read these, so they are no use of encryption and have no status."""
    net, out = network.plain, []
    for ends, far in [(x["ends"], None) for x in net.edges] + [([e], p) for e in net.ends for p in net.open_peers(e)]:
        if not any(e["device"] in covered for e in ends):
            continue
        crosses, mapped = net.crosses(ends), any(e["mapped"] for e in ends)
        between = [e["device"] for e in ends] + ([far] if far else [])
        why = f"{names(list(dict.fromkeys(e['tunnel'] for e in ends)))} has no IPsec. " + (
            "It crosses the internet or a carrier, so anyone on the path can read its traffic today" if crosses["answer"] == "yes" else
            f"What it crosses is not known: {crosses['why']}")
        out.append({"between": " and ".join(between), "tunnels": [f"{e['device']} {e['tunnel']}" for e in ends], "crosses": crosses["answer"],
                    "why": why + (". A crypto map on the same device may encrypt it: check that first." if mapped else "."), "mapped": mapped,
                    "next_step": "Check whether the crypto map on the same device encrypts it." if mapped else ENCRYPT if
                    crosses["answer"] == "yes" else "Find out what it crosses. If it leaves your own network, put IPsec with IKEv2 on it, at "
                    "both ends.",
                    "lines": [{"device": e["device"], **r} for e in ends for r in e["lines"]]})
    return out


def _exposed(plain):
    return [t for t in plain if t["crosses"] == "yes" and not t["mapped"]]


def _encrypt(plain):
    """The one item for all tunnels anyone on the path can read, or None."""
    open_ = _exposed(plain)
    if not open_:
        return None
    many = len(open_) > 1
    return {"what": f"Encrypt the tunnel between {open_[0]['between']}" if not many else
            f"Encrypt {len(open_)} tunnels: {names(['between ' + t['between'] for t in open_])}", "status": None, "when": nextstep.NOW,
            "next_step": ENCRYPT.replace(" on it ", " on them ").replace("both ends", "both ends of each", 1) if many else ENCRYPT, "how": [],
            "check_first": LICENSE, "source_not_opened": False,
            "why": f"{'They cross' if many else 'It crosses'} the internet or a carrier with no encryption at all. Anyone on the path can "
            "read the traffic today, so this comes before any quantum risk.", "keys": [], "findings": [],
            "lines": [r for t in open_ for r in t["lines"]]}


# ---------- the verdict ----------
def verdict(checked, covered, gaps, plain=()):
    """One sentence on what was checked, never on the whole network. gaps: something was not checked. plain: plain_tunnels."""
    said, n = _verdict(checked, covered, gaps), len(_exposed(plain))
    if not n:
        return said
    for start in ("Not ready yet. ", "Not proven ready yet, and nothing checked is known to need a change. "):
        said = said.removeprefix(start)
    return (f"Not ready yet. {_n(n, 'tunnel')} that {'crosses' if n == 1 else 'cross'} the internet or a carrier "
            f"{'has' if n == 1 else 'have'} no encryption at all. {said}")


def _such_as(found):
    said = [w for u, w in (("ssh", "SSH"), ("web_admin", "web admin")) if any(f["use"] == u for f in found)]
    return f" ({'such as ' if len({f['use'] for f in found}) > len(said) else ''}{' and '.join(said)})" if said else ""


def _verdict(checked, covered, gaps):
    if not covered:
        return "Nothing was checked: no device in this run is covered yet."
    used = [f for f in checked if f["status"]]
    where = f"on {_n(len(covered), 'device')}"
    if not used:
        return f"No use of encryption was found {where}" + (
            ", but parts of the network were not checked, so this is no all-clear." if gaps else
            "; this audit may not have found every use.")
    keyed = [f for f in used if f.get("vpn") and f["status"] in TO_CHANGE and pqcrank.vpn_state(f) == pqcrank.KEYED]
    to_change = [f for f in used if f["status"] in TO_CHANGE and f not in keyed]        # keyed: set up another way, and not proven
    bare = any(r["today"] == "No" for r in vpn_table(used))             # such as one that fell back to older encryption
    if to_change or keyed or any(f["status"] in TO_CONFIRM for f in used):
        # the VPNs have their own sentence, and so do certificates: that they have to change is known, and they come last
        rest = [f for f in used if not f.get("vpn") and f["use"] != "certificates"]
        certs = [(f.get("classical") or {}).get("class") for f in used if f["use"] == "certificates" and is_open(f)]
        change, set_up, confirm = (sum(f["status"] in s for f in rest) for s in (TO_CHANGE, (fd.CONFIGURED,), (fd.UNCONFIRMED,)))
        left = [f"{change} {'needs' if change == 1 else 'need'} a change"] if change else []
        left += [f"{set_up} {'is' if set_up == 1 else 'are'} set up but not proven in use"] if set_up else []
        left += [f"{confirm} could not be confirmed"] if confirm else []
        return (("Not ready yet. " if to_change or bare else "Not proven ready yet, and nothing checked is known to need a change. ")
                + _vpns_in_short(checked)
                + (f"Of the {_n(len(rest), 'other place' if len(rest) < len(used) else 'place')} where encryption is used{_such_as(rest)} {where}, "
                   f"{names(left) or 'none needs a change'}. " if rest else "")
                + ("" if not certs else "A DSA key has to be replaced now. " if "now" in certs else "Certificates and host keys come "
                   "after that, some of them before the end of 2027. " if "soon" in certs else "Certificates and host keys can wait. ")
                + ("The end of the report lists what was not checked." if gaps else "")).strip()
    fine = f"nothing is left to change in the {_n(len(used), 'use')} of encryption checked {where}"
    return (f"Not known for the whole network: {fine}, but other parts were not checked." if gaps else
            f"Ready in what was checked: {fine}; this audit may not have found every use.")


# ---------- the top five ----------
def _ends(f):
    """The two ends of a VPN in words: devices, or a far end's address."""
    ends, far = [e["device"] for e in f["vpn"]["ends"]], f["vpn"]["far_end"]
    return ends if len(ends) == 2 else ends + [(far and far["address"]) or "an unknown far end"]


def _slots(f):
    """(next_step with each run of this VPN's own ends as @, those runs): two VPNs with the same text need the same."""
    own = "|".join(re.escape(d) for d in sorted(set(_ends(f)), key=len, reverse=True))
    run, found = rf"(?<![\w.-])(?:{own})(?![\w-])", []

    def slot(m):
        found.append(re.findall(run, m.group(0)))
        return "@"
    return re.sub(rf"{run}(?: and {run})*", slot, f["next_step"]), found


def _step(found):
    """The next step of an item, naming every device it is for."""
    if len(found) == 1 or not found[0].get("vpn"):
        return found[0]["next_step"]
    text, runs = _slots(found[0])[0], [_slots(f)[1] for f in found]
    for places in zip(*runs):
        text = text.replace("@", names([d for p in places for d in p], 8), 1)
    return text


def _why(found):
    """The reasons the findings of an item share, or what their step means."""
    said = [re.split(r"(?<=[.!?]) ", f["rank_reason"]) for f in found]
    shared = [s for s in said[0] if all(s in other for other in said)]
    text = " ".join(shared) or f"{pqcrank.STEPS[found[0]['rank_step']]}."
    doubt = [d for f in found if ((f["vpn"] if f.get("vpn") else f).get("crosses") or {}).get("answer") == "unknown" for d in devices(f)]
    return text if not doubt or "is not known (" in text else \
        f"{text} What it crosses is not known on {names(doubt)}, so it ranks as crossing the internet."


def _title(found, titles):
    f = found[0]
    use = titles[f["use"]]
    if f.get("vpn") and len(found) > 1:
        pairs = [_ends(x) for x in found]
        hub = next((d for d in pairs[0] if all(d in p for p in pairs)), None)
        if hub:
            return f"{len(found)} VPNs, from {hub} to {names([next(d for d in p if d != hub) for p in pairs], 12)}"
        return f"{len(found)} VPNs: " + "; ".join(" and ".join(p) for p in pairs)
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


def check_first(found, said):
    """What has to be checked before the step of these findings, or None: a VPN that no firewall policy uses, settings
    that do not match, and what an upgrade can take away. said: the devices whose upgrade was warned about already, which get one short line. Adds to it."""
    rows = {r["device"]: r for f in found for r in f.get("before_upgrade") or []}
    new, known = ([r for n, r in rows.items() if (n in said) == old] for old in (False, True))
    said.update(rows)
    unused = [(e["device"], e["tunnel"]) for f in found for e in (f.get("vpn") or {}).get("no_policy") or []]
    parts = vpnpolicy.text(unused), nextstep.sentence(_mismatch(found[0])), beforeupgrade.text(new), beforeupgrade.again(known)
    return " ".join(p for p in parts if p) or None


def _hows(found):
    """[{device, how}]: which setting to change, in the model's words, once for each different text."""
    out = {}
    for f in found:
        for e in f["vpn"]["ends"] if f.get("vpn") else [f]:
            if e.get("how"):
                out.setdefault(e["how"], []).append(e["device"])
    return [{"device": names(d), "how": how} for how, d in out.items()]


def to_collect(findings, titles):
    """What saved output is missing, one row for each device: [{device, uses, settle_with, uses_of}]. uses_of: the uses
    each entry of settle_with is for. uses: in the
    order of settings/uses.yaml, so VPN, SSH and web admin are named first."""
    out = {}
    for f in findings:
        if f["rank"] and f["when"] == nextstep.COLLECT and f["next_step"] != fd.FIX_PAIR:
            row = out.setdefault(f["device"], {"device": f["device"], "uses": [], "settle_with": [], "uses_of": []})
            for k, v in (("uses", titles[f["use"]]), ("settle_with", f["next_step"])):
                row[k] += [v] if v not in row[k] else []
            row["uses_of"] += [[] for _ in row["settle_with"][len(row["uses_of"]):]]
            mine = row["uses_of"][row["settle_with"].index(f["next_step"])]
            mine += [titles[f["use"]]] if titles[f["use"]] not in mine else []
            row["uses"].sort(key=list(titles.values()).index)
    return list(out.values())


def top_items(findings, wrong_pairs, titles, plain=()):
    """Everything worth doing except certificates, in order: [{what, status, when, next_step, how, check_first,
    why, source_not_opened, keys, findings}]. findings holds the findings an item is about. All missing output is one item, in the place of the
    first finding that needs it."""
    items, groups, said = [], {}, set()
    if wrong_pairs:
        where = names([w["device"] for w in wrong_pairs])
        one = len(wrong_pairs) == 1
        items.append({"what": f"Check the inventory: {where} {'runs' if one else 'run'} a release "
                              f"{'its' if one else 'their'} model never had", "status": None, "when": None,
                      "next_step": "Correct the model or the release, or take a new snapshot. Then run the audit again.", "how": [],
                      "check_first": None, "source_not_opened": False,
                      "why": "Nothing else about " + ("this device" if one else "these devices") + " counts until this is right.",
                      "keys": [], "findings": []})
    items += [i for i in [_encrypt(plain)] if i]
    for f in findings:
        if not f["rank"] or f["use"] == "certificates" and f["rank_step"] != 1 or f["next_step"] == fd.FIX_PAIR:
            continue
        same = nextstep.COLLECT if f["when"] == nextstep.COLLECT else (f["use"], f["status"], f["rank_step"], f["next_step"], f["lead"])
        if f.get("vpn") and same != nextstep.COLLECT:
            same = f["vpn"]["id"] if _mismatch(f) else (
                f["status"], f["rank_step"], _slots(f)[0], *sorted({e["platform"] or "" for e in f["vpn"]["ends"]}))
        groups.setdefault(same, []).append(f)
    for same, found in groups.items():
        collect = same == nextstep.COLLECT
        rows = to_collect(found, titles) if collect else []
        items.append({"what": f"Collect missing output from {names([r['device'] for r in rows])}" if collect and len(found) > 1 else
                      f"Find out about {_title(found, titles)}" if collect else _title(found, titles),
                      "status": found[0]["status"], "when": found[0]["when"],
                      "next_step": (f"{_n(len(found), 'use')} of encryption could not be settled without it. What settles each one "
                                    "is under Not settled yet. A read-only command can be run for you once you say yes. Anything else, "
                                    "such as a look in your browser, is yours to do." if len(found) > 1 or not rows else
                                    found[0]["next_step"]) if collect else _step(found),
                      "how": [] if collect else _hows(found), "check_first": check_first(found, said),
                      "source_not_opened": any(nextstep.unopened(f) for f in found),
                      "why": "It is not known yet whether anything there has to change." if collect else
                      _why(found),
                      "keys": [f["key"] for f in found], "findings": found})
    return items
