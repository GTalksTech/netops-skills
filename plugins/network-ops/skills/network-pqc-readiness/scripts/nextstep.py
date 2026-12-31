# ============================================================
# Script:       nextstep.py
# Purpose:      What to do next about one finding, in one or two plain sentences, and when it can be done:
#               now, after an upgrade, when the vendor has it, or after more output was collected.
# Usage:        when, text = nextstep.of(finding)       # when: one of WHEN, None when nothing is left to do
#               nextstep.upgrades(finding)              # the devices that next step says to upgrade, now or later
#               nextstep.unopened(finding)              # the vendor pages it rests on that the script could not open
# Author:       G Talks Tech
# Notes:        The two ends' support answers decide (changeplan._can). What can be done today comes first in the
#               text, so an engineer never reads "wait" where a stopgap works now.
#               - IKEv1: "when used with strong preshared keys, is not vulnerable to quantum attacks", because the key
#                 goes into the encryption keys (RFC 8784, section 1). In IKEv2 it does not. So a strong new key comes
#                 first, and IKEv2 only together with post-quantum. The same section asks for quantum-secure encryption,
#                 PRF and authentication too, and the RFC warns of keys under 256 bits, so those settings are checked first.
#                 In aggressive mode the key can be guessed offline (https://kb.cert.org/vuls/id/857035, which finds a weak
#                 key unsafe in main mode too). IKEv1 itself is deprecated (RFC 9395). Stored copies read 2026-12-24.
# ============================================================
import re

import findings as fd
from vpnproof import PHASES, first_is_old, first_only

NOW, UPGRADE, WAIT, PROVE, LOOK, ASK, COLLECT, FAR = WHEN = (
    "You can do this now", "Upgrade first", "Wait for the vendor", "Check that it works", "Look it up first", "Ask the vendor",
    "Settle this first", "Agree it with the far end first")
UNTIL = "it protects the data until ML-KEM is there"
PPK = "a post-quantum pre-shared key (PPK)"
NOTHING = "Nothing to do."
NOT_QUANTUM = "Nothing to do for post-quantum. Whether to protect it is a normal security question, for today."
# "no change needed" is about quantum computers only: it must not read as a reason to pick the older WPA2
KEEP_WPA3 = ("Nothing to do for post-quantum. Keep the WPA2 passphrase long and random, and never go back from WPA3 to WPA2: "
             "WPA2 is easier to break today.")


# How an engineer sees what a live session uses, where no show command prints it. OpenSSH has mlkem768x25519-sha256 since 9.9
# (https://www.openssh.org/pq.html, stored copy read 2026-12-26)
SEE_IT = {"ssh": ("From a PC with OpenSSH 9.9 or later, log in to it once with `ssh -v`. In what it prints, `kex: algorithm:` with a name "
                  "that starts with `mlkem` proves it. Any other name can also mean that your SSH client is too old: `ssh -V` shows its version. The one in Windows can be older than 9.9, and Git for Windows "
                  "brings its own, in Git Bash. This audit can't "
                  "read that login, so the page keeps saying not proven.")}


def names(items, show=3, what="more"):
    """'a, b, c and 11 more': how many are left out is always said."""
    items = list(dict.fromkeys(items))
    if len(items) <= show + 1:
        return " and ".join(x for x in (", ".join(items[:-1]), items[-1]) if x) if items else ""
    return f"{', '.join(items[:show])} and {len(items) - show} {what}"


def sentence(text):
    text = (text or "").strip()
    return text if not text or text[-1] in ".!?" else text + "."


def _judged(f):
    return [e for e in f["vpn"]["ends"] if e["judged"]] if f.get("vpn") else [f]


def unopened(f):
    """The pages behind the support answers of a finding that neither opened nor had a saved copy."""
    out = {}
    for e in _judged(f):
        for part in ("running", "first_release"):
            for s in ((e.get("support") or {}).get(part) or {}).get("sources") or []:
                out[s["url"]] = out.get(s["url"], False) or s["checked"]
    return [u for u, checked in out.items() if not checked] if not any(out.values()) else []


def keyed(vpn):
    """How a post-quantum pre-shared key (PPK) is set where ML-KEM is not: "required", "optional", or None. Set at both ends
    it is used whatever each end allows, so "optional" is said only when one end is known (RFC 8784, section 3)."""
    ends = [e for e in vpn["ends"] if e["judged"]]
    states = [e["pre_shared_key"]["state"] for e in ends]
    if not ends or any(s not in ("required", "optional") for s in states) or any(e["ike_version"] == 1 for e in ends):
        return None
    return "required" if len(ends) == 2 or "required" in states else "optional"


def _missing(end):
    """Which key exchange of a VPN end still lacks ML-KEM, in words."""
    off = [p for p, v in (end.get("phases") or {}).items() if v["post_quantum"] == fd.NOT_SET]
    return " in the data tunnel (IPsec)" if off == ["data_tunnel"] else " in the first key exchange (IKE)" if len(off) == 1 else \
        " in both key exchanges" if len(off) == len(PHASES) else ""


def _open(support):
    """When the vendor's pages settle nothing: whether they were read at all."""
    return LOOK if support["running"]["pages_not_read"] else ASK


def _direct(ends, is_vpn):
    """(when, text) of turning ML-KEM on at each end that lacks it."""
    import changeplan                   # here: changeplan's page needs pqcreport, which needs this module
    ready, upgrade, held, when = [], {}, [], NOW
    for e in ends:
        phases = e.get("phases")
        if e["post_quantum"] in (fd.SET, fd.IN_USE) and not (phases and any(
                p["post_quantum"] == fd.NOT_SET for p in phases.values())):
            continue
        state, why, first = changeplan._can(e["support"], e["settled_by"])
        on = f"{e['device']}: " if is_vpn else ""
        if state == changeplan.YES:
            ready.append((e["device"], _missing(e)))
        elif state == changeplan.UPGRADE:
            upgrade.setdefault(first, []).append(e["device"])
        elif state == changeplan.NO:
            first, planned, when = e["support"]["first_release"]["answer"], e["support"]["planned"], WAIT
            if first != fd.NOTHING:
                held.append(f"{on}Wait for release {first}, which is planned to add it.")
            elif planned["pages_not_read"] and planned["answer"] == fd.NOTHING:
                held.append(f"{on}The running release does not have it. Which release will was not looked up: open "
                            f"{planned['pages_not_read'][0]}.")
            elif planned["answer"] != fd.NOTHING:
                held.append(f"{on}No release has it yet. The vendor has announced: {sentence(planned['answer'])}")
            else:
                held.append(f"{on}No release has it yet, and the vendor's pages name none that will. Ask the vendor when it comes.")
        else:
            held.append(on + sentence(why))
            when = _open(e["support"]) if when == NOW else when
    # a certificate needs a new signature, not a new key exchange
    on = "ML-KEM" if is_vpn else "post-quantum certificates" if ends[0].get("use") == "certificates" else "post-quantum key exchange"
    out = [f"Upgrade {names(d) + ' ' if is_vpn else ''}to release {r} or later, then turn on {on}"
           + (" at both ends." if is_vpn and len(ends) == 2 else ".") for r, d in upgrade.items()] + held
    for where in dict.fromkeys(m for _, m in ready) if ready and not (upgrade and is_vpn) else ():
        there = names([d for d, m in ready if m == where])
        out.insert(0, f"Turn on ML-KEM at {there}{where}. The running release supports it." if is_vpn else
                   f"Turn on {on}. The running release supports it.")
    return (UPGRADE if upgrade and when == NOW else when), " ".join(dict.fromkeys(out))


def _stopgap(ends, held):
    """(when, text) with the pre-shared key first, where ML-KEM has to wait; None when it can't help today."""
    import changeplan
    can = [(e["device"], *changeplan._can(e["stopgap"], None)) for e in ends if e.get("stopgap")]
    if len(can) != len(ends) or not {c[1] for c in can} <= {changeplan.YES, changeplan.UPGRADE}:
        return None
    late = [(d, first) for d, state, _, first in can if state == changeplan.UPGRADE]
    where = "at both ends" if len(ends) == 2 else f"at {ends[0]['device']} and at the far end"
    if late:
        return UPGRADE, " ".join(f"Upgrade {d} to release {r} or later." for d, r in late) + \
            f" Then add {PPK} {where}: {UNTIL}. Later: {held}"
    return NOW, f"Add {PPK} {where} now: the running release supports it, and {UNTIL}. Later: {held}"


def _far(vpn):
    """How to settle the end this audit could not judge."""
    far = vpn["far_end"]
    who = {"outside": f"Ask who runs the far end, {far['address']}, whether it uses ML-KEM",
           "any": "Find out which far ends connect here",
           "not judged": f"Run the audit for {far['address']} too",
           "not paired": f"Find out which device the far end {far['address']} is",
           "not read": "Find out what the far end is"}[far["state"]]
    return who + ("" if far["state"] == "not judged" else ", or save live output that shows ML-KEM in use") + "."


def _far_first(vpn):
    """What to do about an unjudged far end before this end, which has no ML-KEM, gets it."""
    far = vpn["far_end"]
    return {"outside": f"Ask who runs the far end, {far['address']}, whether it can use ML-KEM too, and agree when to change",
            "any": "Find out which far ends connect here, whether they can use ML-KEM too, and agree when to change",
            "not judged": f"Run the audit for {far['address']} too",
            "not paired": f"Find out which device the far end {far['address']} is, and whether it can use ML-KEM too",
            "not read": "Find out what the far end is, and whether it can use ML-KEM too"}[far["state"]] + \
        ". With ML-KEM on at one end only, the VPN can go down."


def _vpn(f):
    vpn, ends = f["vpn"], _judged(f)
    off = any(p["post_quantum"] == fd.NOT_SET for e in ends if e["phases"] for p in e["phases"].values())
    far = vpn["far_end"]
    if off and any(e["ike_version"] == 1 for e in ends):
        who = f" with the owner of {far['address']}" if far and far["state"] == "outside" else ""
        return NOW, ("This VPN uses IKEv1, which can't carry ML-KEM. If it logs in with a shared key, first check that both ends use main mode, "
                     "AES-256 and SHA-256 or better: in aggressive mode the key can be guessed from a recorded login. Then agree on a new "
                     f"key{who} now, long and random: IKEv1 mixes it into the encryption, so with those settings a strong one holds against "
                     f"a quantum computer. After that, move both ends to IKEv2 together with ML-KEM or {PPK}. IKEv2 on its own would be "
                     "weaker against a quantum computer.")
    key = vpn.get("live_pre_shared_key")
    if off and (key == "yes" or keyed(vpn)):
        judged = [e for e in ends if e["phases"] and e["support"]]
        when, text = _direct(judged, True) if judged else (PROVE, "")
        if key == "yes":
            return when, f"{PPK[0].upper() + PPK[1:]} is in use, and it protects the data for now. {text}".strip()
        later = f" Later: {text}" if text else ""
        if key == "no":
            return PROVE, (f"{PPK[0].upper() + PPK[1:]} is set at {names([e['device'] for e in ends])}, and live output shows a session "
                           f"without it. Check that both ends have the same key and name for it, and that both demand it.{later}")
        if keyed(vpn) == "optional" and sum(e["pre_shared_key"]["state"] in ("required", "optional") for e in vpn["ends"]) == 1:
            return PROVE, (f"{PPK[0].upper() + PPK[1:]} is optional at {names([e['device'] for e in ends])}, so a far end without it can "
                           "still connect. Check on a live session that it does use the key, then have both ends demand it."
                           f"{later}")
        return PROVE, (f"{PPK[0].upper() + PPK[1:]} is set at {names([e['device'] for e in ends])}, and it protects the data when a "
                       f"session uses it. Check on a live session that it does.{later}")
    if off and any(e["support"] for e in ends):
        when, text = _direct([e for e in ends if e["phases"] and e["support"]], True)
        if when in (WAIT, LOOK, ASK):
            when, text = _stopgap(ends, text) or (when, text)
        if not far:
            return when, text
        return (FAR, f"{_far_first(vpn)} Then: {text}") if when == NOW else (when, f"{text} {_far_first(vpn)}".strip())
    if vpn["protected"] == "no":
        return PROVE, "Find out why it fell back: live output shows this VPN up without ML-KEM."
    if first_only(vpn["live"]):
        return PROVE, ("Read the live status again after the next rekey of the data tunnel: until then its keys come from the first "
                       "key exchange, which has ML-KEM. If it still shows none, compare the data tunnel settings of both ends.")
    if key == "yes" and first_is_old(vpn["live"]):
        return PROVE, ("Find out why it does not use ML-KEM: live output shows a post-quantum pre-shared key (PPK) in use instead. That "
                       "key protects the data in the meantime.")
    if f["status"] == fd.UNCONFIRMED:
        own = " ".join(sentence(e["settled_by"]) for e in ends if e["status"] == fd.UNCONFIRMED)
        return COLLECT if own else PROVE, " ".join(x for x in (own, _far(vpn)) if x) if far else own or sentence(f["settled_by"])
    by = [p["device"] for p in vpn["prove_with"] if p["run_by"] == "engineer"]
    how = f"run the filtered command (under Proof) on {names(by)}, then audit again" if by else \
        "take a new snapshot while the VPN is up, then audit again"
    return PROVE, f"It is set up. Prove that it is in use: {how}."


def upgrades(f):
    """The devices the next step of a finding says to upgrade, read from its own words (_direct, _stopgap)."""
    text = f["next_step"]
    if not f.get("vpn"):
        return [f["device"]] if text.startswith("Upgrade to release ") else []
    return [e["device"] for e in _judged(f)
            if re.search(rf"\bUpgrade (\S+ and )?{re.escape(e['device'])} (and \S+ )?to release ", text)]


def is_stopgap(text):
    """Whether a next step is the pre-shared key that waits for ML-KEM: a new secret at both ends, replaced later."""
    return UNTIL in text


def of(f):
    """(when, text) for one finding. when is None when there is nothing to do. A classical key exchange that NSA or NIST want
    replaced first (classic.py) is part of it: one that has to go now is something to do now, whatever ML-KEM waits for."""
    when, text = _of(f)
    old = f.get("classical") or {}
    if not when or not old.get("fix") or fd.FIX_PAIR in text:
        return when, text
    if old["class"] == "now":
        ask = f.get("vpn") and f["vpn"]["far_end"]
        return FAR if ask else NOW, " ".join(x for x in (old["fix"], "Agree on it with the far end first." if ask else "", text) if x)
    own, later, rest = text.partition(" Later: ")
    return when, f"{own} {old['fix']}{later}{rest}"


def _of(f):
    """The part of it that is about post-quantum encryption."""
    status = f["status"]
    if status in (None, fd.CONFIRMED, fd.NO_CHANGE):
        return None, KEEP_WPA3 if f["use"] == "wifi_login" and status == fd.NO_CHANGE else \
            NOT_QUANTUM if f.get("unprotected") else NOTHING
    if fd.FIX_PAIR in (f["settled_by"] or ""):
        return COLLECT, fd.FIX_PAIR
    if f.get("vpn"):
        return _vpn(f)
    if status in (fd.SUPPORTED, fd.NOT_SUPPORTED):
        return _direct([f], False)
    if status == fd.CONFIGURED:
        return PROVE, "It is set up, and only the proof is missing. " + SEE_IT.get(
            f["use"], "No saved output shows that a live session uses it, and this audit knows no command that does.")
    return _open(f["support"]) if f["support"] and f["support"]["running"]["answer"] == fd.NOTHING else COLLECT, \
        sentence(f["settled_by"])
