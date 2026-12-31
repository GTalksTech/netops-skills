# ============================================================
# Script:       pqcrank.py
# Purpose:      Put the findings of one audit in the order to work on them. The model never ranks.
# Usage:        ordered = pqcrank.rank(findings, uses)    # each gets rank, rank_step and rank_reason
# Author:       G Talks Tech
# Notes:        The five steps are in STEPS. Links with no protection come before links that are set up and lack only
#               proof or a fresh exchange at each rekey: a recording of the first can be read later, and one of the
#               second is probably safe (issue #133, which changed the order of the spec, #98). What the steps
#               leave open is settled here, always so that a gap in what is known never hides a risk:
#               - What a VPN crosses is unknown: it ranks as crossing the internet, and says so. The same for
#                 SSH and web admin on a device that faces the internet when the saved output can't tell
#                 whether they are closed there. The same for a use that usually crosses (may_cross in
#                 settings/uses.yaml: TLS inspection) and for the connections of a router that SD-WAN controllers
#                 run (controller_mode in its platform file). Every other use counts as inside until a saved line
#                 shows it crosses.
#               - Step 1 opens with the classical algorithms NSA and NIST want gone now (classic.py), also inside the network:
#                 "most vulnerable and should be mitigated immediately". Then VPNs that cross on an elliptic curve NSA wants
#                 replaced quickly, before the engineer's privacy answer: "High-value assets should be prioritized over other
#                 assets, assuming algorithms and exposure are the same". The statement and NIST's page: settings/classical.yaml.
#                 For SSH such a curve settles only the order within its step: it is one of several a client can pick.
#               - "Not sure" and no answer both rank as yes. Only VPNs are asked about, so nothing else
#                 reaches step 1 by them: unprotected SSH, web admin or MACsec that crosses is step 2.
#               - Steps 1 to 3 are about links that cross. A link that is proven to stay inside is step 4,
#                 whatever its status.
#               - A VPN with post-quantum encryption in only the data tunnel, on only one end, or whose
#                 live output shows older encryption in the first key exchange, ranks as unprotected.
#               - A VPN with it in the first key exchange at both ends and not in the data tunnel is step 3. The keys
#                 of the data tunnel are made from the first key exchange (SK_d: RFC 9370, section 2.2.2, and RFC 8784,
#                 section 1), so a recording stays protected. What it lacks is a fresh exchange at each rekey.
#                 Live output that shows ML-KEM in the first exchange and none in the data tunnel says the same, and
#                 decides over a saved config that has it in both.
#               - A VPN without ML-KEM and with a post-quantum pre-shared key is step 3 too: that key goes into SK_d
#                 (RFC 8784, section 3). It is unprotected when live output shows a session without the key, and
#                 when the key is optional and only one end is known to have it (optional_key): a far end without
#                 it can still connect.
#               - Unconfirmed: a link whose read ends all have it configured is step 3 (its far end is what is
#                 not known). Any other unconfirmed one ranks as unprotected. When it is not even known
#                 whether a device has a VPN, it is step 2: it may be an unprotected one, so it comes before what is
#                 set up, and nobody could be asked how long its data must stay private, so it is not step 1.
#               - "Confirmed in use", "No change needed" and "not in use" leave nothing to do: no rank.
#               Within a step: the engineer's yes (also for a use nobody is asked about), then not sure, then no
#               answer; what is known to cross, then what may; how far it is protected (URGENCY); what can be
#               done today before what needs an upgrade or the vendor (nextstep.WHEN); a lasting fix before a stopgap; the order of
#               settings/uses.yaml; the two ends or the device; the name. None of it depends on the order in the
#               findings file.
# ============================================================
import findings as fd
import nextstep
from vpnfacts import NO, NOT_SURE, YES
from vpnproof import PHASES, first_is_old, first_only

STEPS = {1: "What NSA and NIST want replaced first, and unprotected links that cross the internet or a carrier with data that must "
            "stay private for more than 5 years",
         2: "Other unprotected links that cross the internet or a carrier",
         3: "Links set up for post-quantum encryption, but not completely or not proven",
         4: "Inside the network",
         5: "Certificates and host keys"}
SET_UP = 3
NONE, PART, OLD, OPTIONAL, OPEN = "none", "part", "old", "optional key", "open"
REKEY, KEYED, KEY_USED, SET = PARTLY = "rekey", "keyed", "key used", "set"          # step SET_UP
URGENCY = {NONE: 0, PART: 0, OLD: 0, OPTIONAL: 0, OPEN: 1, REKEY: 2, KEYED: 3, KEY_USED: 3, SET: 3}
PROTECTION = {NONE: "It has no post-quantum encryption yet.",
              PART: "Only one end, or only the data tunnel, has post-quantum encryption, which leaves the link unprotected.",
              OLD: "Live output shows it up without post-quantum encryption.",
              OPTIONAL: "A post-quantum pre-shared key (PPK) is set at one end as optional, and nothing shows it at the other end. A "
                        "far end without it can still connect, so it ranks as unprotected.",
              OPEN: "Whether it is protected is not settled, so it ranks as unprotected.",
              REKEY: "A recording made today stays protected, because the data tunnel's keys are made from the first key "
                     "exchange, which has ML-KEM. Its rekeys get no fresh post-quantum exchange.",
              KEYED: "A post-quantum pre-shared key (PPK) is set in place of ML-KEM. It protects a recording made today when the "
                     "session uses it, and nothing shows that it does.",
              KEY_USED: "Live output shows a post-quantum pre-shared key (PPK) in use in place of ML-KEM. The data in a recording "
                        "made today stays protected, when that key is random and long enough.",
              SET: "Post-quantum encryption is set up, but nothing shows it is in use."}
PRIVACY = {YES: "Its data must stay private for more than 5 years.",
           NOT_SURE: "Nobody is sure whether its data must stay private for more than 5 years, so it ranks as yes.",
           None: "Nobody answered whether its data must stay private for more than 5 years, so it ranks as yes.",
           NO: "Its data does not have to stay private for more than 5 years."}


def optional_key(vpn):
    """The one end that is known to have a post-quantum pre-shared key, when that end also lets a far end without it
    connect. None when that end demands the key, or when both ends have one (see nextstep.keyed)."""
    has = [e for e in vpn["ends"] if e["pre_shared_key"]["state"] in ("required", "optional") and e["ike_version"] != 1]
    return has[0]["device"] if len(has) == 1 and has[0]["pre_shared_key"]["state"] == "optional" else None


def vpn_state(f):
    """How far a finding that is still open is protected: a key of PROTECTION."""
    vpn = f.get("vpn")
    if not vpn:
        return {fd.NOT_SET: NONE, fd.SET: SET, fd.IN_USE: SET}.get(f["post_quantum"], OPEN)
    said = [e["phases"][p]["post_quantum"] for e in vpn["ends"] if e["phases"] for p in PHASES]
    first = [e["phases"]["first_exchange"]["post_quantum"] for e in vpn["ends"] if e["phases"]]
    off, key = fd.NOT_SET in first, vpn.get("live_pre_shared_key")
    if key == "yes" and (off or first_is_old(vpn["live"])):
        return KEY_USED
    if not off and vpn["protected"] != "no" and (fd.NOT_SET in said or first_only(vpn["live"])):
        return REKEY
    if off and key != "no" and optional_key(vpn):
        return OPTIONAL
    if off and key != "no" and nextstep.keyed(vpn):
        return KEYED
    if off:
        return NONE if set(said) == {fd.NOT_SET} else PART
    if vpn["protected"] == "no":                # configured, and live output shows older encryption
        return OLD
    return SET if said and all(e["phases"] for e in vpn["ends"] if e["judged"]) else OPEN


NOW, SOON, REST = 0, 2, 3               # the order within step 1. NOW + 1: the same inside the network


def _place(f):
    """(step, why, tie-break within the step) of one finding; step None when there is nothing to do."""
    if f["status"] in (None, fd.CONFIRMED, fd.NO_CHANGE):
        off = f.get("unprotected")
        return None, {None: f"It runs without protection: {off['what']}. There is no encryption here to make post-quantum." if off else
                      "It is not configured on this device, so there is nothing to change for post-quantum.", fd.CONFIRMED: "Post-quantum encryption is confirmed in use."}.get(
            f["status"], "It does not have to change."), ()
    old = f.get("classical") or {}
    cls, said = old.get("class"), f" {old['say']}" if old.get("fix") else ""
    if f["use"] == "certificates":
        if cls == "now":
            return 1, f"{old['say'].strip()} The rest of its certificates and host keys can follow after the links.", (NOW + 1, 0, 0, 0)
        return 5, ("Certificates and host keys prove identity. Traffic recorded today is not exposed by them later, so they "
                   "come last." + said), (0 if cls else 1,)
    vpn, protection = f.get("vpn"), vpn_state(f)
    crosses = vpn["crosses"] if vpn else f.get("crosses") or {
        "answer": "unknown", "why": "it is not settled whether this device has a VPN"}
    if crosses["answer"] == "no":
        return 1 if cls == "now" else 4, f"It stays inside the network: {crosses['why']}. {PROTECTION[protection]}{said}", (
            NOW + 1, 0, 0, URGENCY[protection], 0 if cls == "soon" else 1)
    where = "It crosses the internet or a carrier." if crosses["answer"] == "yes" else \
        f"What it crosses is not known ({crosses['why']}), so it ranks as crossing the internet."
    tie = (1 if crosses["answer"] == "unknown" else 0, URGENCY[protection])
    if not vpn:
        return SET_UP if protection in PARTLY else 1 if cls == "now" else 2, f"{where} {PROTECTION[protection]}{said}", (
            NOW if cls == "now" else REST, 0, *tie, 0 if cls == "soon" else 1)
    private = vpn["privacy"]["answer"]
    tie = ({"now": NOW, "soon": SOON}.get(cls, REST), [YES, NOT_SURE, None, NO].index(private), *tie)
    step = SET_UP if protection in PARTLY else 2 if private == NO and cls not in ("now", "soon") else 1
    return step, f"{where} {PROTECTION[protection]}{said} {PRIVACY[private]}", tie


def rank(findings, uses):
    """The findings in order, each with rank (1 is first; None when there is nothing to do), rank_step (the
    step of STEPS) and rank_reason (plain words). Those with no rank come last."""
    order = list(uses)
    placed = []
    for f in findings:
        step, why, tie = _place(f)
        which = f["vpn"]["id"] if f.get("vpn") else f["device"]
        when, text = nextstep.of(f)
        soon = (nextstep.WHEN.index(when) if when else 0, nextstep.is_stopgap(text))
        placed.append(((step or len(STEPS) + 1, tie, soon, order.index(f["use"]), which, f["name"] or ""), step, why, f))
    placed.sort(key=lambda p: p[0])
    return [{**f, "rank": n if step else None, "rank_step": step, "rank_reason": why}
            for n, (_, step, why, f) in enumerate(placed, 1)]
