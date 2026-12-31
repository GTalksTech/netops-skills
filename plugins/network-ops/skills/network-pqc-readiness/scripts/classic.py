# ============================================================
# Script:       classic.py
# Purpose:      Which classical key exchanges and keys in use today NSA and NIST want replaced first, in plain words. The list
#               and its sources are in settings/classical.yaml.
# Usage:        f["classical"] = classic.of(f, certificates, classic.ssh_lines(device, platform))   # None: nothing to say
#               # {class: now, soon or later, what: [names], say: a sentence, fix: what to do until ML-KEM is on, or None,
#               #  groups: {key exchange: [IKE group numbers, None = one that is not shown]}}
#               classic.key(certificate row)                    # {class, say} or None
# Author:       G Talks Tech
# Notes:        A link that ML-KEM or a post-quantum pre-shared key protects needs nothing here: a classical group may stay one
#               part of a hybrid with ML-KEM (NIST). pqcrank.vpn_state decides that.
#               - What a VPN can use is what both ends allow. The weakest of those counts, because the ends can agree on it.
#               - A group the saved output does not show is never guessed: then only a weak one that is shown is reported.
#               - P-384 and P-521 (groups 20 and 21) are a stopgap: still approved, and not post-quantum.
# ============================================================
import re

import catalog
import findings as fd
import nextstep
import plancheck
import pqcrank
from vpnproof import PHASES

NOW, SOON, LATER = CLASSES = ("now", "soon", "later")
RULES = catalog.load_classical()
GROUPS, SSH = RULES["groups"], RULES["ssh"]
BY = {(NOW, "nsa"): "which NSA wants replaced immediately and NIST no longer allows", (NOW, "nist"): "which NIST no longer allows",
      (SOON, "nsa"): "which NSA wants replaced quickly and NIST disallows after 2027",
      (SOON, "nist"): "which NIST disallows after 2027",
      (SOON, "curve"): "a type of elliptic curve NSA wants replaced quickly, though its statement does not name this one"}
# what the page says once, in short, and the workbook in full
SHORT = "Groups 20 and 21 (P-384, P-521) are a stopgap, not the goal: NIST deprecates them after 2028."
ABOUT = ("On December 30, 2026, NSA, CISA and NIST asked everyone to replace some classical algorithms before the rest: DSA and old "
         "Diffie-Hellman groups such as 22, 23 and 24 immediately, and elliptic curves other than P-384 and P-521 quickly. "
         "NIST disallows P-256 and Ed25519 after 2027, deprecates RSA and P-384 after 2028, and plans to disallow every "
         "algorithm a quantum computer can break after 2032.")


def _worst(rated):
    """(class, the names in it) of {name: rule}; (None, []) for none."""
    cls = next((c for c in CLASSES if any(r["class"] == c for r in rated.values())), None)
    return cls, [n for n, r in rated.items() if r["class"] == cls]


def _say(cls, rated, names, verb):
    """'It allows A, which ... It also allows B, which ...': what each agency says is never said of one it does not name."""
    by = {}
    for n in rated:
        by.setdefault(rated[n]["by"], []).append(n)
    return " ".join(f"It {'also ' if i else ''}{verb} {names(ns)}, {BY[cls, b]}." for i, (b, ns) in enumerate(by.items()))


def _numbers(groups):
    return f"group{'s' if len(groups) > 1 else ''} {nextstep.names(map(str, groups), 9)}"


def _named(groups):
    return f"group{'s' if len(groups) > 1 else ''} " + nextstep.names(
        [f"{g} ({GROUPS[g]['name']})" if "name" in GROUPS[g] else str(g) for g in groups], 9)


def _shared(ends):
    """The groups one key exchange can use: what both ends allow, or all when nothing shows a common one."""
    shown = [set(e) for e in ends if e]
    both = set.intersection(*shown) if len(shown) == 2 and not any(None in s for s in shown) else set()
    return both or set().union(*shown)


def of_vpn(ends):
    """The groups of a VPN. ends: the phases of each end that was read (vpnpairs.py)."""
    can = {p: _shared([e[p].get("groups") or [] for e in ends]) for p in PHASES}
    groups = {p: sorted(g for g in s if g) + [None] * (None in s) for p, s in can.items()}
    every = set().union(*can.values())
    cls, weak = _worst({g: GROUPS[g] for g in sorted(every - {None}) if g in GROUPS})
    if not cls or cls == LATER and (None in every or not every <= set(GROUPS)):
        return {"class": None, "what": [], "say": None, "fix": None, "groups": groups}
    out = {"class": cls, "what": [str(g) for g in weak], "say": None, "fix": None, "groups": groups}
    if cls == LATER:
        return out
    out["say"] = _say(cls, {g: GROUPS[g] for g in weak}, lambda g: f"Diffie-Hellman {_named(g)}", "uses" if set(weak) == every else "allows")
    out["fix"] = (f"Take {_numbers(weak)} out at both ends now, and use group 20 or 21 as a stopgap." if cls == NOW else
                  f"As a stopgap, move both ends from {_numbers(weak)} to group 20 or 21 soon.")
    return out


def ssh_lines(device, platform):
    """Every saved line that says which key exchanges the device's SSH server allows, not only the ones an answer quotes."""
    cfg = platform["uses"].get("ssh") or {}
    rx = [cfg["decides"]] if cfg.get("decides") else []
    rx += [r["regex"] for r in plancheck.change_facts(platform).get("ssh_list", {}).get("saved", [])]
    files = [x["file"] for a in device["answer_for"] if a["use"] == "ssh" for x in a["look_in"] if x["saved"]]
    return [ln.strip() for f in files for ln in fd._saved_lines(device, f) or [] if any(re.search(r, ln.strip()) for r in rx)]


def _of_ssh(lines):
    """The older key exchanges in the lines that show SSH. A line that turns one off does not count. A curve to replace soon gets
    no fix, so it stands in the workbook only: a client picks from the whole list, and the fix is ML-KEM on that same list."""
    words = [w.split("@")[0] for text in lines if not text.startswith(("no ", "unset ")) and not text.endswith(" off")
             for w in text.replace(",", " ").replace(":", " ").split()]
    cls, weak = _worst({w: SSH[w] for w in dict.fromkeys(words) if w in SSH})
    if not cls:
        return None
    named = nextstep.names(weak)
    return {"class": cls, "what": weak, "groups": {}, "say": _say(cls, {w: SSH[w] for w in weak}, nextstep.names, "allows"), "fix": (
        f"Take {named} out of its key exchange list now, after a check that every SSH client still gets in without it." if cls == NOW else
        None)}


def key(row):
    """What the two agencies say of the key of one certificate or host key (pqccerts.py): {class, say}, or None."""
    kind, size = row.get("type"), row.get("size") or 0
    if kind == "DSA":
        return {"class": NOW, "say": "replace now: NSA lists DSA among the most vulnerable, and NIST no longer allows signing with it"}
    if kind == "RSA" and 0 < size < 2048 or kind == "ECDSA" and 0 < size < 224:
        return {"class": NOW, "say": "replace now: NIST no longer allows signing with a key this short"}
    if kind == "Ed25519" or kind == "ECDSA" and 0 < size < 384:
        return {"class": SOON, "say": "replace before the end of 2027: NSA wants it replaced quickly, and NIST disallows new signatures "
                "with it after that"}
    if kind == "Ed448":
        return {"class": SOON, "say": "replace soon: an elliptic curve other than P-384 and P-521"}
    return None


def _of_keys(certificates):
    """The keys to replace first on one device. Only DSA goes ahead of the links: the statement names it as most vulnerable."""
    rows = [(c, k) for c in certificates if (k := key(c))]
    dsa = [c for c, _ in rows if c["type"] == "DSA"]
    if not rows:
        return None
    found = dsa or [c for c, _ in rows]
    what = nextstep.names([f"{c['name']} ({c['type']}{' ' + str(c['size']) if c['size'] else ''})" for c in found])
    new = "with one on P-384, or RSA of 3072 bits or more"
    return {"class": NOW if dsa else SOON, "what": [c["name"] for c in found], "groups": {}, "say": (
        f"NSA lists DSA among the most vulnerable algorithms, and {what} still uses it." if dsa else
        f"Of its keys, {what} {'is' if len(found) == 1 else 'are'} on the list of NSA or NIST to replace early."),
        "fix": f"Replace {what} now, {new}." if dsa else f"As a stopgap, replace {what} at the next renewal and before the end of 2027, {new}."}


def of(f, certificates, ssh=()):
    """What to say of a finding that is still open, or None. certificates, ssh: those of its device (ssh_lines)."""
    if f["use"] not in ("vpn", "ssh", "certificates") or f["status"] in (None, fd.CONFIRMED, fd.NO_CHANGE):
        return None
    if f["use"] == "certificates":
        return _of_keys(certificates)
    got = f["vpn"].get("classical") if f.get("vpn") else _of_ssh(ssh)
    return got and {**got, **({"class": None, "say": None, "fix": None} if pqcrank.vpn_state(f) in pqcrank.PARTLY else {})}
